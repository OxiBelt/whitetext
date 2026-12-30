use whitetext_core::{RequestHead, Uri};

use super::*;

fn request(method: Method, accept: Option<&'static str>) -> RequestHead {
    let mut head = RequestHead::from_uri(method, Uri::from_bytes(b"/a").unwrap());
    if let Some(accept) = accept {
        let value = HeaderValue::from_static(accept);
        head.headers.insert(HeaderName::ACCEPT_ENCODING, value);
    }
    head
}

fn fields(accept: Option<&'static str>) -> HeaderMap {
    request(Method::GET, accept).headers
}

fn response(status: u16, fields: &[(&'static str, &'static str)]) -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::from_u16(status).unwrap());
    for &(name, value) in fields {
        let name = HeaderName::from_static(name);
        head.headers.append(name, HeaderValue::from_static(value));
    }
    head
}

const TEXT: (&str, &str) = ("content-type", "text/plain; charset=utf-8");

#[cfg(all(
    feature = "gzip",
    feature = "deflate",
    feature = "brotli",
    feature = "zstd"
))]
#[test]
fn choices() {
    use ContentCoding::{Brotli, Deflate, Gzip, Zstd};
    let policy = ResponsePolicy::new();
    for (accept, expected) in [
        (None, None),
        (Some(""), None),
        (Some("identity"), None),
        (Some("gzip, deflate, br, zstd"), Some(Brotli)),
        (Some("gzip, deflate;q=0.5, zstd"), Some(Zstd)),
        (Some("x-gzip"), Some(Gzip)),
        (Some("deflate"), Some(Deflate)),
        (Some("gzip;q=1.0, br;q=0.9"), Some(Gzip)),
        (Some("*"), Some(Brotli)),
        (Some("br;q=0, *"), Some(Zstd)),
        (Some("*;q=0"), None),
        (Some("compress"), None),
        (Some("gzip;q=0.5"), Some(Gzip)),
        (Some("gzip;q=0.5, identity"), None),
        (Some("gzip;q=0.5, identity;q=0.5"), Some(Gzip)),
        (Some("identity;q=0"), None),
        (Some("gzip;q=2"), None),
        (Some("gzip, dcb, dcz"), Some(Gzip)),
    ] {
        let request = request(Method::GET, accept);
        assert_eq!(policy.choose(&request.headers), expected, "{accept:?}");
    }
    let policy = policy.codings(&[Gzip, Brotli]);
    let headers = request(Method::GET, Some("br, gzip, zstd")).headers;
    assert_eq!(policy.choose(&headers), Some(Gzip));
}

#[cfg(feature = "gzip")]
#[test]
fn fields_of_an_encoded_response() {
    let mut head = response(
        200,
        &[
            TEXT,
            ("content-length", "5000"),
            ("accept-ranges", "bytes"),
            ("etag", "\"abc\""),
            ("vary", "Origin"),
        ],
    );
    let coding =
        ResponsePolicy::new().apply(&Method::GET, &fields(Some("gzip")), &mut head, Some(5000));
    assert_eq!(coding, Some(ContentCoding::Gzip));
    let expected = response(
        200,
        &[
            TEXT,
            ("etag", "W/\"abc\""),
            ("vary", "Origin"),
            ("vary", "accept-encoding"),
            ("content-encoding", "gzip"),
        ],
    );
    assert_eq!(head, expected);
}

#[test]
fn responses_that_depend_on_the_request_without_a_coding() {
    let mut head = response(200, &[TEXT, ("etag", "\"abc\"")]);
    let coding = ResponsePolicy::new().apply(&Method::GET, &fields(None), &mut head, None);
    assert_eq!(coding, None);
    let vary = ("vary", "accept-encoding");
    assert_eq!(head, response(200, &[TEXT, ("etag", "\"abc\""), vary]));
}

#[test]
fn responses_that_stay_as_they_are() {
    let get = || request(Method::GET, Some("gzip, br, zstd, deflate"));
    let head = || request(Method::HEAD, Some("gzip, br, zstd, deflate"));
    let connect = request(Method::CONNECT, Some("gzip, br, zstd, deflate"));
    for (request, status, fields, length) in [
        (connect, 200, &[TEXT][..], None),
        (get(), 103, &[TEXT], None),
        (get(), 204, &[TEXT], None),
        (get(), 205, &[TEXT], None),
        (get(), 206, &[TEXT, ("content-range", "bytes 0-1/2")], None),
        (get(), 226, &[TEXT, ("im", "vcdiff")], None),
        (get(), 200, &[TEXT, ("content-encoding", "br")], None),
        (get(), 200, &[TEXT, ("content-encoding", "identity")], None),
        (
            get(),
            200,
            &[TEXT, ("cache-control", "public, No-Transform")],
            None,
        ),
        (
            get(),
            200,
            &[TEXT, ("content-digest", "sha-256=:AA==:")],
            None,
        ),
        (get(), 200, &[TEXT, ("repr-digest", "sha-256=:AA==:")], None),
        (get(), 200, &[], None),
        (get(), 200, &[("content-type", "image/png")], None),
        (get(), 200, &[("content-type", "text")], None),
        (get(), 200, &[TEXT], Some(1023)),
        (get(), 200, &[TEXT, ("content-length", "1023")], None),
        (head(), 200, &[TEXT, ("content-length", "1023")], Some(5000)),
    ] {
        let mut changed = response(status, fields);
        let coding =
            ResponsePolicy::new().apply(&request.method, &request.headers, &mut changed, length);
        assert_eq!(coding, None, "{status} {fields:?}");
        assert_eq!(changed, response(status, fields));
    }
}

#[cfg(feature = "gzip")]
#[test]
fn head_gets_the_fields_of_get() {
    let policy = ResponsePolicy::new();
    let sent = [TEXT, ("content-length", "5000"), ("etag", "\"a\"")];
    let mut get = response(200, &sent);
    policy.apply(&Method::GET, &fields(Some("gzip")), &mut get, Some(5000));
    let mut head = response(200, &sent);
    // The body of the response itself is empty.
    policy.apply(&Method::HEAD, &fields(Some("gzip")), &mut head, Some(0));
    assert_eq!(get, head);
    // Without a length of its own, that of the body counts if it has one.
    for (length, coded) in [(None, true), (Some(0), true), (Some(10), false)] {
        let mut head = response(200, &[TEXT]);
        policy.apply(&Method::HEAD, &fields(Some("gzip")), &mut head, length);
        let has = head.headers.contains(HeaderName::CONTENT_ENCODING);
        assert_eq!(has, coded, "{length:?}");
    }
    assert!(head.headers.contains(HeaderName::CONTENT_ENCODING));
}

#[test]
fn a_304_confirms_the_tag_that_the_client_knows() {
    for (known, tag, expected) in [
        ("W/\"a\"", "\"a\"", "W/\"a\""),
        ("\"a\"", "\"a\"", "\"a\""),
        ("W/\"a\", \"a\"", "\"a\"", "\"a\""),
        ("W/\"b\", \"a\"", "\"a\"", "\"a\""),
        ("*", "\"a\"", "\"a\""),
        ("W/\"a\"", "W/\"a\"", "W/\"a\""),
    ] {
        let mut request = request(Method::GET, Some("gzip"));
        let value = HeaderValue::from_static(known);
        request.headers.insert(HeaderName::IF_NONE_MATCH, value);
        let mut head = response(304, &[("etag", tag)]);
        assert_eq!(
            ResponsePolicy::new().apply(&request.method, &request.headers, &mut head, None),
            None
        );
        let expected = [("etag", expected), ("vary", "accept-encoding")];
        assert_eq!(head, response(304, &expected), "{known}");
    }
}

#[test]
fn media_types() {
    for (value, expected) in [
        ("text/html", true),
        ("text/event-stream", true),
        ("application/problem+json", true),
        ("image/svg+xml", true),
        ("Application/JSON; charset=utf-8", true),
        ("application/wasm", true),
        ("font/woff2", false),
        ("image/jpeg", false),
        ("video/mp4", false),
        ("application/zip", false),
        ("application/octet-stream", false),
        ("multipart/form-data; boundary=a", false),
    ] {
        let media_type = MediaType::parse(value.as_bytes()).unwrap();
        assert_eq!(is_compressible(&media_type), expected, "{value}");
    }
    let mut head = response(200, &[("content-type", "image/png")]);
    let policy = ResponsePolicy::new().media_types(|_| true);
    policy.apply(&Method::GET, &fields(None), &mut head, None);
    assert!(head.headers.contains(HeaderName::VARY));
}

#[test]
fn accepted_codings() {
    assert_eq!(
        accept_encoding(ContentCoding::ALL),
        "br, zstd, gzip, deflate"
    );
    assert_eq!(accept_encoding(&[]), "identity");
    let head = unsupported_coding(&[ContentCoding::Gzip]);
    assert_eq!(head, response(415, &[("accept-encoding", "gzip")]));
}

#[test]
fn decodable_responses() {
    let gzip = [("content-encoding", "gzip"), ("content-length", "9")];
    assert!(is_decodable(&Method::GET, &response(200, &gzip)));
    assert!(is_decodable(&Method::GET, &response(404, &gzip)));
    assert!(!is_decodable(&Method::HEAD, &response(200, &gzip)));
    assert!(!is_decodable(&Method::CONNECT, &response(200, &gzip)));
    for status in [204, 206, 226, 304] {
        assert!(!is_decodable(&Method::GET, &response(status, &gzip)));
    }
    let plain = response(200, &[("content-encoding", "identity")]);
    assert!(!is_decodable(&Method::GET, &plain));

    let mut head = response(
        200,
        &[
            TEXT,
            ("content-encoding", "gzip"),
            ("content-length", "9"),
            ("content-digest", "sha-256=:AA==:"),
            ("repr-digest", "sha-256=:AA==:"),
            ("unencoded-digest", "sha-256=:AA==:"),
        ],
    );
    decoded(&mut head.headers);
    let kept = ("unencoded-digest", "sha-256=:AA==:");
    assert_eq!(head, response(200, &[TEXT, kept]));
}

#[cfg(feature = "dictionary")]
mod with_dictionary {
    use super::*;
    use crate::dictionary::{AVAILABLE_DICTIONARY, DictionaryHash, Offer};

    const HASH: DictionaryHash = DictionaryHash::from_bytes([7; 32]);

    fn offering(accept: &'static str) -> HeaderMap {
        let mut headers = fields(Some(accept));
        headers.insert(AVAILABLE_DICTIONARY, HASH.to_header_value());
        headers
    }

    fn find(offer: &Offer) -> Option<&'static str> {
        (offer.hash == HASH).then_some("found")
    }

    fn apply(request: &HeaderMap, response: &mut ResponseHead) -> Option<Chosen<&'static str>> {
        let length = Some(5000);
        ResponsePolicy::new().apply_with_dictionary(&Method::GET, request, response, length, find)
    }

    #[cfg(all(feature = "gzip", feature = "brotli", feature = "zstd"))]
    #[test]
    fn choices() {
        use crate::dictionary::DictionaryCoding;
        let dcb = Some(Chosen::Dictionary(DictionaryCoding::Dcb, "found"));
        let dcz = Some(Chosen::Dictionary(DictionaryCoding::Dcz, "found"));
        let other = |coding| Some(Chosen::Coding(coding));
        for (accept, expected) in [
            ("gzip, br, zstd, dcb, dcz", dcb),
            ("gzip, br, zstd, dcz", dcz),
            ("dcb;q=0.9, dcz", dcz),
            ("br;q=0.5, dcz;q=0.5", dcz),
            ("br, dcz;q=0.5", other(ContentCoding::Brotli)),
            ("dcz;q=0, gzip", other(ContentCoding::Gzip)),
            ("identity, dcz;q=0.5", None),
            ("identity;q=0.5, dcz;q=0.5", dcz),
            ("*", other(ContentCoding::Brotli)),
        ] {
            let mut head = response(200, &[TEXT, ("etag", "\"a\""), ("accept-ranges", "bytes")]);
            assert_eq!(apply(&offering(accept), &mut head), expected, "{accept}");
            let name = match expected {
                Some(Chosen::Coding(coding)) => Some(coding.name()),
                Some(Chosen::Dictionary(coding, _)) => Some(coding.name()),
                None => None,
            };
            let coding = head.headers.get(HeaderName::CONTENT_ENCODING);
            assert_eq!(coding.map(|v| v.to_str().unwrap()), name);
            assert_eq!(
                head.headers.contains(HeaderName::ACCEPT_RANGES),
                name.is_none()
            );
            let tag = if name.is_some() { "W/\"a\"" } else { "\"a\"" };
            assert_eq!(head.headers.get(HeaderName::ETAG).unwrap(), tag);
            let vary: Vec<_> = head.headers.get_all(HeaderName::VARY).collect();
            assert_eq!(vary, ["accept-encoding", "available-dictionary"]);
        }
    }

    /// Another dictionary, none, and responses that the client may not read
    /// or that keep their content as it is.
    #[test]
    fn no_dictionary() {
        let coding = |request: &HeaderMap, fields: &[_]| {
            let mut head = response(200, fields);
            let chosen = apply(request, &mut head);
            assert!(!matches!(chosen, Some(Chosen::Coding(_))));
            chosen.is_some()
        };
        let request = offering("dcz");
        assert!(coding(&request, &[TEXT]));
        assert!(!coding(&fields(Some("dcz")), &[TEXT]));
        let mut other = request.clone();
        let hash = DictionaryHash::from_bytes([8; 32]);
        other.insert(AVAILABLE_DICTIONARY, hash.to_header_value());
        assert!(!coding(&other, &[TEXT]));
        assert!(!coding(
            &request,
            &[TEXT, ("cache-control", "no-transform")]
        ));
        assert!(!coding(&request, &[TEXT, ("content-encoding", "br")]));
        assert!(!coding(&request, &[("content-type", "image/png")]));

        let mut cross = request.clone();
        for (name, value) in [
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "cors"),
            ("origin", "https://a.example"),
        ] {
            cross.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        assert!(!coding(&cross, &[TEXT]));
        let allowed = ("access-control-allow-origin", "https://a.example");
        assert!(coding(&cross, &[TEXT, allowed]));
    }

    #[test]
    fn not_modified() {
        let mut request = offering("dcz");
        let known = HeaderValue::from_static("W/\"a\"");
        request.insert(HeaderName::IF_NONE_MATCH, known.clone());
        let mut head = response(304, &[("etag", "\"a\"")]);
        assert_eq!(apply(&request, &mut head), None);
        assert_eq!(head.headers.get(HeaderName::ETAG), Some(&known));
        let vary: Vec<_> = head.headers.get_all(HeaderName::VARY).collect();
        assert_eq!(vary, ["accept-encoding", "available-dictionary"]);
    }
}
