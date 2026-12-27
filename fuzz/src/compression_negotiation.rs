//! `compression_negotiation`: the choice of a content coding for a response
//! and the fields that go with it (RFC 9110 §8.4, §12.5.3), also for a
//! client that offers a dictionary (RFC 9842).
//!
//! The input is a method and a status selector, a length, the codings of the
//! server and flags of the offer, two `Accept-Encoding` lines,
//! `If-None-Match`, then the fields of the response, each a selector and a
//! value.

use whitetext_compression::dictionary::{AVAILABLE_DICTIONARY, DictionaryCoding, DictionaryHash};
use whitetext_compression::negotiate::{
    Chosen, ResponsePolicy, accept_encoding, decoded, is_decodable,
};
use whitetext_compression::{ContentCoding, content_codings};
use whitetext_core::field::Weight;
use whitetext_core::negotiation::AcceptEncoding;
use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Method, ResponseHead, StatusCode};

use crate::input::Input;

const FIELDS: [HeaderName; 10] = [
    HeaderName::CONTENT_TYPE,
    HeaderName::CONTENT_LENGTH,
    HeaderName::CONTENT_ENCODING,
    HeaderName::CONTENT_RANGE,
    HeaderName::CACHE_CONTROL,
    HeaderName::ETAG,
    HeaderName::VARY,
    HeaderName::ACCEPT_RANGES,
    HeaderName::from_static("content-digest"),
    HeaderName::from_static("repr-digest"),
];

/// The `compression_negotiation` fuzz target.
pub fn compression_negotiation(data: &[u8]) {
    let mut input = Input::new(data);
    let methods = [Method::GET, Method::HEAD, Method::POST, Method::CONNECT];
    let method = input.pick(&methods).clone();
    let statuses = [200, 206, 204, 304, 404, 103, 205, 500];
    let status = StatusCode::from_u16(*input.pick(&statuses)).unwrap();
    let length = input.byte();
    let length = (length != 0).then(|| u64::from(length) * 16);
    let selected = input.byte();
    let codings: Vec<_> = ContentCoding::ALL
        .iter()
        .enumerate()
        .filter(|(index, _)| selected & (1 << index) == 0)
        .map(|(_, coding)| *coding)
        .collect();

    let mut request = HeaderMap::new();
    append(
        &mut request,
        HeaderName::ACCEPT_ENCODING,
        input.short_field(),
    );
    if input.bool() {
        append(
            &mut request,
            HeaderName::ACCEPT_ENCODING,
            input.short_field(),
        );
    }
    append(&mut request, HeaderName::IF_NONE_MATCH, input.short_field());
    let mut response = ResponseHead::new(status);
    for _ in 0..16 {
        if input.is_empty() {
            break;
        }
        let name = input.pick(&FIELDS).clone();
        append(&mut response.headers, name, input.short_field());
    }

    let policy = ResponsePolicy::new().codings(&codings);
    let before = response.clone();
    let coding = policy.apply(&method, &request, &mut response, length);
    let headers = &response.headers;
    assert_eq!(response.status, before.status);
    if let Some(coding) = coding {
        assert!(codings.contains(&coding));
        assert_eq!(content_codings(headers), [coding.name()]);
        assert!(!before.headers.contains(HeaderName::CONTENT_ENCODING));
        for name in [HeaderName::CONTENT_LENGTH, HeaderName::ACCEPT_RANGES] {
            assert!(!headers.contains(name));
        }
        let etag = headers.get(HeaderName::ETAG).map(HeaderValue::as_bytes);
        assert!(!etag.is_some_and(|etag| etag.starts_with(b"\"") && is_tag(etag)));
        // The request accepts it, and no coding of the server more.
        let accept = AcceptEncoding::from_headers(&request).unwrap().unwrap();
        let quality = accept.quality(coding.name());
        assert!(
            codings
                .iter()
                .all(|other| accept.quality(other.name()) <= quality)
        );
        let mut named = accept.preferences().iter();
        if named.any(|preference| preference.value() == "identity") {
            assert!(accept.quality("identity") <= quality);
        }
        assert_eq!(is_decodable(&method, &response), method != Method::HEAD);
        assert!(varies(headers));
        let mut headers = headers.clone();
        decoded(&mut headers);
        assert!(content_codings(&headers).is_empty());
        // What was encoded is not encoded again.
        let mut again = response.clone();
        assert_eq!(policy.apply(&method, &request, &mut again, length), None);
        assert_eq!(again, response);
    } else {
        for name in &FIELDS {
            if *name != HeaderName::VARY && *name != HeaderName::ETAG {
                let values =
                    |headers: &HeaderMap| -> Vec<_> { headers.get_all(name).cloned().collect() };
                assert_eq!(values(headers), values(&before.headers), "{name:?}");
            }
        }
    }

    if selected & 0x10 != 0 {
        let hidden = selected & 0x20 != 0;
        with_dictionary(&policy, &method, &request, &before, length, hidden);
    }

    // A request that names the codings of the server gets the first.
    let mut request = HeaderMap::new();
    request.insert(HeaderName::ACCEPT_ENCODING, accept_encoding(&codings));
    assert_eq!(policy.choose(&request), codings.first().copied());
}

/// The same request, which also offers a dictionary, and if `hidden` may not
/// read the response.
fn with_dictionary(
    policy: &ResponsePolicy,
    method: &Method,
    request: &HeaderMap,
    before: &ResponseHead,
    length: Option<u64>,
    hidden: bool,
) {
    let mut without = before.clone();
    let coding = policy.apply(method, request, &mut without, length);
    let mut request = request.clone();
    let hash = DictionaryHash::from_bytes([5; 32]);
    request.insert(AVAILABLE_DICTIONARY, hash.to_header_value());
    if hidden {
        for (name, value) in [
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "no-cors"),
        ] {
            let name = HeaderName::from_static(name);
            request.insert(name, HeaderValue::from_static(value));
        }
    }
    let apply = |known: bool| {
        let mut response = before.clone();
        let mut asked = false;
        let chosen = policy.apply_with_dictionary(method, &request, &mut response, length, |o| {
            asked = true;
            assert_eq!(o.hash, hash);
            known.then_some(())
        });
        (chosen, response, asked)
    };

    // Without the dictionary, only `Vary` differs.
    let (chosen, mut response, asked) = apply(false);
    assert_eq!(chosen, coding.map(Chosen::Coding));
    assert!(!(asked && hidden));
    if varies(&without.headers) && !before.headers.contains(HeaderName::VARY) {
        let vary: Vec<_> = response.headers.get_all(HeaderName::VARY).collect();
        assert_eq!(vary, ["accept-encoding", "available-dictionary"]);
    }
    // The policy adds `Vary` only where a coding is possible, or to a 304.
    let is_encodable = varies(&response.headers)
        && !before.headers.contains(HeaderName::VARY)
        && response.status != StatusCode::NOT_MODIFIED;
    response.headers.remove(HeaderName::VARY);
    without.headers.remove(HeaderName::VARY);
    assert_eq!(response, without);

    let (chosen, response, was_asked) = apply(true);
    assert_eq!(was_asked, asked);
    match chosen {
        Some(Chosen::Dictionary(dictionary_coding, ())) => {
            assert!(asked);
            let name = dictionary_coding.name();
            assert_eq!(content_codings(&response.headers), [name]);
            for name in [HeaderName::CONTENT_LENGTH, HeaderName::ACCEPT_RANGES] {
                assert!(!response.headers.contains(name));
            }
            let etag = response.headers.get(HeaderName::ETAG);
            let etag = etag.map(HeaderValue::as_bytes);
            assert!(!etag.is_some_and(|etag| etag.starts_with(b"\"") && is_tag(etag)));
            let accept = AcceptEncoding::from_headers(&request).unwrap().unwrap();
            assert!(accept.preferences().iter().any(|p| p.value() == name));
            let quality = accept.quality(name);
            let others = DictionaryCoding::ALL.iter().map(|other| other.name());
            let named = |name| accept.preferences().iter().any(|p| p.value() == name);
            for other in others.filter(|&name| named(name)) {
                assert!(accept.quality(other) <= quality);
            }
            assert!(coding.is_none_or(|other| accept.quality(other.name()) <= quality));
            assert!(!named("identity") || accept.quality("identity") <= quality);
        }
        other => {
            assert!(!asked);
            assert_eq!(other, coding.map(Chosen::Coding));
            // Then no dictionary coding has the weight of the chosen one or
            // of `identity`.
            if is_encodable
                && !hidden
                && let Some(Ok(accept)) = AcceptEncoding::from_headers(&request)
            {
                let quality = |name| accept.quality(name);
                let named = |name| accept.preferences().iter().any(|p| p.value() == name);
                for name in ["dcb", "dcz"].into_iter().filter(|&name| named(name)) {
                    let other = coding.map(|coding| quality(coding.name()));
                    assert!(
                        quality(name) == Weight::ZERO
                            || other.is_some_and(|other| quality(name) < other)
                            || named("identity") && quality(name) < quality("identity")
                    );
                }
            }
        }
    }
}

fn append(headers: &mut HeaderMap, name: HeaderName, value: &[u8]) {
    if let Ok(value) = HeaderValue::from_bytes(value) {
        headers.append(name, value);
    }
}

fn is_tag(value: &[u8]) -> bool {
    whitetext_core::etag::EntityTag::parse(value).is_ok()
}

fn varies(headers: &HeaderMap) -> bool {
    headers.get_all(HeaderName::VARY).any(|line| {
        let line = line.as_bytes().to_ascii_lowercase();
        let mut names = line.split(|&byte| byte == b',').map(<[u8]>::trim_ascii);
        names.any(|name| name == b"*" || name == b"accept-encoding")
    })
}
