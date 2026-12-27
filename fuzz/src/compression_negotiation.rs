//! `compression_negotiation`: the choice of a content coding for a response
//! and the fields that go with it (RFC 9110 §8.4, §12.5.3).
//!
//! The input is a method and a status selector, a length, the codings of
//! the server, two `Accept-Encoding` lines, `If-None-Match`, then the fields
//! of the response, each a selector and a value.

use whitetext_compression::negotiate::{ResponsePolicy, accept_encoding, decoded, is_decodable};
use whitetext_compression::{ContentCoding, content_codings};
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

    // A request that names the codings of the server gets the first.
    let mut request = HeaderMap::new();
    request.insert(HeaderName::ACCEPT_ENCODING, accept_encoding(&codings));
    assert_eq!(policy.choose(&request), codings.first().copied());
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
