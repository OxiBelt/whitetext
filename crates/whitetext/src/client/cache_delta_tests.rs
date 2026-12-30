#![allow(clippy::unwrap_used)]

use super::*;

fn head(status: u16, fields: &[(&'static str, &'static str)]) -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::from_u16(status).unwrap());
    for &(name, value) in fields {
        let value = HeaderValue::from_static(value);
        head.headers.append(HeaderName::from_static(name), value);
    }
    head
}

fn fields(head: &ResponseHead) -> Vec<(&str, &str)> {
    let fields = head.headers.iter();
    let mut fields: Vec<_> = fields
        .map(|(name, value)| (name.as_str(), value.to_str().unwrap()))
        .collect();
    fields.sort_unstable();
    fields
}

#[test]
fn the_head_is_that_of_the_current_version() {
    let stored = head(
        200,
        &[
            ("authentication-info", "nextnonce=\"1\""),
            ("cache-control", "max-age=5"),
            ("content-security-policy", "default-src 'self'"),
            ("content-type", "text/plain"),
            ("etag", "\"1\""),
            ("last-modified", "Tue, 29 Dec 2026 07:00:00 GMT"),
            ("repr-digest", "sha-256=:MQ==:"),
            ("vary", "accept"),
        ],
    );
    let received = head(
        226,
        &[
            ("cache-control", "no-store, IM"),
            ("cache-control", "max-age=60, private=\"set-cookie\""),
            ("content-digest", "sha-256=:MQ==:"),
            ("content-length", "7"),
            ("content-type", "text/html"),
            ("delta-base", "\"1\""),
            ("etag", "\"2\""),
            ("im", "vcdiff"),
            ("signature", "a=:MQ==:"),
            ("signature-input", "a=(\"@status\")"),
        ],
    );
    let whole = recovered(None, received.clone());
    assert!(!whole.headers.contains(HeaderName::VARY));
    let recovered = recovered(Some(&stored), received);
    assert_eq!(recovered.status, StatusCode::OK);
    assert_eq!(
        fields(&recovered),
        [
            ("cache-control", "max-age=60, private=\"set-cookie\""),
            ("content-security-policy", "default-src 'self'"),
            ("content-type", "text/html"),
            ("etag", "\"2\""),
            ("vary", "accept"),
        ]
    );
}

#[test]
fn no_store_goes_only_with_im() {
    for (control, left) in [
        ("no-store, im", None),
        ("no-store, max-age=1", Some("no-store, max-age=1")),
        ("im, no-cache", Some("no-cache")),
    ] {
        let mut head = head(226, &[("cache-control", control)]);
        allow_store(&mut head.headers);
        let value = head.headers.get(HeaderName::CACHE_CONTROL);
        assert_eq!(value.map(|value| value.to_str().unwrap()), left);
    }
}

#[test]
fn only_delimited_content_is_used() {
    for (fields, delimited) in [
        (&[][..], false),
        (&[("content-length", "3")], true),
        (&[("transfer-encoding", "chunked")], true),
        (&[("transfer-encoding", "gzip, chunked")], false),
        (&[("transfer-encoding", "gzip")], false),
    ] {
        let mut head = head(226, fields);
        head.version = Version::Http11;
        assert_eq!(is_delimited(&head), delimited, "{fields:?}");
        head.version = Version::Http2;
        assert!(is_delimited(&head));
    }
}
