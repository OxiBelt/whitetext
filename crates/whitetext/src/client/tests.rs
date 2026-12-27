#![allow(clippy::unwrap_used)]

use whitetext_core::{Method, Request, RequestHead, Uri};

use super::Client;
use crate::body::Body;

/// Applications hold this future inline, often several at once.
#[test]
fn the_future_of_a_request_is_small() {
    let client = Client::new();
    let uri = Uri::from_bytes(b"http://a/").unwrap();
    let head = RequestHead::from_uri(Method::GET, uri);
    let request = Request::new(head, Body::empty());
    let size = size_of_val(&client.request(request));
    assert!(size <= 8 << 10, "{size} bytes");
}

#[cfg(feature = "origin-frame")]
#[test]
fn h2c_ignores_origin_frames() {
    let mut config = whitetext_h2::Config::default();
    config.initial_origin = Some("https://example.com".into());
    let builder = Client::builder().http2_config(config);
    let http2 = builder.config.http2.as_ref();
    assert!(http2.is_some_and(|c| c.initial_origin.is_none()));
}
