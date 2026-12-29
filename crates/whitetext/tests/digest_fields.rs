//! `integrity::Integrity` with the fields of RFC 9530 only, on messages that
//! are not sent.

#![cfg(all(feature = "digest-fields", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used)]

use whitetext::integrity::{Integrity, IntegrityError};
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::digest_fields::IntegrityField;
use whitetext::{Body, ErrorKind, Method, Request, RequestHead, Uri};

/// The example of RFC 9530 Appendix B.1.
const CONTENT: &str = "{\"hello\": \"world\"}\n";
const DIGEST: &str = "sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:";

fn request(content: &'static str) -> Request<Body> {
    let uri = Uri::from_bytes(b"http://example.com/").unwrap();
    Request::new(RequestHead::from_uri(Method::PUT, uri), Body::from(content))
}

#[tokio::test]
async fn content_and_representation_digests() {
    let integrity = Integrity::new(provider())
        .require(IntegrityField::Content)
        .require(IntegrityField::Representation);
    let request = integrity.add_to_request(request(CONTENT), IntegrityField::ALL);
    for name in ["content-digest", "repr-digest"] {
        assert_eq!(request.headers().get(name).unwrap(), DIGEST, "{name}");
    }
    let request = integrity.verify_request(request);
    assert_eq!(request.body.collect().await.unwrap(), CONTENT.as_bytes());
}

#[tokio::test]
async fn other_content_does_not_match() {
    let integrity = Integrity::new(provider()).require(IntegrityField::Content);
    let (head, _) = integrity
        .add_to_request(request(CONTENT), &[IntegrityField::Content])
        .into_parts();
    let other = Request::new(head, Body::from("{}"));
    let error = integrity.verify_request(other).body.collect().await;
    assert!(matches!(
        error.unwrap_err().kind(),
        ErrorKind::Integrity(IntegrityError::Mismatch(IntegrityField::Content))
    ));
}
