#![allow(clippy::unwrap_used)]

use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};
use whitetext_security::crypto::rustcrypto::provider;
use whitetext_security::ece;

use super::{Decryption, Encryption, EncryptionError, EncryptionKey};
use crate::body::Frame;
use crate::{Body, ErrorKind};

fn key(id: &str) -> EncryptionKey {
    EncryptionKey::new(id, format!("the material of {id}")).unwrap()
}

fn encryption() -> Encryption {
    Encryption::new(provider(), key("a"))
}

fn decryption() -> Decryption {
    Decryption::new(provider(), [key("b"), key("a")])
}

fn response(status: StatusCode, coding: Option<&'static str>, body: Body) -> Response<Body> {
    let mut head = ResponseHead::new(status);
    if let Some(coding) = coding {
        let coding = HeaderValue::from_static(coding);
        head.headers.insert(HeaderName::CONTENT_ENCODING, coding);
    }
    Response::new(head, body)
}

fn request(body: Body) -> Request<Body> {
    let uri = Uri::from_bytes(b"http://example.com/").unwrap();
    Request::new(RequestHead::from_uri(Method::PUT, uri), body)
}

/// The error that ends `body`.
async fn failure(body: Body) -> ece::Error {
    match body.collect().await.unwrap_err().into_kind() {
        ErrorKind::Encryption(EncryptionError::Coding(error)) => error,
        other => unreachable!("{other:?}"),
    }
}

/// `data` in pieces of `size`, with trailers.
fn streamed(data: Vec<u8>, size: usize) -> Body {
    let (mut tx, body) = Body::channel(2);
    tokio::spawn(async move {
        for piece in data.chunks(size) {
            tx.send_data(piece).await.unwrap();
        }
        let mut trailers = HeaderMap::new();
        for name in ["content-digest", "unencoded-digest", "x-sum"] {
            trailers.insert(HeaderName::from_static(name), HeaderValue::from_static("1"));
        }
        tx.send_trailers(trailers).await.unwrap();
    });
    body
}

#[tokio::test]
async fn bodies() {
    let small = encryption().record_size(25).unwrap().padding(3).unwrap();
    let data: Vec<u8> = (0..1000u16).map(|n| n.to_be_bytes()[1]).collect();
    for encryption in [encryption(), small] {
        for len in [0, 1, 4, 5, 6, 1000] {
            let data = &data[..len];
            let whole = encryption.encrypt_body(Body::full(data)).unwrap();
            assert!(whole.length().is_some());
            let whole = whole.collect().await.unwrap();
            assert_eq!(
                whole.windows(5).filter(|w| *w == [0, 1, 2, 3, 4]).count(),
                0
            );
            let decrypted = decryption().decrypt_body(Body::full(whole));
            assert_eq!(decrypted.collect().await.unwrap(), data);

            let body = encryption.encrypt_body(streamed(data.to_vec(), 7)).unwrap();
            let mut body = decryption().decrypt_body(body);
            let (mut out, mut trailers) = (Vec::new(), None);
            while let Some(frame) = body.frame().await {
                assert!(trailers.is_none());
                match frame.unwrap() {
                    Frame::Data(data) => out.extend(data),
                    Frame::Trailers(fields) => trailers = Some(fields),
                }
            }
            assert_eq!(out, data);
            let trailers = trailers.unwrap();
            // What decrypted content has is right, but nobody else gets it.
            assert_eq!(trailers.len(), 1, "{trailers:?}");
            assert!(trailers.contains("x-sum"));
        }
    }
}

#[tokio::test]
async fn the_header_finds_the_key() {
    let encrypted = [
        0x23, 0xf2, 0x6c, 0xe6, 0x59, 0xa3, 0x5b, 0xea, 0xad, 0x91, 0xd5, 0x9b, 0x73, 0x2b, 0xde,
        0xf5, 0x00, 0x00, 0x10, 0x00, 0x00,
    ];
    // Only the header: a body that stops there is not complete.
    let body = decryption().decrypt_body(Body::full(encrypted));
    assert_eq!(failure(body).await, ece::Error::UnknownKey);
    let any = Decryption::with_lookup(provider(), |header| {
        assert_eq!((header.record_size(), header.key_id()), (4096, &b""[..]));
        Some(key("a"))
    });
    let body = any.decrypt_body(Body::full(encrypted));
    assert_eq!(failure(body).await, ece::Error::Truncated);
}

#[tokio::test]
async fn bad_content_ends_with_an_error() {
    let small = encryption().record_size(20).unwrap();
    let data = small.encrypt_body(Body::from("0123456789")).unwrap();
    let data = data.collect().await.unwrap();
    // Whole records only, so that a body stops between two.
    let cut = data[..data.len() - 20].to_vec();
    let mut body = decryption().decrypt_body(streamed(cut, 20));
    assert_eq!(body.data().await.unwrap().unwrap(), b"012");
    let mut last = None;
    while let Some(piece) = body.data().await {
        last = Some(piece);
    }
    assert!(last.unwrap().is_err());

    let mut changed = data.clone();
    *changed.last_mut().unwrap() ^= 1;
    let body = decryption().decrypt_body(Body::full(changed));
    assert_eq!(failure(body).await, ece::Error::Decrypt);
    let other = Decryption::new(provider(), [key("b")]).decrypt_body(Body::full(data.clone()));
    assert_eq!(failure(other).await, ece::Error::UnknownKey);
    let limited = decryption().max_record_size(19);
    let body = limited.decrypt_body(Body::full(data));
    assert_eq!(failure(body).await, ece::Error::RecordSizeTooLarge);
    // An error of the source comes through.
    let (tx, body) = Body::channel(1);
    drop(tx);
    let error = decryption().decrypt_body(body).collect().await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::BodyIncomplete));
}

#[tokio::test]
async fn requests() {
    let mut plain = request(Body::from("two"));
    let headers = plain.headers_mut();
    for (name, value) in [("content-encoding", "x"), ("content-digest", "x")] {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    let encrypted = encryption().encrypt_request(plain).unwrap();
    assert!(!encrypted.headers().contains("content-digest"));
    assert_eq!(encrypted.headers().get_all("content-encoding").count(), 2);
    let decrypted = decryption().decrypt_request(encrypted).unwrap();
    assert_eq!(decrypted.headers().get("content-encoding").unwrap(), "x");
    assert_eq!(decrypted.headers().get_all("content-encoding").count(), 1);
    assert_eq!(decrypted.body.collect().await.unwrap(), b"two");

    let none = encryption()
        .encrypt_request(request(Body::empty()))
        .unwrap();
    assert!(!none.headers().contains("content-encoding"));
    decryption().decrypt_request(none).unwrap();
    let plain = decryption().decrypt_request(request(Body::from("two")));
    assert_eq!(plain.err(), Some(EncryptionError::NotEncrypted));
    let both = decryption().accept_plain(true);
    let plain = both.decrypt_request(request(Body::from("two"))).unwrap();
    assert_eq!(plain.body.collect().await.unwrap(), b"two");
    // Encrypted content that cannot be decrypted is not plain.
    for (name, value) in [
        ("content-encoding", "aes128gcm, gzip"),
        ("content-range", "bytes 0-2/9"),
    ] {
        let mut odd = encryption()
            .encrypt_request(request(Body::from("two")))
            .unwrap();
        odd.headers_mut().insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
        let result = both.decrypt_request(odd);
        assert_eq!(result.err(), Some(EncryptionError::NotEncrypted), "{name}");
    }
}

#[tokio::test]
async fn responses() {
    let get = Method::GET;
    let mut plain = response(StatusCode::OK, None, Body::empty());
    for (name, value) in [
        ("etag", "\"1\""),
        ("accept-ranges", "bytes"),
        ("content-length", "0"),
    ] {
        plain.headers_mut().insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    // Empty content is encrypted too.
    let encrypted = encryption().encrypt_response(&get, plain).unwrap();
    assert!(!encrypted.body.is_empty());
    assert_eq!(encrypted.headers().get("etag").unwrap(), "W/\"1\"");
    assert_eq!(encrypted.headers().len(), 2);
    let decrypted = decryption().decrypt_response(&get, encrypted).unwrap();
    assert!(!decrypted.headers().contains("content-encoding"));
    assert_eq!(decrypted.body.collect().await.unwrap(), b"");

    let partial = StatusCode::PARTIAL_CONTENT;
    let result = encryption().encrypt_response(&get, response(partial, None, "x".into()));
    assert_eq!(result.err(), Some(EncryptionError::NotEncrypted));
    for (status, coding) in [
        (StatusCode::OK, None),
        (StatusCode::OK, Some("gzip")),
        (StatusCode::OK, Some("aes128gcm, gzip")),
        (StatusCode::BAD_REQUEST, Some("aes128gcm, gzip")),
        (partial, Some("aes128gcm")),
    ] {
        let plain = response(status, coding, Body::from("x"));
        let result = decryption().decrypt_response(&get, plain);
        assert_eq!(result.err(), Some(EncryptionError::NotEncrypted));
    }
    // What says that there is nothing, or why.
    for (method, status) in [
        (Method::HEAD, StatusCode::OK),
        (Method::GET, StatusCode::NOT_MODIFIED),
        (Method::PUT, StatusCode::NO_CONTENT),
        (Method::POST, StatusCode::RESET_CONTENT),
        (Method::GET, StatusCode::NOT_FOUND),
    ] {
        let plain = response(status, None, Body::empty());
        decryption().decrypt_response(&method, plain).unwrap();
    }
    // A tunnel is no content.
    let tunnel = response(StatusCode::OK, None, Body::channel(1).1);
    let tunnel = encryption().encrypt_response(&Method::CONNECT, tunnel);
    let tunnel = tunnel.unwrap();
    assert!(!tunnel.headers().contains("content-encoding"));
    decryption()
        .decrypt_response(&Method::CONNECT, tunnel)
        .unwrap();
    // What must not have content does not carry it out in cleartext.
    for status in [StatusCode::NO_CONTENT, StatusCode::RESET_CONTENT] {
        for body in [Body::empty(), Body::from("secret"), Body::channel(1).1] {
            let mut empty = response(status, None, body);
            let digest = HeaderName::from_static("unencoded-digest");
            let value = HeaderValue::from_static("sha-256=:x:");
            empty.headers_mut().insert(digest, value);
            let six = HeaderValue::from_static("6");
            empty.headers_mut().insert(HeaderName::CONTENT_LENGTH, six);
            let empty = encryption().encrypt_response(&get, empty).unwrap();
            assert!(empty.body.is_empty());
            for name in ["content-encoding", "content-length", "unencoded-digest"] {
                assert!(!empty.headers().contains(name), "{name}");
            }
        }
    }
    let empty = response(StatusCode::NO_CONTENT, None, Body::channel(1).1);
    decryption().decrypt_response(&get, empty).unwrap();
    let reset = response(StatusCode::RESET_CONTENT, None, Body::from("x"));
    let result = decryption().decrypt_response(&get, reset);
    assert_eq!(result.err(), Some(EncryptionError::NotEncrypted));
    let head = response(StatusCode::OK, None, Body::empty());
    let head = encryption().encrypt_response(&Method::HEAD, head).unwrap();
    assert!(head.headers().contains("content-encoding") && head.body.is_empty());
}

/// The digest of the plaintext does not go out with the encrypted content,
/// and stays with what was decrypted.
#[tokio::test]
async fn digests_of_the_plaintext() {
    let name = HeaderName::from_static("unencoded-digest");
    let digest = HeaderValue::from_static("sha-256=:x:");
    for status in [StatusCode::OK, StatusCode::NOT_MODIFIED] {
        let mut plain = response(status, None, Body::empty());
        plain.headers_mut().insert(name.clone(), digest.clone());
        let mut encrypted = encryption().encrypt_response(&Method::GET, plain).unwrap();
        assert!(!encrypted.headers().contains(&name), "{status:?}");
        encrypted.headers_mut().insert(name.clone(), digest.clone());
        let decrypted = decryption().decrypt_response(&Method::GET, encrypted);
        assert!(decrypted.unwrap().headers().contains(&name));
    }
}

#[test]
fn settings() {
    let refused = |result: Result<Encryption, ece::Error>| result.err().unwrap();
    assert_eq!(
        refused(encryption().record_size(17)),
        ece::Error::RecordSizeTooSmall
    );
    let small = encryption().record_size(20).unwrap();
    assert_eq!(refused(small.padding(3)), ece::Error::InvalidPadding);
    let long = EncryptionKey::new([0; 256], [0; 16]).unwrap_err();
    assert_eq!(long, ece::Error::KeyIdTooLong);
    assert!(!format!("{:?}", key("a")).contains("material"));
}
