//! Message signatures (RFC 9421) of the client: requests that it signs and
//! responses whose signatures it checks, against a server that does the
//! opposite.

#![cfg(all(feature = "h1", feature = "signatures", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use whitetext::client::{Builder, Client, ProtectionSpace};
use whitetext::message_signatures::{
    MessageSignatureError, MessageSigner, MessageVerifier, VerifyKeys,
};
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::crypto::{PrivateKeyFormat, SignatureAlgorithm, SigningKey};
use whitetext::security::signatures::{Error, SIGNATURE};
use whitetext::server::Server;
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

fn key(seed: u8) -> Box<dyn SigningKey> {
    let ed25519 = provider().signature(SignatureAlgorithm::Ed25519).unwrap();
    ed25519
        .signing_key(PrivateKeyFormat::Raw, &[seed; 32])
        .unwrap()
}

fn signer(seed: u8) -> MessageSigner {
    MessageSigner::new(provider(), key(seed)).keyid(format!("key-{seed}"))
}

fn verifier(seed: u8) -> MessageVerifier {
    let keys = VerifyKeys::new().with_key(format!("key-{seed}"), key(seed).verifying_key());
    MessageVerifier::new(provider(), keys)
}

/// The path of each request and whether it had an acceptable signature.
type Seen = Arc<Mutex<Vec<(String, bool)>>>;

/// A server with key 2 that knows key 1. It answers what the request says.
async fn serve(seen: Seen) -> String {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", server.local_addr().unwrap());
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let seen = Arc::clone(&seen);
        async move {
            let head = request.head.clone();
            let path = head.path.as_ref().unwrap().as_str().to_owned();
            let checked = verifier(1).verify_request(request);
            seen.lock().unwrap().push((path.clone(), checked.is_ok()));
            let content = match checked {
                Ok((request, _)) => request.body.collect().await.unwrap(),
                Err(_) => b"unsigned".to_vec(),
            };
            let mut answer = ResponseHead::new(StatusCode::OK);
            let to = path.strip_prefix("/to?");
            if let Some(to) = to.or_else(|| path.strip_prefix("/unsigned-to?")) {
                answer.status = StatusCode::TEMPORARY_REDIRECT;
                let to = HeaderValue::from_bytes(to.as_bytes()).unwrap();
                answer.headers.insert(HeaderName::LOCATION, to);
            }
            answer.headers.insert(
                HeaderName::CACHE_CONTROL,
                HeaderValue::from_static("max-age=60"),
            );
            let response = Response::new(answer, Body::from(content));
            match path.as_str() {
                path if path.starts_with("/unsigned") => response,
                "/other-key" => signer(3).sign_response(&head, response).unwrap(),
                "/other-content" => {
                    let signed = signer(2).sign_response(&head, response).unwrap();
                    Response::new(signed.head, Body::from("changed"))
                }
                _ => signer(2).sign_response(&head, response).unwrap(),
            }
        }
    }));
    origin
}

fn client(origin: &str) -> Builder {
    let space = ProtectionSpace::new(origin).unwrap();
    Client::builder()
        .sign_requests(space.clone(), signer(1))
        .verify_responses(space, verifier(2))
}

fn post(uri: &str, body: impl Into<Body>) -> Request<Body> {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(Method::POST, uri), body.into())
}

#[tokio::test]
async fn both_ways() {
    let seen = Seen::default();
    let origin = serve(Arc::clone(&seen)).await;
    let client = client(&origin).build();
    let request = post(&format!("{origin}/a?b=c"), "two");
    let response = client.request(request).await.unwrap();
    assert!(response.headers().contains(SIGNATURE));
    assert_eq!(response.body.collect().await.unwrap(), b"two");
    let request = post(&format!("{origin}/head"), "");
    let request = Request::new(
        RequestHead {
            method: Method::HEAD,
            ..request.head
        },
        Body::empty(),
    );
    client.request(request).await.unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(*seen, [("/a?b=c".into(), true), ("/head".into(), true)]);
}

#[tokio::test]
async fn responses_without_a_good_signature_fail() {
    let origin = serve(Seen::default()).await;
    let client = client(&origin).build();
    for (path, expected) in [
        ("/unsigned", Error::MissingSignature),
        ("/other-key", Error::UnknownKey),
    ] {
        let error = client.get(&format!("{origin}{path}")).await.unwrap_err();
        let ErrorKind::Signature(MessageSignatureError::Signature(error)) = error.into_kind()
        else {
            unreachable!("{path}");
        };
        assert_eq!(error, expected, "{path}");
    }
    let request = post(&format!("{origin}/other-content"), "two");
    let response = client.request(request).await;
    let error = response.unwrap().body.collect().await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Integrity(_)));
}

#[tokio::test]
async fn a_streamed_request_is_not_sent_unsigned() {
    let seen = Seen::default();
    let origin = serve(Arc::clone(&seen)).await;
    let (tx, body) = Body::channel(1);
    tx.finish();
    let request = post(&format!("{origin}/a"), body);
    let error = client(&origin).build().request(request).await.unwrap_err();
    assert!(matches!(
        error.kind(),
        ErrorKind::Signature(MessageSignatureError::StreamedContent)
    ));
    assert!(seen.lock().unwrap().is_empty());
}

/// The signature stays with its origin, and each hop has its own.
#[cfg(feature = "redirect")]
#[tokio::test]
async fn redirects() {
    let (seen, elsewhere) = (Seen::default(), Seen::default());
    let origin = serve(Arc::clone(&seen)).await;
    let other = serve(Arc::clone(&elsewhere)).await;
    let client = client(&origin).follow_redirects(3).build();
    let request = post(&format!("{origin}/to?{origin}/b"), "two");
    client.request(request).await.unwrap();
    let request = post(&format!("{origin}/to?{other}/c"), "two");
    client.request(request).await.unwrap();
    assert!(seen.lock().unwrap().iter().all(|(_, signed)| *signed));
    assert_eq!(seen.lock().unwrap().len(), 3);
    assert_eq!(*elsewhere.lock().unwrap(), [("/c".into(), false)]);

    // Not one that somebody else may have put there.
    let request = post(&format!("{origin}/unsigned-to?{origin}/d"), "two");
    let error = client.request(request).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Signature(_)));
    assert_eq!(seen.lock().unwrap().len(), 4);
}

/// A private cache answers with what was checked when it was stored; a
/// shared one leaves signed requests alone.
#[cfg(feature = "cache")]
#[tokio::test]
async fn caches() {
    use whitetext::cache::CacheOptions;
    use whitetext::client::MemoryCache;

    for (options, sent) in [(CacheOptions::private(), 1), (CacheOptions::shared(), 2)] {
        let seen = Seen::default();
        let origin = serve(Arc::clone(&seen)).await;
        let cache = MemoryCache::new(1 << 20).with_options(options);
        let client = client(&origin).cache(cache).build();
        for _ in 0..2 {
            let response = client.get(&format!("{origin}/a")).await.unwrap();
            response.body.collect().await.unwrap();
        }
        assert_eq!(seen.lock().unwrap().len(), sent);
    }
}
