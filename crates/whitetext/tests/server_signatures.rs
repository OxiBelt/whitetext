//! Message signatures (RFC 9421) that the server requires and makes.

#![cfg(all(feature = "h1", feature = "signatures", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used)]

use whitetext::message_signatures::{MessageSigner, MessageVerifier, VerifyKeys};
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::crypto::{PrivateKeyFormat, SignatureAlgorithm, SigningKey};
use whitetext::security::signatures::{
    ACCEPT_SIGNATURE, ComponentId, Config, Derived, RequestContext, SIGNATURE, SIGNATURE_INPUT,
    SignKey, SignatureParams, Verified, sign,
};
use whitetext::server::{RequireSignature, Service, SignResponses};
use whitetext::sf::Key;
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

fn key(seed: u8) -> Box<dyn SigningKey> {
    let ed25519 = provider().signature(SignatureAlgorithm::Ed25519).unwrap();
    ed25519
        .signing_key(PrivateKeyFormat::Raw, &[seed; 32])
        .unwrap()
}

fn signer() -> MessageSigner {
    MessageSigner::new(provider(), key(1)).keyid("one")
}

fn verifier() -> MessageVerifier {
    let keys = VerifyKeys::new().with_key("one", key(1).verifying_key());
    MessageVerifier::new(provider(), keys)
}

fn request(method: Method, content: &'static str) -> Request<Body> {
    let uri = Uri::from_bytes(b"http://example.com/a").unwrap();
    Request::new(RequestHead::from_uri(method, uri), Body::from(content))
}

/// Answers with who signed and the content, or 400 if that is not good.
async fn who(request: Request<Body>, verified: Verified) -> Response<Body> {
    let keyid = verified.params().keyid().unwrap().to_owned();
    match request.body.collect().await {
        Ok(content) => {
            let content = [keyid.as_bytes(), b": ", &content].concat();
            Response::new(ResponseHead::new(StatusCode::OK), Body::from(content))
        }
        Err(_) => Response::new(ResponseHead::new(StatusCode::BAD_REQUEST), Body::empty()),
    }
}

#[tokio::test]
async fn signed_requests_reach_the_service() {
    let service = RequireSignature::new(verifier(), who);
    let signed = signer().sign_request(request(Method::POST, "two")).unwrap();
    let (head, body) = signed.into_parts();
    let response = service.call(Request::new(head.clone(), body)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.body.collect().await.unwrap(), b"one: two");
    let response = service.call(Request::new(head, Body::from("six"))).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn others_are_told_what_to_sign() {
    let service = RequireSignature::new(verifier(), who);
    for (method, content, digest) in [
        (Method::GET, "", ""),
        (Method::POST, "two", " \"content-digest\""),
    ] {
        let response = service.call(request(method, content)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response.headers().get(ACCEPT_SIGNATURE).unwrap(),
            format!("sig1=(\"@method\" \"@target-uri\"{digest});created").as_str()
        );
        assert!(response.body.is_empty());
    }
}

#[tokio::test]
async fn nonces_are_accepted_once() {
    let service = RequireSignature::new(verifier(), who).unique_nonces(8);
    let without = signer().sign_request(request(Method::GET, "")).unwrap();
    assert_eq!(service.call(without).await.status(), StatusCode::FORBIDDEN);
    let signer = signer().nonce(true);
    for _ in 0..3 {
        let signed = signer.sign_request(request(Method::GET, "")).unwrap();
        let again = Request::new(signed.head.clone(), Body::empty());
        assert_eq!(service.call(signed).await.status(), StatusCode::OK);
        assert_eq!(service.call(again).await.status(), StatusCode::FORBIDDEN);
    }
}

/// The nonces of one signer are not those of another, and mean the same
/// whatever the time of the signature is.
#[tokio::test]
async fn nonces_belong_to_a_key() {
    let keys = VerifyKeys::new()
        .with_key("one", key(1).verifying_key())
        .with_key("two", key(2).verifying_key());
    let service = RequireSignature::new(MessageVerifier::new(provider(), keys), who);
    let service = service.unique_nonces(8);
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let now = i64::try_from(now).unwrap();
    for (keyid, seed, created, status) in [
        ("one", 1, now, StatusCode::OK),
        ("two", 2, now, StatusCode::OK),
        ("one", 1, now, StatusCode::FORBIDDEN),
        ("one", 1, now - 1, StatusCode::FORBIDDEN),
    ] {
        let mut request = request(Method::GET, "");
        let components = [Derived::Method, Derived::TargetUri].map(ComponentId::derived);
        let params = SignatureParams::new(components)
            .with_created(created)
            .with_nonce("n")
            .with_keyid(keyid);
        let context = RequestContext::new(&request.head);
        let label = Key::new("sig1").unwrap();
        let key = key(seed);
        let key = SignKey::Asymmetric(&*key);
        let signed = sign(&context.into(), label, params, key, &Config::new()).unwrap();
        let (input, signature) = (signed.signature_input(), signed.signature());
        let headers = request.headers_mut();
        headers.insert(SIGNATURE_INPUT, input.unwrap());
        headers.insert(SIGNATURE, signature.unwrap());
        assert_eq!(service.call(request).await.status(), status, "{keyid}");
    }
}

async fn answer(request: Request<Body>) -> Response<Body> {
    let head = ResponseHead::new(StatusCode::OK);
    if request.head.method != Method::POST {
        return Response::new(head, Body::from("three"));
    }
    let (tx, body) = Body::channel(1);
    tx.finish();
    Response::new(head, body)
}

#[tokio::test]
async fn responses_are_signed() {
    let service = SignResponses::new(signer(), answer);
    let asked = request(Method::GET, "");
    let head = asked.head.clone();
    let response = service.call(asked).await;
    assert_eq!(
        response.headers().get(HeaderName::VARY).unwrap(),
        "accept-signature"
    );
    let (response, _) = verifier().verify_response(&head, response).unwrap();
    assert_eq!(response.body.collect().await.unwrap(), b"three");

    let mut asked = request(Method::GET, "");
    let wanted = "x=(\"@status\" \"vary\" \"content-digest\" \"@method\";req \"@target-uri\";req)";
    asked
        .head
        .headers
        .insert(ACCEPT_SIGNATURE, HeaderValue::from_static(wanted));
    let response = service.call(asked).await;
    let input = response.headers().get(SIGNATURE_INPUT).unwrap();
    assert!(input.as_bytes().starts_with(wanted.as_bytes()));
}

#[tokio::test]
async fn what_cannot_be_signed_is_not_sent() {
    let service = SignResponses::new(signer(), answer);
    let asked = request(Method::POST, "");
    let head = asked.head.clone();
    let response = service.call(asked).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    verifier().verify_response(&head, response).unwrap();

    let service = SignResponses::new(signer().cover_content(false), answer);
    let response = service.call(request(Method::POST, "")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains(SIGNATURE));

    // A component that no response has.
    let odd = signer().components([ComponentId::derived(Derived::Method)]);
    let response = SignResponses::new(odd, answer)
        .call(request(Method::GET, ""))
        .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!response.headers().contains(SIGNATURE));
}
