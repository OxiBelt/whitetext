#![allow(clippy::unwrap_used, clippy::panic)]

use std::time::Duration;

use whitetext_core::sf::Key;
use whitetext_core::{
    Authority, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    Scheme, StatusCode, Uri,
};
use whitetext_security::crypto::rustcrypto::provider;
use whitetext_security::crypto::{
    HashAlgorithm, HmacKey, PrivateKeyFormat, SignatureAlgorithm, SigningKey,
};
use whitetext_security::signatures::{
    ACCEPT_SIGNATURE, Algorithm, ComponentId, Derived, Error, SIGNATURE, SIGNATURE_INPUT,
};

use super::{MessageSignatureError, MessageSigner, MessageVerifier, VerifyKeys};
use crate::{Body, ErrorKind};

fn key(seed: u8) -> Box<dyn SigningKey> {
    let ed25519 = provider().signature(SignatureAlgorithm::Ed25519).unwrap();
    ed25519
        .signing_key(PrivateKeyFormat::Raw, &[seed; 32])
        .unwrap()
}

fn hmac() -> HmacKey {
    HmacKey::new(provider().hash(HashAlgorithm::Sha256).unwrap(), &[3; 32])
}

fn signer() -> MessageSigner {
    MessageSigner::new(provider(), key(1)).keyid("one")
}

fn verifier() -> MessageVerifier {
    let keys = VerifyKeys::new()
        .with_key("one", key(1).verifying_key())
        .with_hmac("shared", hmac());
    MessageVerifier::new(provider(), keys)
}

fn request(method: Method, content: &'static str) -> Request<Body> {
    let uri = Uri::from_bytes(b"https://example.com/orders?id=1").unwrap();
    let mut head = RequestHead::from_uri(method, uri);
    let name = HeaderName::CONTENT_TYPE;
    head.headers
        .insert(name, HeaderValue::from_static("text/plain"));
    Request::new(head, Body::from(content))
}

fn response(status: StatusCode, content: &'static str) -> Response<Body> {
    Response::new(ResponseHead::new(status), Body::from(content))
}

fn covered(headers: &whitetext_core::HeaderMap) -> String {
    let value = headers.get(SIGNATURE_INPUT).unwrap();
    let value = String::from_utf8(value.as_bytes().to_vec()).unwrap();
    value[..=value.find(')').unwrap()].to_owned()
}

/// The error that `result` failed with in the sans-I/O layer.
fn cause<T>(result: Result<T, MessageSignatureError>) -> Error {
    match result.err().unwrap() {
        MessageSignatureError::Signature(error) => error,
        other => panic!("{other}"),
    }
}

#[tokio::test]
async fn requests_pass_with_their_content() {
    let signed = signer().sign_request(request(Method::POST, "two")).unwrap();
    assert_eq!(
        covered(signed.headers()),
        r#"sig1=("@method" "@target-uri" "content-digest" "content-type")"#
    );
    let (request, verified) = verifier().verify_request(signed).unwrap();
    assert_eq!(verified.params().keyid(), Some("one"));
    assert_eq!(verified.algorithm(), Algorithm::Ed25519);
    assert_eq!(request.body.collect().await.unwrap(), b"two");
}

#[tokio::test]
async fn a_request_without_content_cannot_get_any() {
    let signed = signer().sign_request(request(Method::GET, "")).unwrap();
    assert!(!signed.headers().contains("content-digest"));
    let (head, body) = signed.into_parts();
    verifier()
        .verify_request(Request::new(head.clone(), body))
        .unwrap();
    // On its own, and with a digest that is not signed.
    let mut digested = head.clone();
    let digest = signer().sign_request(request(Method::GET, "new")).unwrap();
    let digest = digest.headers().get("content-digest").unwrap().clone();
    digested
        .headers
        .insert(HeaderName::from_static("content-digest"), digest);
    for head in [head, digested] {
        let result = verifier().verify_request(Request::new(head, Body::from("new")));
        assert_eq!(
            cause(result),
            Error::MissingRequiredComponent("\"content-digest\"".into())
        );
    }
}

#[tokio::test]
async fn changed_messages_are_refused() {
    let signed = signer().sign_request(request(Method::POST, "two")).unwrap();
    let (head, _) = signed.into_parts();

    // Other content is noticed at its end, and none at once.
    let other = Request::new(head.clone(), Body::from("six"));
    let (other, _) = verifier().verify_request(other).unwrap();
    let error = other.body.collect().await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Integrity(_)));
    let none = Request::new(head.clone(), Body::empty());
    assert_eq!(
        verifier().verify_request(none).err(),
        Some(MessageSignatureError::ContentNotCovered)
    );

    let mut changes: Vec<RequestHead> = vec![head.clone(); 4];
    changes[0].method = Method::PUT;
    changes[1].path = Some("/orders?id=2".parse().unwrap());
    changes[2].scheme = Some(Scheme::HTTP);
    changes[3].headers.insert(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("text/html"),
    );
    for head in changes {
        let result = verifier().verify_request(Request::new(head, Body::from("two")));
        assert_eq!(cause(result), Error::BadSignature);
    }
}

#[tokio::test]
async fn streamed_content_needs_a_digest() {
    let (_tx, body) = Body::channel(1);
    let (mut head, _) = request(Method::POST, "").into_parts();
    let streamed = Request::new(head.clone(), body);
    assert_eq!(
        signer().sign_request(streamed).err(),
        Some(MessageSignatureError::StreamedContent)
    );

    let digest = signer().sign_request(request(Method::POST, "two")).unwrap();
    let digest = digest.headers().get("content-digest").unwrap().clone();
    head.headers
        .insert(HeaderName::from_static("content-digest"), digest);
    let (mut tx, body) = Body::channel(1);
    let signed = signer().sign_request(Request::new(head, body)).unwrap();
    let (request, _) = verifier().verify_request(signed).unwrap();
    tokio::spawn(async move {
        tx.send_data("tw").await.unwrap();
        tx.send_data("o").await.unwrap();
        tx.finish();
    });
    assert_eq!(request.body.collect().await.unwrap(), b"two");
}

/// A digest that only the trailers have does not stand in for the signed
/// one.
#[tokio::test]
async fn an_unusable_digest_is_refused() {
    let (mut head, _) = request(Method::POST, "").into_parts();
    head.headers.insert(
        HeaderName::from_static("content-digest"),
        HeaderValue::from_static("md5=:AAAAAAAAAAAAAAAAAAAAAA==:"),
    );
    let signed = signer()
        .sign_request(Request::new(head, Body::from("two")))
        .unwrap();
    assert_eq!(
        verifier().verify_request(signed).err(),
        Some(MessageSignatureError::ContentNotCovered)
    );
}

#[tokio::test]
async fn responses_are_bound_to_their_request() {
    let (asked, _) = request(Method::GET, "").into_parts();
    let signed = signer()
        .sign_response(&asked, response(StatusCode::OK, "three"))
        .unwrap();
    assert_eq!(
        covered(signed.headers()),
        r#"sig1=("@status" "@method";req "@target-uri";req "content-digest")"#
    );
    let (head, body) = signed.into_parts();
    let (response, _) = verifier()
        .verify_response(&asked, Response::new(head.clone(), body))
        .unwrap();
    assert_eq!(response.body.collect().await.unwrap(), b"three");

    let mut other = asked.clone();
    other.path = Some("/orders?id=2".parse().unwrap());
    let result = verifier().verify_response(&other, Response::new(head, Body::from("three")));
    assert_eq!(cause(result), Error::BadSignature);
}

#[tokio::test]
async fn responses_without_content_need_no_digest() {
    for (method, status) in [
        (Method::HEAD, StatusCode::OK),
        (Method::GET, StatusCode::NOT_MODIFIED),
        (Method::DELETE, StatusCode::NO_CONTENT),
    ] {
        let (asked, _) = request(method, "").into_parts();
        // A service may answer `HEAD` as it answers `GET`.
        let signed = signer()
            .sign_response(&asked, response(status, "never sent"))
            .unwrap();
        assert!(!signed.headers().contains("content-digest"));
        let (head, _) = signed.into_parts();
        verifier()
            .verify_response(&asked, Response::new(head, Body::empty()))
            .unwrap();
    }
    // The digest of what `GET` gets is signed, and not that of nothing.
    let (asked, _) = request(Method::HEAD, "").into_parts();
    let (mut head, _) = response(StatusCode::OK, "").into_parts();
    let digest = signer().sign_request(request(Method::POST, "two")).unwrap();
    let digest = digest.headers().get("content-digest").unwrap().clone();
    head.headers
        .insert(HeaderName::from_static("content-digest"), digest);
    let signed = signer()
        .sign_response(&asked, Response::new(head, Body::empty()))
        .unwrap();
    assert!(covered(signed.headers()).contains("content-digest"));
    verifier().verify_response(&asked, signed).unwrap();
}

#[tokio::test]
async fn a_request_can_ask_for_its_signature() {
    let (mut asked, _) = request(Method::GET, "").into_parts();
    let label = Key::new("mine").unwrap();
    let verifier = verifier().label(label);
    let wanted = verifier.accept_signature_for_response(&asked.method);
    let wanted = wanted.unwrap();
    assert_eq!(
        wanted,
        "mine=(\"@status\" \"@method\";req \"@target-uri\";req \"content-digest\");created"
    );
    asked.headers.insert(ACCEPT_SIGNATURE, wanted);
    let signed = signer()
        .sign_response(&asked, response(StatusCode::OK, "three"))
        .unwrap();
    assert!(covered(signed.headers()).starts_with("mine=("));
    verifier.verify_response(&asked, signed).unwrap();

    // Not with another key, algorithm or tag, or with an end that the
    // signer does not give.
    let all = r#"("@status" "@method";req "@target-uri";req "content-digest")"#;
    for wanted in [
        format!(r#"mine={all};keyid="two""#),
        format!(r#"mine={all};alg="hmac-sha256""#),
        format!(r#"mine={all};tag="x""#),
        format!("mine={all};expires"),
        "mine=1".to_owned(),
    ] {
        let value = HeaderValue::from_bytes(wanted.as_bytes()).unwrap();
        asked.headers.insert(ACCEPT_SIGNATURE, value);
        let signed = signer()
            .sign_response(&asked, response(StatusCode::OK, "three"))
            .unwrap();
        assert!(covered(signed.headers()).starts_with("sig1=("), "{wanted}");
        assert_eq!(signed.headers().get_all(SIGNATURE).count(), 1);
    }
    // Not for less than the signer signs.
    let less = HeaderValue::from_static(r#"mine=("@status")"#);
    asked.headers.insert(ACCEPT_SIGNATURE, less);
    let signed = signer()
        .sign_response(&asked, response(StatusCode::OK, "three"))
        .unwrap();
    assert_eq!(covered(signed.headers()), format!("mine={all}"));
    let more = format!(r#"mine={};nonce="n-1";keyid="one""#, all);
    let value = HeaderValue::from_bytes(more.as_bytes()).unwrap();
    asked.headers.insert(ACCEPT_SIGNATURE, value);
    let signed = signer()
        .sign_response(&asked, response(StatusCode::OK, "three"))
        .unwrap();
    let (_, verified) = verifier.verify_response(&asked, signed).unwrap();
    assert_eq!(verified.params().nonce(), Some("n-1"));
}

#[tokio::test]
async fn settings_of_the_signer() {
    let signer = MessageSigner::new(provider(), hmac())
        .keyid("shared")
        .label(Key::new("app").unwrap())
        .tag("orders")
        .nonce(true)
        .name_algorithm(true)
        .expires_after(Duration::from_secs(60))
        .components([ComponentId::derived(Derived::Authority)])
        .if_present([ComponentId::field("x-id")]);
    let mut unsigned = request(Method::POST, "two");
    unsigned.headers_mut().insert(
        HeaderName::from_static("x-id"),
        HeaderValue::from_static("7"),
    );
    let signed = signer.sign_request(unsigned).unwrap();
    assert_eq!(
        covered(signed.headers()),
        r#"app=("@authority" "content-digest" "content-type" "x-id")"#
    );
    // Its label is taken.
    let (head, body) = signed.into_parts();
    let again = signer.sign_request(Request::new(head.clone(), Body::from("two")));
    assert!(matches!(again, Err(MessageSignatureError::LabelInUse(_))));

    let verifier = verifier()
        .required([ComponentId::derived(Derived::Authority)])
        .tag("orders");
    let other = verifier.clone().tag("billing");
    let copy = Request::new(head.clone(), Body::from("two"));
    assert_eq!(cause(other.verify_request(copy)), Error::TagMismatch);
    let (_, verified) = verifier.verify_request(Request::new(head, body)).unwrap();
    let params = verified.params();
    assert_eq!(params.alg(), Some("hmac-sha256"));
    assert_eq!(params.nonce().unwrap().len(), 32);
    assert_eq!(
        params.expires().unwrap() - params.created().unwrap(),
        60,
        "{params:?}"
    );
}

#[tokio::test]
async fn settings_of_the_verifier() {
    let signed = || signer().sign_request(request(Method::GET, "")).unwrap();
    let refused = |verifier: MessageVerifier| cause(verifier.verify_request(signed()));
    assert_eq!(
        refused(verifier().algorithms(&[Algorithm::HmacSha256])),
        Error::AlgorithmNotAllowed
    );
    assert_eq!(
        refused(verifier().label(Key::new("app").unwrap())),
        Error::MissingSignature
    );
    assert_eq!(
        refused(MessageVerifier::new(provider(), VerifyKeys::new())),
        Error::UnknownKey
    );
    let keys = VerifyKeys::new().with_key("one", key(2).verifying_key());
    assert_eq!(
        refused(MessageVerifier::new(provider(), keys)),
        Error::BadSignature
    );
    let unsigned = verifier().verify_request(request(Method::GET, ""));
    assert_eq!(cause(unsigned), Error::MissingSignature);

    // Without content, on both sides.
    let signed = signer()
        .cover_content(false)
        .sign_request(request(Method::POST, "two"))
        .unwrap();
    assert!(!signed.headers().contains("content-digest"));
    verifier()
        .cover_content(false)
        .verify_request(signed)
        .unwrap();
}

#[tokio::test]
async fn a_server_behind_a_gateway() {
    let signed = signer().sign_request(request(Method::GET, "")).unwrap();
    let (mut head, body) = signed.into_parts();
    head.scheme = None;
    head.authority = Some(Authority::from_bytes(b"10.0.0.7:8080").unwrap());
    let copy = Request::new(head.clone(), Body::empty());
    assert_eq!(cause(verifier().verify_request(copy)), Error::BadSignature);
    let verifier = verifier()
        .scheme(Scheme::HTTPS)
        .authority(Authority::from_bytes(b"example.com").unwrap());
    verifier.verify_request(Request::new(head, body)).unwrap();
}

/// The verifier cannot ask for a field that the response may have, but gets
/// the signer to cover it all the same.
#[tokio::test]
async fn a_request_does_not_get_less_covered() {
    let signer = signer().if_present([ComponentId::field("etag")]);
    let (mut asked, _) = request(Method::GET, "").into_parts();
    let wanted = verifier().accept_signature_for_response(&asked.method);
    asked.headers.insert(ACCEPT_SIGNATURE, wanted.unwrap());
    let etag = HeaderName::from_static("etag");
    let kind = HeaderName::CONTENT_TYPE;
    let mut unsigned = response(StatusCode::OK, "three");
    for (name, value) in [(&etag, "\"a\""), (&kind, "text/plain")] {
        let value = HeaderValue::from_static(value);
        unsigned.headers_mut().insert(name.clone(), value);
    }
    let (head, _) = signer.sign_response(&asked, unsigned).unwrap().into_parts();
    for (name, value) in [(etag, "\"b\""), (kind, "text/html")] {
        let mut changed = head.clone();
        changed
            .headers
            .insert(name.clone(), HeaderValue::from_static(value));
        let changed = Response::new(changed, Body::from("three"));
        let result = verifier().verify_response(&asked, changed);
        assert_eq!(cause(result), Error::BadSignature, "{name}");
    }
    let intact = Response::new(head, Body::from("three"));
    verifier().verify_response(&asked, intact).unwrap();
}

/// A response without content cannot have the digest that the request asks
/// for, and gets the label all the same.
#[tokio::test]
async fn empty_responses_have_the_label_asked_for() {
    let verifier = verifier().label(Key::new("mine").unwrap());
    for status in [
        StatusCode::OK,
        StatusCode::NO_CONTENT,
        StatusCode::NOT_MODIFIED,
    ] {
        let (mut asked, _) = request(Method::GET, "").into_parts();
        let wanted = verifier.accept_signature_for_response(&asked.method);
        asked.headers.insert(ACCEPT_SIGNATURE, wanted.unwrap());
        let signed = signer()
            .sign_response(&asked, response(status, ""))
            .unwrap();
        verifier.verify_response(&asked, signed).unwrap();
    }
}

#[tokio::test]
async fn a_nonce_ties_a_response_to_one_request() {
    let verifier = verifier().ask_nonce(true);
    let ask = || {
        let (mut asked, _) = request(Method::POST, "").into_parts();
        let wanted = verifier.accept_signature_for_response(&asked.method);
        asked.headers.insert(ACCEPT_SIGNATURE, wanted.unwrap());
        asked
    };
    let (first, second) = (ask(), ask());
    let sign = |asked: &RequestHead| {
        let signed = signer().sign_response(asked, response(StatusCode::OK, "three"));
        signed.unwrap()
    };
    verifier.verify_response(&first, sign(&first)).unwrap();
    // The answer to another request, one of a server that does not heed the
    // field, and one to a request that did not ask.
    let mut silent = first.clone();
    silent.headers.remove(&ACCEPT_SIGNATURE);
    for (asked, response) in [
        (&second, sign(&first)),
        (&first, sign(&silent)),
        (&silent, sign(&silent)),
    ] {
        let result = verifier.verify_response(asked, response);
        assert_eq!(result.err(), Some(MessageSignatureError::OtherNonce));
    }
    // Next to a signature that comes first and has no nonce.
    let app = signer().label(Key::new("app").unwrap());
    let signed = app
        .sign_response(&silent, response(StatusCode::OK, "three"))
        .unwrap();
    let signed = signer().sign_response(&first, signed).unwrap();
    assert!(covered(signed.headers()).starts_with("app="));
    verifier.verify_response(&first, signed).unwrap();
}
