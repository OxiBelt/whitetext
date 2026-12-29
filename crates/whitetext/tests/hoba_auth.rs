//! HOBA authentication (RFC 7486) between `client::HobaAuthenticator` and
//! `server::RequireHoba`.

#![cfg(all(feature = "h1", feature = "hoba", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used)]

mod hoba_key;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use whitetext::auth::{Challenge, Credentials};
use whitetext::client::{Client, HobaAuthenticator, ProtectionSpace};
use whitetext::security::crypto::VerifyingKey;
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::hoba::{ClientResult, Error, HobaChallenge, hashed_kid};
use whitetext::server::{HobaChallenges, RequireHoba, Server, Service};
use whitetext::{
    Authority, Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

const ORIGIN: &str = "http://example.com:80";
const SECRET: [u8; 32] = [3; 32];

fn verifying_key() -> Arc<dyn VerifyingKey> {
    hoba_key::key().verifying_key().into()
}

fn challenges(origin: &str) -> HobaChallenges {
    HobaChallenges::new(provider(), &SECRET, origin).unwrap()
}

/// A service that knows the one key and answers with whose it is.
fn service(challenges: impl Into<Arc<HobaChallenges>>) -> impl Service {
    let key = verifying_key();
    let kid = hashed_kid(provider(), &*key).unwrap();
    RequireHoba::new(
        challenges,
        move |given: &str| (given == kid).then(|| ("ada", Arc::clone(&key))),
        |request: Request<Body>, user: &'static str| async move {
            let content = request.body.collect().await.unwrap();
            let content = [user.as_bytes(), b" ", &content].concat();
            Response::new(ResponseHead::new(StatusCode::OK), Body::from(content))
        },
    )
}

fn request(authorization: Option<&Credentials>) -> Request<Body> {
    let uri = Uri::from_bytes(b"http://example.com/").unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    if let Some(credentials) = authorization {
        let value = credentials.to_header_value();
        head.headers.insert(HeaderName::AUTHORIZATION, value);
    }
    Request::new(head, Body::empty())
}

/// The challenge of a 401 response.
fn challenge(response: &Response<Body>) -> HobaChallenge {
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let value = response.headers().get("www-authenticate").unwrap();
    let mut challenges = Challenge::parse_list(value.as_bytes()).unwrap();
    assert_eq!(challenges.len(), 1);
    HobaChallenge::parse(&challenges.pop().unwrap()).unwrap()
}

fn sign(origin: &str, challenge: &HobaChallenge) -> Credentials {
    let key = hoba_key::key();
    let kid = hashed_kid(provider(), &*key.verifying_key()).unwrap();
    let result = ClientResult::sign(provider(), &*key, &kid, origin, challenge);
    result.unwrap().to_credentials().unwrap()
}

#[tokio::test]
async fn a_challenge_takes_one_signature() {
    let service = service(challenges(ORIGIN).realm("notes").unwrap());
    let first = challenge(&service.call(request(None)).await);
    let second = challenge(&service.call(request(None)).await);
    assert_ne!(first.challenge(), second.challenge());
    assert_eq!((first.max_age(), first.realm()), (0, Some(&b"notes"[..])));
    let credentials = sign(ORIGIN, &first);
    let response = service.call(request(Some(&credentials))).await;
    assert_eq!(response.status(), StatusCode::OK);
    // Neither the same signature nor another one.
    for again in [&credentials, &sign(ORIGIN, &first)] {
        let response = service.call(request(Some(again))).await;
        assert_ne!(challenge(&response).challenge(), first.challenge());
    }
    let response = service.call(request(Some(&sign(ORIGIN, &second)))).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn refused_signatures() {
    let service = service(challenges(ORIGIN));
    let fresh = challenge(&service.call(request(None)).await);
    // Of another origin, or a challenge that this server did not make.
    let other = challenges("http://example.com:81");
    let other = challenge(&self::service(other).call(request(None)).await);
    let made_up = HobaChallenge::with_challenge("AAAA", 0).unwrap();
    let secret = HobaChallenges::new(provider(), &[4; 32], ORIGIN).unwrap();
    let secret = challenge(&self::service(secret).call(request(None)).await);
    for credentials in [
        sign("https://example.com:80", &fresh),
        sign("http://example.com:81", &other),
        sign(ORIGIN, &made_up),
        sign(ORIGIN, &secret),
        Credentials::parse(b"Basic YTpi").unwrap(),
        Credentials::parse(b"HOBA result=\"a.b.c.dddd\"").unwrap(),
    ] {
        let response = service.call(request(Some(&credentials))).await;
        challenge(&response);
    }
    // A failure does not use the challenge up: anyone can make one.
    let response = service.call(request(Some(&sign(ORIGIN, &fresh)))).await;
    assert_eq!(response.status(), StatusCode::OK);
    for malformed in ["HOBA", "HOBA result=\"a.b.c\"", "HOBA result=\"a.b.c.d\""] {
        let malformed = Credentials::parse(malformed.as_bytes()).unwrap();
        let response = service.call(request(Some(&malformed))).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let mut twice = request(Some(&sign(ORIGIN, &made_up)));
    let value = HeaderValue::from_static("Basic YTpi");
    twice.headers_mut().append(HeaderName::AUTHORIZATION, value);
    let response = service.call(twice).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// A signature for one host is of no use at another one behind the same
/// server (§3).
#[tokio::test]
async fn requests_to_other_hosts() {
    let strict = service(challenges(ORIGIN));
    let any = |challenges| {
        let key = verifying_key();
        let ok = |_: Request<Body>, _: ()| async {
            Response::new(ResponseHead::new(StatusCode::OK), Body::empty())
        };
        RequireHoba::new(challenges, move |_: &str| Some(((), Arc::clone(&key))), ok).any_host(true)
    };
    let any = any(challenges(ORIGIN));
    for (host, same) in [
        ("EXAMPLE.com", true),
        ("example.com:80", true),
        ("example.com:", true),
        ("example.com:443", false),
        ("other.example", false),
    ] {
        let to = |credentials: &Credentials| {
            let mut request = request(Some(credentials));
            request.head.authority = Some(Authority::from_bytes(host.as_bytes()).unwrap());
            request
        };
        let fresh = challenge(&strict.call(request(None)).await);
        let response = strict.call(to(&sign(ORIGIN, &fresh))).await;
        assert_eq!(response.status() == StatusCode::OK, same, "{host}");
        let fresh = challenge(&any.call(request(None)).await);
        let response = any.call(to(&sign(ORIGIN, &fresh))).await;
        assert_eq!(response.status(), StatusCode::OK, "{host}");
    }
    let fresh = challenge(&strict.call(request(None)).await);
    let mut nowhere = request(Some(&sign(ORIGIN, &fresh)));
    nowhere.head.authority = None;
    challenge(&strict.call(nowhere).await);
}

#[tokio::test]
async fn times_and_limits() {
    let expired = service(challenges(ORIGIN).lifetime(Duration::ZERO));
    let first = challenge(&expired.call(request(None)).await);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    challenge(&expired.call(request(Some(&sign(ORIGIN, &first)))).await);

    // With room for one, an unused challenge that is not younger than a
    // forgotten one is refused.
    for (max, status) in [(1, StatusCode::UNAUTHORIZED), (2, StatusCode::OK)] {
        let server = service(challenges(ORIGIN).max_used(max));
        let unused = challenge(&server.call(request(None)).await);
        let forgotten = challenge(&server.call(request(None)).await);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let younger = challenge(&server.call(request(None)).await);
        for (challenge, expected) in [
            (&forgotten, StatusCode::OK),
            (&younger, StatusCode::OK),
            (&unused, status),
            (&forgotten, StatusCode::UNAUTHORIZED),
            (&younger, StatusCode::UNAUTHORIZED),
        ] {
            let request = request(Some(&sign(ORIGIN, challenge)));
            let response = server.call(request).await;
            assert_eq!(response.status(), expected, "room for {max}");
        }
    }

    let error = HobaChallenges::new(provider(), &SECRET, "https://example.com");
    assert_eq!(error.err(), Some(Error::InvalidOrigin));
    let error = HobaChallenges::new(provider(), &[1; 8], ORIGIN);
    assert_eq!(error.err(), Some(Error::WeakSecret));
}

/// The `Authorization` of the requests that a server got.
type Seen = Arc<Mutex<Vec<Option<HeaderValue>>>>;

/// A server on loopback, whose origin the challenges have.
async fn serve(settings: impl FnOnce(HobaChallenges) -> HobaChallenges) -> (String, Seen) {
    serve_as(Arc::default(), settings).await
}

/// The same, which knows none of its challenges while it is `forgetful`.
async fn serve_as(
    forgetful: Arc<AtomicBool>,
    settings: impl FnOnce(HobaChallenges) -> HobaChallenges,
) -> (String, Seen) {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", server.local_addr().unwrap());
    let service = Arc::new(service(settings(challenges(&origin))));
    let seen = Seen::default();
    let log = Arc::clone(&seen);
    tokio::spawn(server.serve(move |mut request: Request<Body>| {
        let value = request.headers().get(HeaderName::AUTHORIZATION).cloned();
        log.lock().unwrap().push(value);
        if forgetful.load(Ordering::Relaxed) {
            request.headers_mut().remove(HeaderName::AUTHORIZATION);
        }
        let service = Arc::clone(&service);
        async move { service.call(request).await }
    }));
    (origin, seen)
}

fn authenticator(space: ProtectionSpace) -> HobaAuthenticator {
    HobaAuthenticator::new(provider(), space, hoba_key::key())
        .unwrap()
        .allow_insecure_http(true)
}

async fn post(client: &Client, origin: &str) -> Response<Body> {
    let uri = Uri::from_bytes(origin.as_bytes()).unwrap();
    let head = RequestHead::from_uri(Method::POST, uri);
    let request = Request::new(head, Body::from("note"));
    client.request(request).await.unwrap()
}

#[tokio::test]
async fn the_client_answers() {
    let (origin, seen) = serve(|c| c.realm("notes").unwrap()).await;
    let space = ProtectionSpace::new(&origin).unwrap();
    // Single use: nothing to send before the server asks.
    let authenticator_ = authenticator(space.clone()).preemptive(true);
    let client = Client::builder().authenticator(authenticator_).build();
    for _ in 0..2 {
        let response = post(&client, &origin).await;
        assert_eq!(response.body.collect().await.unwrap(), b"ada note");
    }
    let log = Arc::clone(&seen);
    let seen = std::mem::take(&mut *seen.lock().unwrap());
    let sent: Vec<bool> = seen.iter().map(Option::is_some).collect();
    assert_eq!(sent, [false, true, false, true]);

    // A key that the server does not know is refused once.
    let unknown = authenticator(space.clone()).with_kid("b3RoZXI").unwrap();
    assert_eq!(unknown.kid(), "b3RoZXI");
    // Of another realm, or only over TLS.
    let realm = authenticator(space.clone().with_realm("mail"));
    let secure = authenticator(space).allow_insecure_http(false);
    for (authenticator, requests) in [(unknown, 2), (realm, 1), (secure, 1)] {
        let client = Client::builder().authenticator(authenticator).build();
        let response = post(&client, &origin).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(log.lock().unwrap().drain(..).count(), requests);
    }
}

#[tokio::test]
async fn preemptive() {
    let (origin, seen) = serve(|c| c.max_age(60)).await;
    let space = ProtectionSpace::new(&origin).unwrap();
    for (preemptive, requests) in [(false, 6), (true, 4)] {
        let authenticator = authenticator(space.clone()).preemptive(preemptive);
        let client = Client::builder().authenticator(authenticator).build();
        for _ in 0..3 {
            assert_eq!(post(&client, &origin).await.status(), StatusCode::OK);
        }
        let seen = std::mem::take(&mut *seen.lock().unwrap());
        assert_eq!(seen.len(), requests);
    }

    // The half of a short time is soon over.
    let (origin, seen) = serve(|c| c.max_age(1)).await;
    let space = ProtectionSpace::new(&origin).unwrap();
    let client = Client::builder()
        .authenticator(authenticator(space).preemptive(true))
        .build();
    assert_eq!(post(&client, &origin).await.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(post(&client, &origin).await.status(), StatusCode::OK);
    assert_eq!(seen.lock().unwrap().len(), 4);
}

/// What the server refuses is not sent again before it asks.
#[tokio::test]
async fn refused_credentials_are_dropped() {
    let forgetful = Arc::new(AtomicBool::new(false));
    let (origin, seen) = serve_as(Arc::clone(&forgetful), |c| c.max_age(60)).await;
    let space = ProtectionSpace::new(&origin).unwrap();
    let sent = || -> Vec<bool> {
        let seen = std::mem::take(&mut *seen.lock().unwrap());
        seen.iter().map(Option::is_some).collect()
    };
    // The answer is refused.
    let unknown = authenticator(space.clone()).with_kid("b3RoZXI").unwrap();
    let client = Client::builder()
        .authenticator(unknown.preemptive(true))
        .build();
    for _ in 0..2 {
        let response = post(&client, &origin).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(sent(), [false, true, false, true]);

    // What was kept is refused, and the request cannot be sent again.
    let kept = authenticator(space).preemptive(true);
    let client = Client::builder().authenticator(kept).build();
    assert_eq!(post(&client, &origin).await.status(), StatusCode::OK);
    forgetful.store(true, Ordering::Relaxed);
    for _ in 0..2 {
        let (tx, body) = Body::channel(1);
        tx.finish();
        let uri = Uri::from_bytes(origin.as_bytes()).unwrap();
        let head = RequestHead::from_uri(Method::POST, uri);
        let response = client.request(Request::new(head, body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(sent(), [false, true, true, false]);
}

#[test]
fn settings() {
    let space = ProtectionSpace::new("https://example.com").unwrap();
    let key = hoba_key::key();
    let authenticator = HobaAuthenticator::new(provider(), space, Arc::clone(&key)).unwrap();
    let kid = hashed_kid(provider(), &*key.verifying_key()).unwrap();
    assert_eq!(authenticator.kid(), kid);
    assert!(authenticator.space().is_secure());
    let shown = format!("{authenticator:?}");
    assert!(shown.contains(&kid), "{shown}");
    assert_eq!(authenticator.with_kid("a.b").err(), Some(Error::Malformed));
}
