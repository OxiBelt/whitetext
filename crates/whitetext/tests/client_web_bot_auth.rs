//! The client as an agent whose requests are signed
//! (draft-ietf-webbotauth-httpsig-protocol-01), against a server that checks
//! the signatures with the sans-I/O layer.

#![cfg(all(
    feature = "h1",
    feature = "tls",
    feature = "web-bot-auth",
    feature = "rustcrypto"
))]
#![allow(clippy::unwrap_used, clippy::panic)]

mod tls_support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tls_support::Pki;
use whitetext::client::{Builder, Client};
use whitetext::message_signatures::MessageSigner;
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::crypto::{PrivateKeyFormat, SignatureAlgorithm, SigningKey};
use whitetext::security::jwk::Jwk;
use whitetext::security::signatures::{ACCEPT_SIGNATURE, ComponentId, Derived, RequestContext};
use whitetext::security::web_bot_auth::{
    AgentUrl, BotPolicy, SIGNATURE_AGENT, accept_signature, read,
};
use whitetext::server::Server;
use whitetext::sf::Key;
use whitetext::web_bot_auth::BotSigner;
use whitetext::{
    Body, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Response,
    ResponseHead, StatusCode, Uri,
};

const AGENT: &str = "https://bot.example/keys";

fn key(seed: u8) -> Box<dyn SigningKey> {
    let ed25519 = provider().signature(SignatureAlgorithm::Ed25519).unwrap();
    ed25519
        .signing_key(PrivateKeyFormat::Raw, &[seed; 32])
        .unwrap()
}

fn signer() -> BotSigner {
    BotSigner::new(provider(), key(1), AgentUrl::parse(AGENT).unwrap())
}

fn now() -> i64 {
    let now = std::time::SystemTime::now();
    let now = now.duration_since(std::time::UNIX_EPOCH).unwrap();
    now.as_secs().try_into().unwrap()
}

fn label(name: &str) -> Key {
    Key::new(name).unwrap()
}

/// The label, nonce and components of the signature of the agent in `head`,
/// if there is one.
fn verified(head: &RequestHead) -> Option<(String, Option<String>, Vec<String>)> {
    let context = RequestContext::new(head);
    let policy = BotPolicy::new(now()).with_cleartext(true);
    let mut claims = read(&context, &policy).unwrap();
    let (label, claim) = claims.pop()?;
    let claim = claim.unwrap();
    assert_eq!(claim.agent().unwrap().as_str(), AGENT);
    let jwk = Jwk::from_key(&*key(1).verifying_key()).unwrap();
    claim.verify(&context, &jwk, provider(), &policy).unwrap();
    let params = claim.params();
    let components = params.components().iter();
    Some((
        label.as_str().to_owned(),
        params.nonce().map(Into::into),
        components.map(|id| id.name().to_owned()).collect(),
    ))
}

/// The path and the label of the signature of each request.
type Log = Arc<Mutex<Vec<String>>>;

/// What the server says by path:
///
/// - `/ask` asks for a signature that covers `user-agent`, `/insist` refuses
///   those that do not, `/never` all;
/// - `/nonce` refuses signatures without the last nonce that it gave, and
///   `/fresh` those without any that do not cover `user-agent` too, and
///   gives a nonce each time;
/// - `/later` refuses signatures without its nonce with a 429 (Too Many
///   Requests) that says to wait for a second;
/// - `/key` asks for the signature of another key, `/login` does not take
///   the credentials;
/// - `/to?` redirects.
fn answer(head: &RequestHead, nonces: &mut Vec<String>) -> Response<Body> {
    let path = head.path.as_ref().unwrap();
    let signature = verified(head);
    let agent = ComponentId::header(&HeaderName::USER_AGENT);
    let mut response = ResponseHead::new(StatusCode::OK);
    let mut ask = |nonce: Option<&str>| {
        let value = accept_signature(label("ask"), [agent.clone()], nonce).unwrap();
        response.headers.insert(ACCEPT_SIGNATURE, value);
    };
    let covers = signature
        .as_ref()
        .is_some_and(|(_, _, components)| components.iter().any(|name| name == "user-agent"));
    let nonce = signature.and_then(|(_, nonce, _)| nonce);
    let is_later = nonce.as_deref() == Some("later");
    let mut status = StatusCode::OK;
    match path.path() {
        "/ask" => ask(None),
        "/insist" if !covers => {
            ask(None);
            status = StatusCode::FORBIDDEN;
        }
        "/later" if !is_later => {
            ask(Some("later"));
            let second = HeaderValue::from_static("1");
            response.headers.insert(HeaderName::RETRY_AFTER, second);
            status = StatusCode::TOO_MANY_REQUESTS;
        }
        "/never" => {
            ask(None);
            status = StatusCode::FORBIDDEN;
        }
        "/nonce" => {
            if nonce.is_none() || nonce != nonces.pop() {
                let nonce = format!("nonce-{}", nonces.len());
                ask(Some(&nonce));
                nonces.push(nonce);
                status = StatusCode::TOO_MANY_REQUESTS;
            }
        }
        "/fresh" => {
            ask(Some("fresh"));
            if !covers {
                status = StatusCode::FORBIDDEN;
            }
        }
        "/key" => {
            let value =
                HeaderValue::from_static(r#"a=("@authority");keyid="b";tag="web-bot-auth""#);
            response.headers.insert(ACCEPT_SIGNATURE, value);
            status = StatusCode::FORBIDDEN;
        }
        "/login" => {
            ask(None);
            status = StatusCode::UNAUTHORIZED;
        }
        "/to" => {
            let to = HeaderValue::from_bytes(path.query().unwrap().as_bytes()).unwrap();
            response.headers.insert(HeaderName::LOCATION, to);
            status = StatusCode::TEMPORARY_REDIRECT;
        }
        _ => {}
    }
    response.status = status;
    Response::new(response, Body::empty())
}

async fn start(tls: bool) -> (String, Log) {
    let mut builder = Server::builder();
    if tls {
        builder = builder.tls(Pki::new().server_config());
    }
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let log = Log::default();
    let seen = Arc::clone(&log);
    let nonces = Arc::new(Mutex::new(Vec::new()));
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let label = verified(&request.head).map_or("-".into(), |(label, _, _)| label);
        let path = request.head.path.as_ref().unwrap().path();
        seen.lock().unwrap().push(format!("{path} {label}"));
        let response = answer(&request.head, &mut nonces.lock().unwrap());
        async move { response }
    }));
    let scheme = if tls { "https" } else { "http" };
    (format!("{scheme}://127.0.0.1:{port}"), log)
}

fn builder() -> Builder {
    Client::builder()
        .tls(Pki::new().client_config(&[]))
        .web_bot_auth(signer())
}

async fn get(client: &Client, base: &str, target: &str) -> StatusCode {
    let uri = format!("{base}{target}");
    let response = tokio::time::timeout(Duration::from_secs(20), client.get(&uri));
    response.await.unwrap().unwrap().status()
}

fn seen(log: &Log) -> Vec<String> {
    std::mem::take(&mut log.lock().unwrap())
}

#[tokio::test]
async fn requests_over_tls_are_signed() {
    let (base, log) = start(true).await;
    let (cleartext, other_log) = start(false).await;
    let client = builder().build();
    get(&client, &base, "/a?b=c").await;
    get(&client, &cleartext, "/a").await;
    assert_eq!(seen(&log), ["/a bot"]);
    assert_eq!(seen(&other_log), ["/a -"]);
}

#[tokio::test]
async fn an_origin_gets_the_signature_that_it_asks_for() {
    let (base, log) = start(true).await;
    let client = builder().build();
    // Remembered, without a second request.
    get(&client, &base, "/ask").await;
    get(&client, &base, "/a").await;
    assert_eq!(seen(&log), ["/ask bot", "/a ask"]);
    // Refused, and sent again. The clones of a client share what they know.
    let client = builder().build();
    assert_eq!(get(&client, &base, "/insist").await, StatusCode::OK);
    let other = client.clone();
    assert_eq!(get(&other, &base, "/insist").await, StatusCode::OK);
    assert_eq!(seen(&log), ["/insist bot", "/insist ask", "/insist ask"]);
    // Refused although it was what the server asks for.
    assert_eq!(get(&client, &base, "/never").await, StatusCode::FORBIDDEN);
    assert_eq!(seen(&log), ["/never ask"]);
}

#[tokio::test]
async fn nonces_are_used_once() {
    let (base, log) = start(true).await;
    let client = builder().build();
    assert_eq!(get(&client, &base, "/nonce").await, StatusCode::OK);
    assert_eq!(get(&client, &base, "/nonce").await, StatusCode::OK);
    let first = ["/nonce bot", "/nonce ask"];
    let second = ["/nonce ask", "/nonce ask"];
    assert_eq!(seen(&log), [first, second].concat());
}

/// The request that answers a 429 waits as the server said, and is signed
/// after that; one that may not wait as long fails.
#[cfg(feature = "ratelimit")]
#[tokio::test]
async fn keeps_to_the_quotas_of_the_server() {
    use whitetext::client::RateLimits;

    let (base, log) = start(true).await;
    let client = builder().rate_limits(RateLimits::new()).build();
    let started = std::time::Instant::now();
    assert_eq!(get(&client, &base, "/later").await, StatusCode::OK);
    assert!(started.elapsed() >= Duration::from_millis(900));
    assert_eq!(seen(&log), ["/later bot", "/later ask"]);

    let limits = RateLimits::new().max_wait(Duration::ZERO);
    let client = builder().rate_limits(limits).build();
    let error = client.get(&format!("{base}/later")).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::RateLimited(_)), "{error}");
    assert_eq!(seen(&log), ["/later bot"]);
    // The nonce was not used, and is good for the next request.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(get(&client, &base, "/later").await, StatusCode::OK);
    assert_eq!(seen(&log), ["/later ask"]);
}

/// What a server asks for besides the nonce holds for later requests, also
/// for those that are not sent twice.
#[tokio::test]
async fn an_origin_that_gives_nonces_is_remembered() {
    let (base, log) = start(true).await;
    for (when_asked, first) in [(false, "/fresh bot"), (true, "/fresh -")] {
        let client = builder().web_bot_auth_when_asked(when_asked).build();
        assert_eq!(get(&client, &base, "/fresh").await, StatusCode::OK);
        assert_eq!(get(&client, &base, "/a").await, StatusCode::OK);
        for _ in 0..2 {
            let uri = Uri::from_bytes(format!("{base}/fresh").as_bytes()).unwrap();
            let head = RequestHead::from_uri(Method::POST, uri);
            let request = Request::new(head, Body::from("a"));
            let response = client.request(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
        let ask = "/fresh ask";
        assert_eq!(seen(&log), [first, ask, "/a ask", ask, ask]);
    }
}

#[tokio::test]
async fn only_when_asked() {
    let (base, log) = start(true).await;
    let client = builder().web_bot_auth_when_asked(true).build();
    get(&client, &base, "/a").await;
    assert_eq!(get(&client, &base, "/insist").await, StatusCode::OK);
    get(&client, &base, "/b").await;
    assert_eq!(seen(&log), ["/a -", "/insist -", "/insist ask", "/b ask"]);
}

#[tokio::test]
async fn some_requests_are_not_sent_again() {
    let (base, log) = start(true).await;
    let (tx, streamed) = Body::channel(1);
    tx.finish();
    for (method, body) in [(Method::PUT, streamed), (Method::POST, Body::from("a"))] {
        let client = builder().build();
        let uri = Uri::from_bytes(format!("{base}/insist").as_bytes()).unwrap();
        let request = Request::new(RequestHead::from_uri(method, uri), body);
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(seen(&log), ["/insist bot"]);
    }
    // The signer does not have the key that the server asks for.
    let client = builder().build();
    assert_eq!(get(&client, &base, "/key").await, StatusCode::FORBIDDEN);
    assert_eq!(seen(&log), ["/key bot"]);
    // Credentials can be good for one request, but may be missing.
    for (name, seen_as) in [
        (HeaderName::AUTHORIZATION, &["/login bot"][..]),
        (HeaderName::ACCEPT, &["/login bot", "/login ask"]),
    ] {
        let uri = Uri::from_bytes(format!("{base}/login").as_bytes()).unwrap();
        let mut head = RequestHead::from_uri(Method::GET, uri);
        head.headers.insert(name, HeaderValue::from_static("a"));
        let request = Request::new(head, Body::empty());
        let response = builder().build().request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(seen(&log), seen_as);
    }
}

#[cfg(feature = "redirect")]
#[tokio::test]
async fn each_hop_has_its_own_signature() {
    let (first, log) = start(true).await;
    let (second, other_log) = start(true).await;
    let (cleartext, plain_log) = start(false).await;
    let client = builder().follow_redirects(3).build();
    let target = format!("/to?{second}/to?{cleartext}/a");
    assert_eq!(get(&client, &first, &target).await, StatusCode::OK);
    assert_eq!(seen(&log), ["/to bot"]);
    assert_eq!(seen(&other_log), ["/to bot"]);
    assert_eq!(seen(&plain_log), ["/a -"]);

    // A signature that the caller made does not leave its origin.
    let client = Client::builder()
        .tls(Pki::new().client_config(&[]))
        .follow_redirects(3)
        .build();
    let uri = Uri::from_bytes(format!("{first}/to?{second}/a").as_bytes()).unwrap();
    let request = Request::new(RequestHead::from_uri(Method::GET, uri), Body::empty());
    let request = signer().sign_request(request).unwrap();
    client.request(request).await.unwrap();
    assert_eq!(seen(&log), ["/to bot"]);
    assert_eq!(seen(&other_log), ["/a -"]);
}

#[tokio::test]
async fn a_request_that_cannot_be_signed_is_not_sent() {
    let (base, log) = start(true).await;
    let uri = Uri::from_bytes(format!("{base}/a").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    let other = HeaderValue::from_static("\"https://other.example/\"");
    head.headers.insert(SIGNATURE_AGENT, other);
    let request = Request::new(head, Body::empty());
    let error = builder().build().request(request).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Signature(_)));
    assert!(seen(&log).is_empty());
}

#[tokio::test]
async fn goes_with_other_signatures() {
    let (base, log) = start(true).await;
    let space = whitetext::client::ProtectionSpace::new(&base).unwrap();
    // The server asks for the label that the other signer has.
    let other = MessageSigner::new(provider(), key(2)).label(label("ask"));
    let client = builder().sign_requests(space, other).build();
    get(&client, &base, "/ask").await;
    get(&client, &base, "/a").await;
    assert_eq!(seen(&log), ["/ask bot", "/a bot"]);
}

#[test]
fn covers_the_content() {
    let request = |body: Body| {
        let uri = Uri::from_bytes(b"https://example.com/a").unwrap();
        let mut head = RequestHead::from_uri(Method::POST, uri);
        let media_type = HeaderValue::from_static("text/plain");
        head.headers.insert(HeaderName::CONTENT_TYPE, media_type);
        Request::new(head, body)
    };
    let base = ["@method", "@authority", "@path", "@query", "content-type"];
    let signed = signer().sign_request(request(Body::from("two"))).unwrap();
    assert!(signed.headers().contains("content-digest"));
    let (_, nonce, components) = verified(&signed.head).unwrap();
    assert_eq!(nonce.unwrap().len(), 32);
    let expected = [&base[..], &["content-digest", "signature-agent"]].concat();
    assert_eq!(components, expected);

    let (_tx, body) = Body::channel(1);
    let signed = signer().sign_request(request(body)).unwrap();
    let (_, _, components) = verified(&signed.head).unwrap();
    assert_eq!(components, [&base[..], &["signature-agent"]].concat());

    // As asked, without what cannot be had.
    let mut headers = HeaderMap::new();
    let missing = accept_signature(label("a"), [ComponentId::field("missing")], None);
    let uri = accept_signature(
        label("b"),
        [ComponentId::derived(Derived::TargetUri)],
        Some("n"),
    );
    headers.append(ACCEPT_SIGNATURE, missing.unwrap());
    headers.append(ACCEPT_SIGNATURE, uri.unwrap());
    let signer = signer().nonce(false).cover_content(false);
    let signed = signer
        .answer_request(&headers, request(Body::from("two")))
        .unwrap();
    assert!(!signed.headers().contains("content-digest"));
    let (label, nonce, components) = verified(&signed.head).unwrap();
    assert_eq!((label.as_str(), nonce.as_deref()), ("b", Some("n")));
    assert_eq!(
        components,
        [&base[..], &["@target-uri", "signature-agent"]].concat()
    );
    let signed = signer.answer_request(&HeaderMap::new(), request(Body::empty()));
    assert_eq!(verified(&signed.unwrap().head).unwrap().1, None);
}
