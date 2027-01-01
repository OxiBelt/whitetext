//! The server that tells which agents its requests are from, and that
//! publishes the keys of one (draft-ietf-webbotauth-httpsig-protocol-01).

#![cfg(all(feature = "h1", feature = "web-bot-auth", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used, clippy::panic)]

#[cfg(feature = "tls")]
mod tls_support;

use std::time::Duration;

use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::crypto::{PrivateKeyFormat, SignatureAlgorithm, SigningKey};
use whitetext::security::jwk::Jwk;
use whitetext::security::signatures::{
    ACCEPT_SIGNATURE, ComponentId, Derived, SIGNATURE, SIGNATURE_INPUT,
};
use whitetext::security::web_bot_auth::{
    AgentUrl, DirectoryOptions, Error, KeyDirectory, WELL_KNOWN_PATH,
};
use whitetext::server::{PublishBotKeys, Service, VerifyBots};
use whitetext::sf::Key;
use whitetext::web_bot_auth::{
    BotOutcome, BotSigner, BotVerifier, Bots, KeyUnavailable, PublishedKeys,
};
use whitetext::{
    Authority, Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

const AGENT: &str = "https://bot.example/keys";

fn key(seed: u8) -> Box<dyn SigningKey> {
    let ed25519 = provider().signature(SignatureAlgorithm::Ed25519).unwrap();
    ed25519
        .signing_key(PrivateKeyFormat::Raw, &[seed; 32])
        .unwrap()
}

fn jwk(seed: u8) -> Jwk {
    Jwk::from_key(&*key(seed).verifying_key()).unwrap()
}

fn keyid(seed: u8) -> String {
    jwk(seed).thumbprint(provider()).unwrap()
}

fn signer(seed: u8) -> BotSigner {
    BotSigner::new(provider(), key(seed), AgentUrl::parse(AGENT).unwrap())
}

/// Knows key 1.
fn verifier() -> BotVerifier {
    BotVerifier::new(provider()).known_key(jwk(1)).unwrap()
}

fn request(method: Method, url: &str, content: &'static str) -> Request<Body> {
    let uri = Uri::from_bytes(url.as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(method, uri), Body::from(content))
}

fn get() -> Request<Body> {
    request(Method::GET, "https://example.com/a", "")
}

/// Another request with the same head, and no content.
fn again(request: &Request<Body>) -> Request<Body> {
    Request::new(request.head.clone(), Body::empty())
}

/// What came of each signature.
fn describe(bots: &Bots) -> String {
    if bots.malformed().is_some() {
        return "malformed".to_owned();
    }
    let checks = bots.checks().iter().map(|check| {
        let label = check.label().as_str();
        match check.outcome() {
            BotOutcome::Verified(bot) if bot.identity().to_string() == keyid(1) => {
                format!("{label}: key 1")
            }
            BotOutcome::Verified(bot) => format!("{label}: {}", bot.identity()),
            BotOutcome::Invalid(error) => format!("{label}: invalid, {error}"),
            BotOutcome::Unverified(why) => format!("{label}: unverified, {why}"),
            BotOutcome::Repeated(_) => format!("{label}: repeated"),
            _ => panic!("another outcome"),
        }
    });
    checks.collect::<Vec<_>>().join("; ")
}

/// Answers with what came of the signatures and the content, or 400 if that
/// is not good, and 403 for `/no`.
async fn who(request: Request<Body>, bots: Bots) -> Response<Body> {
    let path = request.head.path.as_ref().unwrap().as_str().to_owned();
    let (status, content) = match request.body.collect().await {
        _ if path == "/no" => (StatusCode::FORBIDDEN, Vec::new()),
        Ok(content) => (StatusCode::OK, content),
        Err(_) => (StatusCode::BAD_REQUEST, Vec::new()),
    };
    let content = [describe(&bots).as_bytes(), b"|", &content].concat();
    Response::new(ResponseHead::new(status), Body::from(content))
}

async fn text(response: Response<Body>) -> String {
    String::from_utf8(response.body.collect().await.unwrap()).unwrap()
}

/// What the service `S` says about `request`.
async fn ask<S: Service>(service: &S, request: Request<Body>) -> String {
    text(service.call(request).await).await
}

#[tokio::test]
async fn tells_what_came_of_each_signature() {
    let service = VerifyBots::new(verifier(), who);
    assert_eq!(ask(&service, get()).await, "|");

    // Nothing fetches the directory, but the key is known.
    let signed = signer(1).sign_request(get()).unwrap();
    assert_eq!(ask(&service, again(&signed)).await, "bot: key 1|");

    // One that is not, and the first, which stands for itself.
    let second = signer(2).label(Key::new("two").unwrap());
    let both = second.sign_request(again(&signed)).unwrap();
    let unknown = format!("two: unverified, {}", KeyUnavailable::NotAllowed);
    assert_eq!(
        ask(&service, again(&both)).await,
        format!("bot: key 1; {unknown}|")
    );

    // Another path than the one that was signed.
    let mut moved = again(&both);
    moved.head.path = request(Method::GET, "https://example.com/b", "").head.path;
    let answer = ask(&service, moved).await;
    assert!(answer.starts_with("bot: invalid, "), "{answer}");
    assert!(answer.ends_with(&format!("{unknown}|")), "{answer}");

    let mut malformed = signed;
    let value = HeaderValue::from_static("bot=(");
    malformed.head.headers.insert(SIGNATURE_INPUT, value);
    assert_eq!(ask(&service, malformed).await, "malformed|");
}

#[tokio::test]
async fn verifies_so_many_signatures_only() {
    let mut signed = get();
    for label in ["a", "b", "c"] {
        let signer = signer(1).label(Key::new(label).unwrap());
        signed = signer.sign_request(signed).unwrap();
    }
    let service = VerifyBots::new(verifier().max_signatures(2), who);
    let many = KeyUnavailable::TooMany;
    assert_eq!(
        ask(&service, signed).await,
        format!("a: key 1; b: key 1; c: unverified, {many}|"),
    );
}

#[tokio::test]
async fn content_that_is_not_what_was_signed() {
    let service = VerifyBots::new(verifier(), who);
    let post = |content| request(Method::POST, "https://example.com/a", content);
    let signed = signer(1).sign_request(post("two")).unwrap();
    let with = |content: &'static str| Request::new(signed.head.clone(), Body::from(content));
    assert_eq!(ask(&service, with("two")).await, "bot: key 1|two");
    let response = service.call(with("one")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // None at all is noticed at once.
    let answer = ask(&service, with("")).await;
    assert!(answer.starts_with("bot: invalid, "), "{answer}");

    // The draft does not ask for more than the host.
    let signer = signer(1).cover_content(false);
    let head = signer.sign_request(post("two")).unwrap().head;
    let request = Request::new(head, Body::from("one"));
    let (_, bots) = verifier().verify_request(request).await;
    assert!(!bots.verified().next().unwrap().covers_content());
}

/// The `Accept-Signature` and `Vary` of `response`.
fn asks(response: &Response<Body>) -> (Option<&str>, Option<&str>) {
    let field = |name| {
        let value: &HeaderValue = response.headers().get(name)?;
        value.to_str().ok()
    };
    (field(ACCEPT_SIGNATURE), field(HeaderName::VARY))
}

#[tokio::test]
async fn asks_for_a_signature() {
    let service = VerifyBots::new(verifier(), who);
    let refused = || request(Method::GET, "https://example.com/no", "");
    let response = service.call(refused()).await;
    let wanted = "bot=(\"@authority\" \"signature-agent\";key=\"bot\")\
                  ;created;expires;tag=\"web-bot-auth\"";
    assert_eq!(asks(&response), (Some(wanted), None));
    // Not from who has signed, nor if nothing is refused.
    let signed = signer(1).sign_request(refused()).unwrap();
    assert_eq!(asks(&service.call(signed).await), (None, None));
    assert_eq!(asks(&service.call(get()).await), (None, None));

    let method = ComponentId::derived(Derived::Method);
    let verifier = verifier().required([method]);
    let service = VerifyBots::new(verifier, who).always_ask();
    let response = service.call(get()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let (asked, vary) = asks(&response);
    assert!(asked.unwrap().starts_with("bot=(\"@method\" "), "{asked:?}");
    assert!(vary.is_some());
    // What is asked for is what is accepted.
    let signer = signer(1).components([ComponentId::derived(Derived::Authority)]);
    let less = signer.sign_request(get()).unwrap();
    assert!(ask(&service, less).await.starts_with("bot: invalid"));
    let enough = signer.answer_request(response.headers(), get()).unwrap();
    assert_eq!(ask(&service, enough).await, "bot: key 1|");
}

#[tokio::test]
async fn requires_a_signature() {
    let service = VerifyBots::new(verifier(), who).require();
    let vary = ["signature-agent", "signature-input", "signature"];
    let status = async |request| {
        let response = service.call(request).await;
        let lines = response.headers().get_all(HeaderName::VARY);
        assert!(lines.eq(vary));
        (response.status(), asks(&response).0.is_some())
    };
    let signed = |seed| signer(seed).sign_request(get()).unwrap();
    assert_eq!(status(signed(1)).await, (StatusCode::OK, false));
    assert_eq!(status(signed(2)).await, (StatusCode::FORBIDDEN, true));
    assert_eq!(status(get()).await, (StatusCode::FORBIDDEN, true));
    let mut malformed = signed(1);
    let value = HeaderValue::from_static("?");
    malformed.head.headers.insert(SIGNATURE_INPUT, value);
    assert_eq!(status(malformed).await, (StatusCode::BAD_REQUEST, false));
}

#[tokio::test]
async fn accepts_a_nonce_once() {
    let service = VerifyBots::new(verifier(), who).unique_nonces(100);
    let signed = signer(1).sign_request(get()).unwrap();
    assert_eq!(ask(&service, again(&signed)).await, "bot: key 1|");
    assert_eq!(ask(&service, again(&signed)).await, "bot: repeated|");
    let without = signer(1).nonce(false).sign_request(get()).unwrap();
    let missing = Error::MissingParameter("nonce");
    assert_eq!(
        ask(&service, without).await,
        format!("bot: invalid, {missing}|"),
    );
    // What does not verify takes no nonce from anyone.
    let mut other = signer(1).sign_request(get()).unwrap();
    let fields = other.head.headers.clone();
    let signature = signed.headers().get(SIGNATURE).unwrap().clone();
    other.head.headers.insert(SIGNATURE, signature);
    assert!(ask(&service, again(&other)).await.contains("invalid"));
    other.head.headers = fields;
    assert_eq!(ask(&service, other).await, "bot: key 1|");

    let service = service.require();
    let response = service.call(signed).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let answer = signer(1).answer_request(response.headers(), get());
    assert!(asks(&response).0.unwrap().contains(";nonce=\""));
    assert_eq!(ask(&service, answer.unwrap()).await, "bot: key 1|");
}

#[tokio::test]
async fn the_target_is_as_the_client_sees_it() {
    // What another server got.
    let own = Authority::from_bytes(b"example.com").unwrap();
    let service = VerifyBots::new(verifier().authorities([own.clone()]), who);
    let other = request(Method::GET, "https://evil.example/a", "");
    let signed = signer(1).sign_request(other).unwrap();
    assert!(ask(&service, signed).await.starts_with("bot: invalid"));
    let signed = signer(1).sign_request(get()).unwrap();
    assert_eq!(ask(&service, again(&signed)).await, "bot: key 1|");

    // Behind a gateway, which changes the host and has no TLS.
    let mut inner = again(&signed);
    inner.head.scheme = Some(whitetext::Scheme::HTTP);
    inner.head.authority = Some(Authority::from_bytes(b"10.0.0.1").unwrap());
    let service = VerifyBots::new(verifier(), who);
    let answer = ask(&service, again(&inner)).await;
    assert_eq!(answer, format!("bot: invalid, {}|", Error::Insecure));
    let behind = verifier().scheme(whitetext::Scheme::HTTPS).authority(own);
    let service = VerifyBots::new(behind, who);
    assert_eq!(ask(&service, inner).await, "bot: key 1|");
}

fn published(url: &str, seeds: &[u8]) -> PublishedKeys {
    let agent = AgentUrl::parse(url).unwrap();
    PublishedKeys::new(provider(), &agent, &directory(seeds)).unwrap()
}

fn directory(seeds: &[u8]) -> KeyDirectory {
    KeyDirectory::new(provider(), seeds.iter().map(|seed| jwk(*seed))).unwrap()
}

#[tokio::test]
async fn publishes_keys() {
    let url = format!("https://bot.example{WELL_KNOWN_PATH}");
    let keys = published(&url, &[1])
        .max_age(Duration::from_secs(60))
        .sign_with([key(1)])
        .unwrap();
    let home = |_: Request<Body>| async {
        Response::new(ResponseHead::new(StatusCode::OK), Body::from("home"))
    };
    let service = PublishBotKeys::new(keys.clone(), home);
    assert_eq!(ask(&service, get()).await, "home");

    let response = service.call(request(Method::GET, &url, "")).await;
    let head = response.head.clone();
    let field = |name: &str| head.headers.get(name).unwrap().to_str().unwrap();
    assert_eq!(field("cache-control"), "public, max-age=60");
    assert_eq!(field("access-control-allow-origin"), "*");
    let body = response.body.collect().await.unwrap();
    // Others can pass it on.
    let agent = AgentUrl::parse(&url).unwrap();
    let now = whitetext::clock::now().unix_secs();
    let options = DirectoryOptions::new();
    let parsed =
        KeyDirectory::from_redistributed(&head, &body, &agent, provider(), &options, now).unwrap();
    assert!(parsed.get(&keyid(1), now).is_some());

    // Without content, but with the same fields.
    let response = service.call(request(Method::HEAD, &url, "")).await;
    let length = response.headers().get("content-length").unwrap();
    assert_eq!(length.to_str().unwrap(), body.len().to_string());
    assert_eq!(response.headers().get("etag"), head.headers.get("etag"));
    assert_eq!(response.body.length(), Some(0));

    let response = service.call(request(Method::POST, &url, "")).await;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);

    // Nothing new, and then other keys.
    let mut known = request(Method::GET, &url, "");
    let etag = head.headers.get("etag").unwrap().clone();
    known.head.headers.insert(HeaderName::IF_NONE_MATCH, etag);
    let response = service.call(again(&known)).await;
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    assert!(response.headers().contains(SIGNATURE));
    keys.replace(&directory(&[1, 2]), []).unwrap();
    let response = service.call(known).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains(SIGNATURE));
    assert!(text(response).await.contains(&keyid(2)));
}

/// A proof is made anew before it ends.
#[tokio::test]
async fn renews_the_proof() {
    let url = format!("https://bot.example{WELL_KNOWN_PATH}");
    let keys = published(&url, &[1])
        .proof_lifetime(Duration::from_secs(2))
        .sign_with([key(1)])
        .unwrap();
    let head = request(Method::GET, &url, "").head;
    let input = || {
        let response = keys.respond(&head).unwrap();
        let input = response.headers().get(SIGNATURE_INPUT).unwrap();
        input.to_str().unwrap().to_owned()
    };
    let first = input();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_ne!(input(), first);
    // It would be one for the keys of the host.
    assert!(published(AGENT, &[1]).sign_with([key(1)]).is_err());
}

/// Someone with many keys has more signatures than there is room for.
#[cfg(feature = "tls")]
#[tokio::test]
async fn keys_of_a_host_take_no_room_from_others() {
    use tls_support::Pki;
    use whitetext::web_bot_auth::Directories;

    let directories = Directories::builder(provider(), Pki::new().client_config(&[])).build();
    let agent = |url: &str| AgentUrl::parse(url).unwrap();
    let url = |seed: u8| format!("https://bad.example:{seed}/{seed}");
    for seed in 2..12 {
        let directory = KeyDirectory::new(provider(), [jwk(seed)]).unwrap();
        directories.insert(&agent(&url(seed)), directory, None);
    }
    let service = VerifyBots::new(verifier().directories(directories), who).unique_nonces(4);
    let signed = signer(1).sign_request(get()).unwrap();
    assert_eq!(ask(&service, again(&signed)).await, "bot: key 1|");
    for seed in 2..12 {
        let signer = BotSigner::new(provider(), key(seed), agent(&url(seed)));
        ask(&service, signer.sign_request(get()).unwrap()).await;
    }
    assert_eq!(ask(&service, signed).await, "bot: repeated|");
    let another = signer(1).sign_request(get()).unwrap();
    assert_eq!(ask(&service, another).await, "bot: key 1|");
}

/// A client signs, and the server fetches the keys from where the client
/// says, which is the same server.
#[cfg(feature = "tls")]
#[tokio::test]
async fn knows_an_agent_by_its_url() {
    use tls_support::Pki;
    use whitetext::client::Client;
    use whitetext::server::Server;
    use whitetext::web_bot_auth::Directories;

    let pki = Pki::new();
    let builder = Server::builder().tls(pki.server_config());
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://{}", server.local_addr().unwrap());
    let url = format!("{base}{WELL_KNOWN_PATH}");
    let directories = Directories::builder(provider(), pki.client_config(&[]))
        .allow_addresses(|address| address.is_loopback())
        .build();
    let verifier = BotVerifier::new(provider()).directories(directories);
    let verified = VerifyBots::new(verifier, who).require().unique_nonces(10);
    let service = PublishBotKeys::new(published(&url, &[1]), verified);
    tokio::spawn(server.serve(service));

    let client = |signer: Option<BotSigner>| {
        let builder = Client::builder().tls(pki.client_config(&[]));
        match signer {
            Some(signer) => builder.web_bot_auth(signer).build(),
            None => builder.build(),
        }
    };
    let agent = |url: &str| AgentUrl::parse(url).unwrap();
    let signs = |seed, url: &str| Some(BotSigner::new(provider(), key(seed), agent(url)));
    let known = client(signs(1, &url));
    for _ in 0..2 {
        let response = known.get(&format!("{base}/a")).await.unwrap();
        assert_eq!(text(response).await, format!("bot: {url}|"));
    }
    for other in [
        None,
        // Not a key of the URL, and not the URL of the key.
        signs(2, &url),
        signs(1, &format!("{base}/keys")),
    ] {
        let response = client(other).get(&format!("{base}/a")).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}
