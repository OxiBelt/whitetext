//! Fetching the key directories of agents
//! (draft-ietf-webbotauth-httpsig-protocol-01).

#![cfg(all(
    feature = "h1",
    feature = "tls",
    feature = "web-bot-auth",
    feature = "rustcrypto"
))]
#![allow(clippy::unwrap_used)]

mod tls_support;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tls_support::Pki;
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::crypto::{PrivateKeyFormat, SignatureAlgorithm};
use whitetext::security::jwk::Jwk;
use whitetext::security::web_bot_auth::{
    AgentUrl, DirectoryCacheOptions, DirectoryOptions, KeyDirectory,
};
use whitetext::server::Server;
use whitetext::web_bot_auth::{Directories, DirectoriesBuilder, KeyUnavailable};
use whitetext::{Body, HeaderName, HeaderValue, Request, Response, ResponseHead, StatusCode};

fn jwk(seed: u8) -> Jwk {
    let ed25519 = provider().signature(SignatureAlgorithm::Ed25519).unwrap();
    let key = ed25519
        .signing_key(PrivateKeyFormat::Raw, &[seed; 32])
        .unwrap();
    Jwk::from_key(&*key.verifying_key()).unwrap()
}

fn keyid(seed: u8) -> String {
    jwk(seed).thumbprint(provider()).unwrap()
}

fn directory(seeds: &[u8]) -> KeyDirectory {
    KeyDirectory::new(provider(), seeds.iter().map(|seed| jwk(*seed))).unwrap()
}

/// The path of each request.
type Log = Arc<Mutex<Vec<String>>>;

/// A server whose directories have key 1, each with something else.
async fn start() -> (String, Log) {
    let builder = Server::builder().tls(Pki::new().server_config());
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let log = Log::default();
    let seen = Arc::clone(&log);
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let path = request.head.path.as_ref().unwrap().as_str().to_owned();
        seen.lock().unwrap().push(path.clone());
        async move {
            let mut head = ResponseHead::new(StatusCode::OK);
            let mut body = Body::from(directory(&[1]).to_json());
            let mut field = |name: HeaderName, value: &'static str| {
                head.headers.insert(name, HeaderValue::from_static(value));
            };
            match path.as_str() {
                "/moved" => {
                    field(HeaderName::LOCATION, "/keys");
                    head.status = StatusCode::FOUND;
                }
                "/coded" => field(HeaderName::CONTENT_ENCODING, "gzip"),
                "/long" => body = Body::from(vec![b' '; 70_000]),
                "/slow" => tokio::time::sleep(Duration::from_millis(200)).await,
                "/stuck" => std::future::pending().await,
                "/unfinished" => {
                    let (tx, stuck) = Body::channel(1);
                    // Never ends.
                    std::mem::forget(tx);
                    body = stuck;
                }
                "/error" => head.status = StatusCode::INTERNAL_SERVER_ERROR,
                _ => {}
            }
            Response::new(head, body)
        }
    }));
    (format!("https://127.0.0.1:{port}"), log)
}

fn builder() -> DirectoriesBuilder {
    let tls = Pki::new().client_config(&[]);
    Directories::builder(provider(), tls)
        .allow_addresses(|address| address.is_loopback())
        .timeout(Duration::from_secs(2))
}

fn agent(base: &str, path: &str) -> AgentUrl {
    AgentUrl::parse(&format!("{base}{path}")).unwrap()
}

#[tokio::test]
async fn fetches_a_directory_once() {
    let (base, log) = start().await;
    let directories = builder().build();
    let keys = agent(&base, "/slow");
    // Together, and then from what is kept.
    let (one, two) = (keyid(1), keyid(2));
    let (first, second, other) = tokio::join!(
        directories.key(&keys, &one),
        directories.key(&keys, &one),
        directories.key(&keys, &two),
    );
    assert_eq!(first.unwrap().thumbprint(provider()).unwrap(), keyid(1));
    assert!(second.is_ok());
    assert_eq!(other, Err(KeyUnavailable::NoKey));
    directories.key(&keys, &one).await.unwrap();
    assert_eq!(*log.lock().unwrap(), ["/slow"]);
    // The query is sent.
    directories
        .key(&agent(&base, "/keys?v=2"), &one)
        .await
        .unwrap();
    assert_eq!(*log.lock().unwrap(), ["/slow", "/keys?v=2"]);
}

#[tokio::test]
async fn what_is_no_directory_fails() {
    let (base, log) = start().await;
    let directories = builder().timeout(Duration::from_millis(500)).build();
    let paths = [
        "/moved",
        "/coded",
        "/long",
        "/error",
        "/stuck",
        "/unfinished",
        // Another media type than the one it must have there.
        "/.well-known/http-message-signatures-directory",
    ];
    let before = Instant::now();
    for path in paths {
        for _ in 0..2 {
            let failed = directories.key(&agent(&base, path), &keyid(1)).await;
            assert_eq!(failed, Err(KeyUnavailable::Failed), "{path}");
        }
    }
    assert!(before.elapsed() < Duration::from_secs(10));
    // Once each, without what the redirect leads to.
    assert_eq!(*log.lock().unwrap(), paths);
}

#[tokio::test]
async fn private_addresses_are_not_reached() {
    let (base, log) = start().await;
    let tls = Pki::new().client_config(&[]);
    let directories = Directories::builder(provider(), tls).build();
    for base in [&base, &base.replace("127.0.0.1", "localhost")] {
        let failed = directories.key(&agent(base, "/keys"), &keyid(1)).await;
        assert_eq!(failed, Err(KeyUnavailable::Failed));
    }
    assert!(log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn fetches_are_bounded() {
    let (base, log) = start().await;
    let cache = DirectoryCacheOptions::new()
        .with_fetches_per_host(3)
        .with_directory(DirectoryOptions::new().with_max_len(100_000));
    let directories = builder().cache(cache).max_fetches(8, 2).build();
    let slow = |n: u8| agent(&base, &format!("/slow?{n}"));
    let (a, b, c, id) = (slow(1), slow(2), slow(3), keyid(1));
    let (a, b, c) = tokio::join!(
        directories.key(&a, &id),
        directories.key(&b, &id),
        directories.key(&c, &id),
    );
    assert!(a.is_ok() && b.is_ok());
    assert_eq!(c, Err(KeyUnavailable::Busy));
    // The third one in this minute, and then no more.
    directories
        .key(&agent(&base, "/keys?1"), &id)
        .await
        .unwrap();
    let failed = directories.key(&agent(&base, "/keys?2"), &id).await;
    assert_eq!(failed, Err(KeyUnavailable::Busy));
    assert_eq!(log.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn known_agents_only() {
    let (base, log) = start().await;
    let known = agent(&base, "/keys").identity().to_owned();
    let directories = builder()
        .allow_agents(move |agent| agent.identity() == known)
        .build();
    let (keys, other) = (agent(&base, "/keys"), agent(&base, "/other"));
    directories.key(&keys, &keyid(1)).await.unwrap();
    let refused = directories.key(&other, &keyid(1)).await;
    assert_eq!(refused, Err(KeyUnavailable::NotAllowed));
    // Unless the directory is there already.
    directories.insert(&other, directory(&[2]), None);
    directories.key(&other, &keyid(2)).await.unwrap();
    assert_eq!(*log.lock().unwrap(), ["/keys"]);
    directories.remove(&other);
    assert!(directories.key(&other, &keyid(2)).await.is_err());
}

#[tokio::test]
async fn a_fetch_outlives_the_request_it_is_for() {
    let (base, log) = start().await;
    let directories = builder().build();
    let keys = agent(&base, "/slow");
    let id = keyid(1);
    let gone = tokio::time::timeout(Duration::from_millis(50), directories.key(&keys, &id));
    assert!(gone.await.is_err());
    directories.key(&keys, &id).await.unwrap();
    assert_eq!(*log.lock().unwrap(), ["/slow"]);
}

#[tokio::test]
async fn stale_keys_stay_when_a_fetch_fails() {
    let (base, _log) = start().await;
    let directories = builder().build();
    let gone = agent(&base, "/error");
    directories.insert(&gone, directory(&[3]), Some(Duration::ZERO));
    directories.key(&gone, &keyid(3)).await.unwrap();
    let unknown = directories.key(&gone, &keyid(1)).await;
    // The key may be there by now.
    assert_eq!(unknown, Err(KeyUnavailable::Failed));
}
