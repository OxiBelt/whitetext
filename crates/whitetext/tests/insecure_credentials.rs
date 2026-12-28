//! The high-level client keeps credentials off cleartext channels
//! (RFC 10095 §3).

#![cfg(feature = "h1")]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use whitetext::client::Client;
use whitetext::server::Server;
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

const LIMIT: Duration = Duration::from_secs(20);
const API_KEY: HeaderName = HeaderName::from_static("x-api-key");

fn sensitive(value: &'static str) -> HeaderValue {
    let mut value = HeaderValue::from_static(value);
    value.set_sensitive(true);
    value
}

fn request(uri: &str, name: HeaderName, value: HeaderValue) -> Request<Body> {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    head.headers.insert(name, value);
    Request::new(head, Body::empty())
}

/// Lists the fields with credentials that arrived. `/challenge` answers a
/// request without `Authorization` with 401, and `/away` redirects to the
/// address that the query names.
async fn answer(request: Request<Body>) -> Response<Body> {
    let headers = request.headers();
    let mut head = ResponseHead::new(StatusCode::OK);
    let target = request.head.path.as_ref().unwrap();
    if target.path() == "/away" {
        head.status = StatusCode::FOUND;
        let location = HeaderValue::from_bytes(target.query().unwrap().as_bytes());
        head.headers.insert(HeaderName::LOCATION, location.unwrap());
    } else if target.path() == "/challenge" && !headers.contains(HeaderName::AUTHORIZATION) {
        head.status = StatusCode::UNAUTHORIZED;
        let challenge = HeaderValue::from_static("Bearer realm=\"r\"");
        head.headers.insert(HeaderName::WWW_AUTHENTICATE, challenge);
    }
    let names = [
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "cookie",
    ];
    let seen = names.map(HeaderName::from_static).into_iter();
    let seen: Vec<String> = seen
        .filter(|name| headers.contains(name))
        .map(|name| name.to_string())
        .collect();
    Response::new(head, Body::from(seen.join(",")))
}

/// Starts the server and returns its port.
async fn start() -> u16 {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(server.serve(answer));
    port
}

async fn send(
    client: &Client,
    request: Request<Body>,
) -> Result<(StatusCode, String), whitetext::Error> {
    let response = tokio::time::timeout(LIMIT, client.request(request));
    let response = response.await.unwrap()?;
    let status = response.status();
    let body = response.body.collect().await.unwrap();
    Ok((status, String::from_utf8(body).unwrap()))
}

fn is_refused<T: std::fmt::Debug>(result: Result<T, whitetext::Error>) -> bool {
    matches!(result.unwrap_err().kind(), ErrorKind::InsecureCredentials)
}

#[tokio::test]
async fn credentials_are_not_sent_in_cleartext() {
    // Refused before the client looks for these hosts.
    for client in [
        Client::new(),
        Client::builder().allow_insecure_credentials(false).build(),
    ] {
        for uri in [
            "http://a.example/",
            "HTTP://A.EXAMPLE/",
            "http://192.0.2.1/",
            "http://localhost.example/",
        ] {
            for (name, value) in [
                (
                    HeaderName::AUTHORIZATION,
                    HeaderValue::from_static("Basic eDp5"),
                ),
                (
                    HeaderName::PROXY_AUTHORIZATION,
                    HeaderValue::from_static("Bearer t"),
                ),
                (API_KEY, sensitive("key")),
            ] {
                assert!(is_refused(send(&client, request(uri, name, value)).await));
            }
        }
    }
}

#[tokio::test]
async fn loopback_hosts_and_ordinary_fields_are_not_refused() {
    let port = start().await;
    let client = Client::new();
    let loopback = format!("http://127.0.0.1:{port}/");
    let authorization = HeaderValue::from_static("Bearer t");
    let sent = request(&loopback, HeaderName::AUTHORIZATION, authorization);
    let (_, seen) = send(&client, sent).await.unwrap();
    assert_eq!(seen, "authorization");
}

/// `0.0.0.0` reaches the own machine, but is no loopback address. Windows
/// refuses to connect to it.
#[cfg(not(windows))]
mod reachable {
    use super::*;

    #[tokio::test]
    async fn the_caller_can_allow_credentials_in_cleartext() {
        let port = start().await;
        let uri = format!("http://0.0.0.0:{port}/");
        let key = || request(&uri, API_KEY, sensitive("key"));
        assert!(is_refused(send(&Client::new(), key()).await));
        let builder = Client::builder().allow_insecure_credentials(true);
        let (_, seen) = send(&builder.build(), key()).await.unwrap();
        assert_eq!(seen, "x-api-key");

        // A value that is not marked is no secret that the client knows
        // of, and cookies have an attribute of their own.
        let plain = request(&uri, API_KEY, HeaderValue::from_static("key"));
        let (_, seen) = send(&Client::new(), plain).await.unwrap();
        assert_eq!(seen, "x-api-key");
        let cookie = request(&uri, HeaderName::COOKIE, sensitive("a=b"));
        let (_, seen) = send(&Client::new(), cookie).await.unwrap();
        assert_eq!(seen, "cookie");
    }

    #[cfg(feature = "redirect")]
    #[tokio::test]
    async fn a_redirect_that_would_expose_credentials_is_not_followed() {
        let port = start().await;
        let uri = format!("http://127.0.0.1:{port}/away?http://0.0.0.0:{port}/");
        let follow = || Client::builder().follow_redirects(3);

        let key = || request(&uri, API_KEY, sensitive("key"));
        let (status, _) = send(&follow().build(), key()).await.unwrap();
        assert_eq!(status, StatusCode::FOUND);
        let allowed = follow().allow_insecure_credentials(true).build();
        let answer = send(&allowed, key()).await.unwrap();
        assert_eq!(answer, (StatusCode::OK, "x-api-key".into()));

        // `Authorization` does not go to another origin anyway.
        let token = HeaderValue::from_static("Bearer t");
        let token = request(&uri, HeaderName::AUTHORIZATION, token);
        let answer = send(&follow().build(), token).await.unwrap();
        assert_eq!(answer, (StatusCode::OK, String::new()));

        // A policy can add no credentials to a cleartext request either.
        let policy = |_: &whitetext::client::RedirectAttempt<'_>, next: &mut RequestHead| {
            next.headers.insert(API_KEY, sensitive("key"));
            true
        };
        let client = follow().redirect_policy(policy).build();
        let plain = request(&uri, HeaderName::ACCEPT, HeaderValue::from_static("*/*"));
        let (status, _) = send(&client, plain).await.unwrap();
        assert_eq!(status, StatusCode::FOUND);
    }

    #[cfg(feature = "auth")]
    mod challenges {
        use super::*;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use whitetext::auth::Credentials;
        use whitetext::client::{AuthSession, Authenticator, Unauthorized};

        /// Answers every challenge, and counts them.
        struct Token {
            insecure: bool,
            asked: Arc<AtomicUsize>,
        }

        impl Authenticator for Token {
            fn respond(&self, _: &Unauthorized<'_>) -> Option<Credentials> {
                self.asked.fetch_add(1, Ordering::SeqCst);
                Some(Credentials::parse(b"Bearer t").unwrap())
            }

            fn allows_insecure_http(&self) -> bool {
                self.insecure
            }
        }

        /// Sends credentials before any challenge.
        struct Eager;

        impl Authenticator for Eager {
            fn respond(&self, _: &Unauthorized<'_>) -> Option<Credentials> {
                None
            }

            fn session(&self, _: &RequestHead) -> Option<Box<dyn AuthSession + '_>> {
                Some(Box::new(Eager))
            }
        }

        impl AuthSession for Eager {
            fn initial(&mut self, _: &RequestHead) -> Option<Credentials> {
                Some(Credentials::parse(b"Bearer t").unwrap())
            }

            fn respond(&mut self, _: &Unauthorized<'_>) -> Option<Credentials> {
                None
            }
        }

        #[tokio::test]
        async fn no_credentials_go_first_in_cleartext() {
            let port = start().await;
            let client = Client::builder().authenticator(Eager).build();
            for (host, expected) in [("0.0.0.0", ""), ("127.0.0.1", "authorization")] {
                let uri = format!("http://{host}:{port}/");
                let response = client.get(&uri).await.unwrap();
                assert_eq!(response.body.collect().await.unwrap(), expected.as_bytes());
            }
        }

        #[cfg(feature = "resumable-upload")]
        #[tokio::test]
        async fn an_upload_resource_gets_no_credentials_in_cleartext() {
            let server = Server::bind("127.0.0.1:0").await.unwrap();
            let port = server.local_addr().unwrap().port();
            let (sender, mut seen) = tokio::sync::mpsc::unbounded_channel();
            // Names an upload resource under an address that is no loopback
            // address, and completes the upload there.
            tokio::spawn(server.serve(move |request: Request<Body>| {
                let created = *request.method() == Method::POST;
                let authorized = request.headers().contains(HeaderName::AUTHORIZATION);
                sender.send((created, authorized)).unwrap();
                let mut head = ResponseHead::new(StatusCode::CREATED);
                let mut set = |name, value: &str| {
                    let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
                    head.headers.insert(HeaderName::from_static(name), value);
                };
                set("upload-complete", if created { "?0" } else { "?1" });
                set("location", &format!("http://0.0.0.0:{port}/upload"));
                async move {
                    request.body.collect().await.unwrap();
                    Response::new(head, Body::empty())
                }
            }));
            let client = Client::builder().authenticator(Eager).build();
            let uri = format!("http://127.0.0.1:{port}/");
            let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
            let head = RequestHead::from_uri(Method::POST, uri);
            let options = whitetext::client::UploadOptions::new().careful(true);
            let upload = client.upload(head, "data", &options);
            tokio::time::timeout(LIMIT, upload).await.unwrap().unwrap();
            assert_eq!(seen.recv().await, Some((true, true)));
            assert_eq!(seen.recv().await, Some((false, false)));
        }

        #[tokio::test]
        async fn a_cleartext_challenge_gets_no_credentials() {
            let port = start().await;
            for (host, authenticator, client, answered) in [
                ("0.0.0.0", false, false, false),
                ("0.0.0.0", true, false, true),
                ("0.0.0.0", false, true, true),
                ("127.0.0.1", false, false, true),
            ] {
                let asked = Arc::new(AtomicUsize::new(0));
                let token = Token {
                    insecure: authenticator,
                    asked: Arc::clone(&asked),
                };
                let client = Client::builder()
                    .authenticator(token)
                    .allow_insecure_credentials(client)
                    .build();
                let uri = format!("http://{host}:{port}/challenge");
                let accept = HeaderValue::from_static("*/*");
                let sent = request(&uri, HeaderName::ACCEPT, accept);
                let (status, _) = send(&client, sent).await.unwrap();
                assert_eq!(status == StatusCode::OK, answered, "{host}");
                assert_eq!(asked.load(Ordering::SeqCst), usize::from(answered));
            }
        }
    }
}

#[cfg(feature = "ws")]
#[tokio::test]
async fn websocket_handshakes_are_requests_too() {
    let request = |uri| {
        let token = HeaderValue::from_static("Bearer t");
        request(uri, HeaderName::AUTHORIZATION, token).head
    };
    for uri in ["ws://a.example/", "http://a.example/"] {
        let client = Client::new();
        let connected = client.websocket_with(request(uri), Default::default());
        let connected = connected.await;
        assert!(is_refused(connected.map(|_| ())), "{uri}");
    }
}

#[cfg(feature = "connect-udp")]
#[tokio::test]
async fn tunnels_are_requests_too() {
    let uri = "http://a.example/";
    let token = HeaderValue::from_static("Bearer t");
    let head = request(uri, HeaderName::PROXY_AUTHORIZATION, token).head;
    let config = whitetext::capsule::Config::default();
    let opened = Client::new().open_tunnel(head, "connect-udp", config).await;
    assert!(is_refused(opened.map(|_| ())));
}

#[cfg(feature = "resumable-upload")]
#[tokio::test]
async fn uploads_are_requests_too() {
    let token = HeaderValue::from_static("Bearer t");
    let mut head = request("http://a.example/", HeaderName::AUTHORIZATION, token).head;
    head.method = Method::POST;
    let options = whitetext::client::UploadOptions::new();
    let uploaded = Client::new().upload(head, "data", &options).await;
    assert!(is_refused(uploaded.map(|_| ())));
}
