//! HTTP Strict Transport Security in the high-level client (RFC 6797):
//! what it learns from responses, and that requests to known hosts go out
//! over TLS only.

#![cfg(all(feature = "h1", feature = "hsts"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod tls_support;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tls_support::Pki;
use whitetext::client::{Client, Hsts};
use whitetext::hsts::Policy;
use whitetext::server::Server;
use whitetext::tls::{TlsInfo, browntls};
use whitetext::{Body, ErrorKind, HeaderName, HeaderValue, Request, Response, ResponseHead};
use whitetext::{StatusCode, clock};

const LIMIT: Duration = Duration::from_secs(20);

/// Answers with the fields that the query names, `name=value` pairs
/// separated by `&`, and 302 if `location` is among them.
async fn answer(request: Request<Body>) -> Response<Body> {
    let query = request.head.path.as_ref().unwrap().query().unwrap_or("");
    let mut head = ResponseHead::new(StatusCode::OK);
    for (name, value) in query.split('&').filter_map(|pair| pair.split_once('=')) {
        if name == "location" {
            head.status = StatusCode::FOUND;
        }
        head.headers.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_bytes(value.as_bytes()).unwrap(),
        );
    }
    Response::new(head, Body::from("ok"))
}

/// Starts a server, over TLS or not, and returns its port and how many
/// requests it answered.
async fn start(tls: bool) -> (u16, Arc<AtomicUsize>) {
    let mut builder = Server::builder();
    if tls {
        builder = builder.tls(Pki::new().server_config());
    }
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&requests);
    tokio::spawn(server.serve(move |request| {
        counter.fetch_add(1, Ordering::SeqCst);
        answer(request)
    }));
    (port, requests)
}

fn client(hsts: &Hsts) -> Client {
    Client::builder()
        .tls(Pki::new().client_config(&[]))
        .hsts(hsts.clone())
        .build()
}

async fn get(client: &Client, uri: &str) -> Result<Response<Body>, whitetext::Error> {
    tokio::time::timeout(LIMIT, client.get(uri)).await.unwrap()
}

fn is_tls(response: &Response<Body>) -> bool {
    TlsInfo::for_response(response).is_some()
}

#[tokio::test]
async fn a_policy_received_over_tls_upgrades_later_requests() {
    let (port, _) = start(true).await;
    let hsts = Hsts::new();
    let client = client(&hsts);
    let http = format!("http://localhost:{port}/");
    // Unknown, the host is asked in cleartext, which its port does not speak.
    assert!(get(&client, &http).await.is_err());

    let policy = format!("https://localhost:{port}/?strict-transport-security=max-age=100");
    get(&client, &policy).await.unwrap();
    assert!(hsts.lock().applies_to("localhost", clock::now()));
    assert!(is_tls(&get(&client, &http).await.unwrap()));

    // A response without the field changes nothing (§8.6), and `max-age=0`
    // ends the policy (§6.1.1).
    get(&client, &http).await.unwrap();
    assert_eq!(hsts.lock().len(), 1);
    let end = format!("http://localhost:{port}/?strict-transport-security=max-age=0");
    get(&client, &end).await.unwrap();
    assert!(hsts.lock().is_empty());
    assert!(get(&client, &http).await.is_err());
}

#[tokio::test]
async fn cleartext_responses_and_ip_addresses_set_no_policy() {
    let (plain, _) = start(false).await;
    let (tls, _) = start(true).await;
    let hsts = Hsts::new();
    let client = client(&hsts);
    let field = "?strict-transport-security=max-age=100";
    for uri in [
        format!("http://localhost:{plain}/{field}"),
        format!("https://127.0.0.1:{tls}/{field}"),
    ] {
        get(&client, &uri).await.unwrap();
        assert!(hsts.lock().is_empty(), "{uri}");
    }
}

#[tokio::test]
async fn nothing_goes_out_in_cleartext_to_a_known_host() {
    let (plain, requests) = start(false).await;
    let hsts = Hsts::new();
    hsts.lock().preload("localhost", false);
    let uri = format!("http://localhost:{plain}/");
    // The port does not speak TLS (§8.3, last note).
    assert!(get(&client(&hsts), &uri).await.is_err());
    // Without a TLS configuration, the client cannot reach the host at all.
    let without_tls = Client::builder().hsts(hsts.clone()).build();
    let error = get(&without_tls, &uri).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::UnsupportedScheme));
    assert_eq!(requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_certificate_error_sets_no_policy() {
    let (port, requests) = start(true).await;
    let hsts = Hsts::new();
    let empty = browntls::RootCertStore::empty();
    let tls = browntls::ClientConfig::builder()
        .with_root_certificates(Arc::new(empty))
        .with_no_client_auth();
    let client = Client::builder().tls(tls).hsts(hsts.clone()).build();
    let uri = format!("https://localhost:{port}/?strict-transport-security=max-age=100");
    let error = get(&client, &uri).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Tls(_)), "{error:?}");
    assert!(hsts.lock().is_empty());
    assert_eq!(requests.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "redirect")]
#[tokio::test]
async fn redirects_to_a_known_host_are_upgraded() {
    use std::sync::Mutex;
    use whitetext::RequestHead;
    use whitetext::client::RedirectAttempt;

    let (plain, _) = start(false).await;
    let (tls, _) = start(true).await;
    let hsts = Hsts::new();
    hsts.lock().preload("localhost", false);
    let schemes = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&schemes);
    let client = Client::builder()
        .tls(Pki::new().client_config(&[]))
        .hsts(hsts)
        .follow_redirects(2)
        .redirect_policy(move |_: &RedirectAttempt<'_>, next: &mut RequestHead| {
            seen.lock().unwrap().push(next.scheme.clone().unwrap());
            true
        })
        .build();
    let uri = format!("http://127.0.0.1:{plain}/?location=http://localhost:{tls}/");
    let response = get(&client, &uri).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(is_tls(&response));
    // The redirect policy saw the request as it went out.
    assert_eq!(*schemes.lock().unwrap(), [whitetext::Scheme::HTTPS]);
}

#[cfg(feature = "cookie")]
#[tokio::test]
async fn secure_cookies_reach_upgraded_requests() {
    let (port, _) = start(true).await;
    let hsts = Hsts::new();
    hsts.lock().preload("localhost", false);
    // Without this, `localhost` counts as secure in cleartext too.
    let jar = whitetext::client::CookieJar::new().with_loopback_secure(false);
    let client = Client::builder()
        .tls(Pki::new().client_config(&[]))
        .hsts(hsts)
        .cookie_jar(jar.clone())
        .build();
    let uri = format!("http://localhost:{port}/?set-cookie=a=b;Secure");
    get(&client, &uri).await.unwrap();
    assert_eq!(jar.lock().iter().count(), 1);
}

#[cfg(feature = "ws")]
#[tokio::test]
async fn websockets_are_upgraded_and_set_policies() {
    use whitetext::websocket::Accept;
    use whitetext::ws::handshake::HandshakeError;

    let service = |request: Request<Body>| async move {
        let refuse = request.head.path.as_ref().unwrap().path() == "/refuse";
        let mut response = if refuse {
            Response::new(ResponseHead::new(StatusCode::FORBIDDEN), Body::empty())
        } else {
            let (response, upgrade) = Accept::read(request).unwrap().accept(None).unwrap();
            tokio::spawn(upgrade.into_future());
            response
        };
        response.headers_mut().insert(
            HeaderName::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=100"),
        );
        response
    };
    let server = Server::builder()
        .tls(Pki::new().server_config())
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(server.serve(service));

    for (path, open) in [("/refuse", false), ("/", true)] {
        let hsts = Hsts::new();
        let client = client(&hsts);
        for scheme in ["wss", "ws"] {
            let uri = format!("{scheme}://localhost:{port}{path}");
            let result = tokio::time::timeout(LIMIT, client.websocket(&uri)).await;
            match result.unwrap() {
                Ok(_) => assert!(open),
                Err(error) => {
                    assert!(!open, "{error:?}");
                    let ErrorKind::WebSocketHandshake(HandshakeError::Status(status)) =
                        error.kind()
                    else {
                        panic!("{error:?}");
                    };
                    assert_eq!(status.as_u16(), 403);
                }
            }
            // Noted by the first handshake, applied to the second.
            assert_eq!(hsts.lock().len(), 1);
        }
    }
}

#[cfg(feature = "capsule")]
#[tokio::test]
async fn tunnels_are_upgraded_and_set_policies() {
    use whitetext::{Method, RequestHead, Uri};

    let (port, _) = start(true).await;
    let hsts = Hsts::new();
    let client = client(&hsts);
    for scheme in ["https", "http"] {
        let uri = format!("{scheme}://localhost:{port}/?strict-transport-security=max-age=100");
        let head = RequestHead::from_uri(Method::GET, Uri::from_bytes(uri.as_bytes()).unwrap());
        let tunnel = client.open_tunnel(head, "test", whitetext::capsule::Config::default());
        let error = tokio::time::timeout(LIMIT, tunnel)
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::TunnelRefused(_)));
        assert_eq!(hsts.lock().len(), 1);
    }
}

#[cfg(feature = "memento")]
#[tokio::test]
async fn mementos_are_asked_for_over_tls() {
    let (port, _) = start(true).await;
    let hsts = Hsts::new();
    hsts.lock().preload("localhost", false);
    let client = client(&hsts);
    let uri = format!("http://localhost:{port}/?location=/last");
    let answer = tokio::time::timeout(LIMIT, client.get_memento(&uri, clock::now()))
        .await
        .unwrap()
        .unwrap();
    assert!(is_tls(&answer.response));
    assert_eq!(
        answer.uri.to_string(),
        format!("https://localhost:{port}/last")
    );
}

/// A directory for the files of a test, removed at its end.
struct Directory(PathBuf);

impl Directory {
    fn new(test: &str) -> Self {
        let name = format!("whitetext-hsts-{test}-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn file(&self) -> PathBuf {
        self.0.join("hsts.txt")
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn hosts_outlive_the_client_in_a_file() {
    let directory = Directory::new("round-trip");
    let file = directory.file();
    let hsts = Hsts::load(&file).await.unwrap();
    assert!(hsts.lock().is_empty());
    let policy = Policy::new(1000).with_subdomains(true);
    hsts.lock().note("example.com", policy, clock::now());
    hsts.save(&file).await.unwrap();
    // Saving again replaces the file, and leaves no other.
    hsts.lock()
        .note("example.org", Policy::new(1000), clock::now());
    let (first, second) = tokio::join!(hsts.save(&file), hsts.save(&file));
    first.unwrap();
    second.unwrap();
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let loaded = Hsts::load(&file).await.unwrap();
    assert!(loaded.lock().applies_to("www.example.com", clock::now()));
    assert!(loaded.lock().applies_to("example.org", clock::now()));
}

#[tokio::test]
async fn damaged_files_are_errors() {
    let directory = Directory::new("damaged");
    std::fs::write(directory.file(), "example.com soon\n").unwrap();
    let error = Hsts::load(directory.file()).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(Hsts::load(&directory.0).await.is_err());
    // A save that fails leaves nothing behind.
    let missing = directory.0.join("missing").join("hsts.txt");
    assert!(Hsts::new().save(&missing).await.is_err());
    assert!(Hsts::new().save("/").await.is_err());
}
