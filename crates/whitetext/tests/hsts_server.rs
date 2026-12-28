//! HTTP Strict Transport Security in the high-level server (RFC 6797 §7):
//! the field over TLS, and redirects in cleartext.

#![cfg(all(feature = "h1", feature = "hsts"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod tls_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tls_support::Pki;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use whitetext::client::{Client, Hsts};
use whitetext::hsts::Policy;
use whitetext::server::{Server, Service, StrictTransport};
use whitetext::{Authority, Body, HeaderName, HeaderValue, Method, PathAndQuery};
use whitetext::{Request, RequestHead, Response, ResponseHead, StatusCode, Uri, clock};

const LIMIT: Duration = Duration::from_secs(20);
const STS: HeaderName = HeaderName::STRICT_TRANSPORT_SECURITY;

/// The policy of the tests.
fn policy() -> Policy {
    Policy::new(100).with_subdomains(true)
}

/// Echoes the content, with two policies of its own, and counts requests.
fn echo(requests: &Arc<AtomicUsize>) -> impl Service + Clone + use<> {
    let requests = Arc::clone(requests);
    move |request: Request<Body>| {
        requests.fetch_add(1, Ordering::SeqCst);
        async move {
            let mut head = ResponseHead::new(StatusCode::OK);
            for value in ["max-age=1", "max-age=2"] {
                head.headers.append(STS, HeaderValue::from_static(value));
            }
            Response::new(head, request.body)
        }
    }
}

/// A cleartext request, as a service gets it.
fn request(method: Method, uri: &str) -> Request<Body> {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(method, uri), Body::empty())
}

fn location(response: &Response<Body>) -> &str {
    let location = response.head.headers.get(&HeaderName::LOCATION).unwrap();
    std::str::from_utf8(location.as_bytes()).unwrap()
}

fn policies(response: &Response<Body>) -> Vec<String> {
    let name = STS;
    let text = |value: &HeaderValue| String::from_utf8(value.as_bytes().to_vec()).unwrap();
    let fields = response.head.headers.get_all(&name);
    fields.map(text).collect()
}

#[tokio::test]
async fn cleartext_requests_are_redirected_and_tls_carries_one_policy() {
    let requests = Arc::new(AtomicUsize::new(0));
    let builder = Server::builder().tls(Pki::new().server_config());
    let secure = builder.bind("127.0.0.1:0").await.unwrap();
    let port = secure.local_addr().unwrap().port();
    let service = StrictTransport::new(echo(&requests), policy()).https_port(port);
    let cleartext = Server::bind("127.0.0.1:0").await.unwrap();
    let plain = cleartext.local_addr().unwrap().port();
    tokio::spawn(cleartext.serve(service.clone()));
    tokio::spawn(secure.serve(service));

    let hsts = Hsts::new();
    let tls = Pki::new().client_config(&[]);
    let builder = Client::builder().tls(tls).hsts(hsts.clone());
    let client = builder.build();
    let send = async |uri: &str| {
        let answer = tokio::time::timeout(LIMIT, client.get(uri)).await;
        answer.unwrap().unwrap()
    };
    let response = send(&format!("http://localhost:{plain}/a?b")).await;
    assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT);
    let target = format!("https://localhost:{port}/a?b");
    assert_eq!(location(&response), target);
    // Not in cleartext (§7.2).
    assert!(policies(&response).is_empty());
    assert_eq!(requests.load(Ordering::SeqCst), 0);

    let response = send(&target).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(policies(&response), ["max-age=100; includeSubDomains"]);
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    // The client understood it.
    assert!(hsts.lock().applies_to("www.localhost", clock::now()));
}

/// Answers `request`, written as it is, in cleartext.
async fn raw(request: &str) -> String {
    let service = StrictTransport::new(echo(&Arc::default()), policy());
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let mut stream = TcpStream::connect(address).await.unwrap();
    tokio::spawn(server.serve(service));
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let read = tokio::time::timeout(LIMIT, stream.read_to_end(&mut answer)).await;
    read.unwrap().unwrap();
    String::from_utf8(answer).unwrap()
}

#[tokio::test]
async fn cleartext_requests_without_an_https_uri_are_refused() {
    let answer = raw("GET / HTTP/1.0\r\n\r\n").await;
    assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
    let answer =
        raw("CONNECT a.example:80 HTTP/1.1\r\nHost: a.example:80\r\nConnection: close\r\n\r\n")
            .await;
    assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
    // The scheme that a client writes does not make its request secure.
    let answer =
        raw("GET https://a.example/x HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n")
            .await;
    assert!(answer.starts_with("HTTP/1.1 308 "), "{answer}");
    let lower = answer.to_ascii_lowercase();
    assert!(
        lower.contains("location: https://a.example/x\r\n"),
        "{answer}"
    );
    assert!(!lower.contains("strict-transport-security"), "{answer}");
}

#[tokio::test]
async fn the_application_says_which_cleartext_requests_were_secure() {
    let requests = Arc::new(AtomicUsize::new(0));
    let proto = HeaderName::from_static("x-forwarded-proto");
    let name = proto.clone();
    let service = StrictTransport::new(echo(&requests), policy()).secure_if(move |head| {
        head.headers
            .get(&name)
            .is_some_and(|v| v.as_bytes() == b"https")
    });

    let response = service
        .call(request(Method::POST, "http://a.example/"))
        .await;
    assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(location(&response), "https://a.example/");

    let mut secure = request(Method::POST, "http://a.example/");
    secure
        .head
        .headers
        .insert(proto, HeaderValue::from_static("https"));
    let response = service.call(secure).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(policies(&response).len(), 1);
    assert_eq!(requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_request_of_an_extended_connect_is_redirected_too() {
    let service = StrictTransport::new(echo(&Arc::default()), policy());
    let mut head = RequestHead::new(Method::CONNECT, PathAndQuery::from_bytes(b"/chat").unwrap());
    head.authority = Some(Authority::from_bytes(b"a.example:8080").unwrap());
    let response = service.call(Request::new(head, Body::empty())).await;
    assert_eq!(location(&response), "https://a.example/chat");
}
