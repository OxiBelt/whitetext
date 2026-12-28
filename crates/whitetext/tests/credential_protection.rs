//! The high-level server refuses credentials that come in cleartext, and
//! reports them (RFC 10095 §2.4).

#![cfg(all(feature = "h1", feature = "credential-protection"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(feature = "tls")]
mod tls_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
#[cfg(any(feature = "h2", feature = "tls"))]
use whitetext::client::Client;
use whitetext::credential_protection::{Detector, Source};
use whitetext::server::{ProtectCredentials, Server, Service};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

const LIMIT: Duration = Duration::from_secs(20);

/// Answers 200, and counts requests.
fn service(requests: &Arc<AtomicUsize>) -> impl Service + Clone + use<> {
    let requests = Arc::clone(requests);
    move |_: Request<Body>| {
        requests.fetch_add(1, Ordering::SeqCst);
        async { Response::new(ResponseHead::new(StatusCode::OK), Body::from("ok")) }
    }
}

fn request(uri: &str, fields: &[(&'static str, &'static str)]) -> Request<Body> {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    for (name, value) in fields {
        let value = HeaderValue::from_static(value);
        head.headers.append(HeaderName::from_static(name), value);
    }
    Request::new(head, Body::empty())
}

/// Writes `request` in cleartext and reads until the server closes.
async fn raw(port: u16, request: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    let read = tokio::time::timeout(LIMIT, stream.read_to_string(&mut answer)).await;
    read.unwrap().unwrap();
    answer
}

#[tokio::test]
async fn every_credential_gets_the_same_answer_and_a_closed_connection() {
    let requests = Arc::new(AtomicUsize::new(0));
    let server = Server::builder().date_header(false);
    let server = server.bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(server.serve(ProtectCredentials::new(service(&requests))));

    let mut answers = Vec::new();
    for request in [
        "GET / HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer valid\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer guess\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: h\r\nCookie: sid=1\r\n\r\n",
        "GET https://h/?access_token=t HTTP/1.1\r\nHost: h\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: h\r\nAuthorization: x\r\nContent-Length: 2\r\n\r\nab",
    ] {
        answers.push(raw(port, request).await);
    }
    assert!(answers[0].starts_with("HTTP/1.1 403 "), "{}", answers[0]);
    assert!(answers[0].contains("Use https."), "{}", answers[0]);
    let lower = answers[0].to_ascii_lowercase();
    assert!(lower.contains("\r\ncache-control: no-store\r\n"), "{lower}");
    assert!(lower.contains("\r\nconnection: close\r\n"), "{lower}");
    assert!(answers.iter().all(|answer| *answer == answers[0]));
    assert_eq!(requests.load(Ordering::SeqCst), 0);

    // Without credentials, the service answers.
    let request = "GET /?a=b HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
    assert!(raw(port, request).await.starts_with("HTTP/1.1 200 "));
    assert_eq!(requests.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn http2_streams_are_refused_one_by_one() {
    let requests = Arc::new(AtomicUsize::new(0));
    let server = Server::builder().http2(true).bind("127.0.0.1:0");
    let server = server.await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(server.serve(ProtectCredentials::new(service(&requests))));
    let client = Client::builder().http2_prior_knowledge(true).build();
    let uri = format!("http://127.0.0.1:{port}/");
    for (fields, status) in [
        (&[("authorization", "Bearer t")][..], StatusCode::FORBIDDEN),
        (&[], StatusCode::OK),
    ] {
        let response = client.request(request(&uri, fields)).await.unwrap();
        assert_eq!(response.status(), status);
        assert!(!response.head.headers.contains(HeaderName::CONNECTION));
        response.body.collect().await.unwrap();
    }
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn credentials_over_tls_reach_the_service() {
    let pki = tls_support::Pki::new();
    let requests = Arc::new(AtomicUsize::new(0));
    let server = Server::builder().tls(pki.server_config());
    let server = server.bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    // Counts every credential that would be reported.
    let protected = ProtectCredentials::new(service(&requests))
        .on_exposed(|_| async {})
        .max_exposed(0, LIMIT);
    tokio::spawn(server.serve(protected.clone()));
    let client = Client::builder().tls(pki.client_config(&[])).build();
    let uri = format!("https://localhost:{port}/?access_token=t");
    let sent = request(&uri, &[("authorization", "Bearer t"), ("cookie", "a=b")]);
    let response = tokio::time::timeout(LIMIT, client.request(sent)).await;
    assert_eq!(response.unwrap().unwrap().status(), StatusCode::OK);
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    assert_eq!(protected.unreported(), 0);
}

#[tokio::test]
async fn the_application_says_which_requests_were_secure() {
    let requests = Arc::new(AtomicUsize::new(0));
    let proto = HeaderName::from_static("x-forwarded-proto");
    let service = ProtectCredentials::new(service(&requests)).secure_if(move |head| {
        head.headers
            .get(&proto)
            .is_some_and(|v| v.as_bytes() == b"https")
    });
    let authorization = ("authorization", "Bearer t");
    let secure = [authorization, ("x-forwarded-proto", "https")];
    let response = service.call(request("http://h/", &secure)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = service.call(request("http://h/", &[authorization])).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn exposed_credentials_are_reported() {
    let (sender, mut exposed) = mpsc::unbounded_channel();
    let detector = Detector::new().with_field(HeaderName::from_static("x-api-key"));
    let service = ProtectCredentials::new(service(&Arc::default()))
        .detector(detector)
        .on_exposed(move |credential| {
            let sender = sender.clone();
            async move { sender.send(credential).unwrap() }
        });
    let fields = [("authorization", "Bearer t"), ("x-api-key", "k")];
    service
        .call(request("http://h/?access_token=q", &fields))
        .await;
    let mut seen = Vec::new();
    for _ in 0..3 {
        let credential = tokio::time::timeout(LIMIT, exposed.recv()).await;
        let credential = credential.unwrap().unwrap();
        seen.push((credential.source().clone(), credential.data().to_vec()));
    }
    let expected = [
        (Source::Field(HeaderName::AUTHORIZATION), b"t".to_vec()),
        (
            Source::Field(HeaderName::from_static("x-api-key")),
            b"k".to_vec(),
        ),
        (Source::QueryParam("access_token".into()), b"q".to_vec()),
    ];
    assert_eq!(seen, expected);
}

#[tokio::test(start_paused = true)]
async fn guesses_are_reported_at_a_limited_rate() {
    let reports = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&reports);
    let service = ProtectCredentials::new(service(&Arc::default()))
        .max_exposed(2, Duration::from_secs(60))
        .on_exposed(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            // The answer does not wait for this.
            std::future::pending()
        });
    // One request with many guesses counts as many.
    let guesses = [("cookie", "a=1; b=2; c=3"), ("authorization", "Bearer t")];
    let clone = service.clone();
    let response = clone.call(request("http://h/", &guesses)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(reports.load(Ordering::SeqCst), 2);
    assert_eq!(service.unreported(), 2);

    tokio::time::sleep(Duration::from_secs(30)).await;
    let response = service.call(request("http://h/", &guesses)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(reports.load(Ordering::SeqCst), 3);
    assert_eq!(service.unreported(), 5);
}

#[cfg(feature = "hsts")]
#[tokio::test]
async fn other_cleartext_requests_can_be_redirected() {
    use whitetext::hsts::Policy;
    use whitetext::server::StrictTransport;

    let strict = StrictTransport::new(service(&Arc::default()), Policy::new(100));
    let service = ProtectCredentials::new(strict);
    let response = service.call(request("http://h/", &[])).await;
    assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT);
    let exposed = request("http://h/", &[("authorization", "Bearer t")]);
    let response = service.call(exposed).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(!response.head.headers.contains(HeaderName::LOCATION));
}
