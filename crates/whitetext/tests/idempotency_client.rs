//! `Client::request_idempotent`
//! (draft-ietf-httpapi-idempotency-key-header-09).

#![cfg(all(feature = "h1", feature = "idempotency-key"))]
#![allow(clippy::unwrap_used)]

use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use whitetext::client::Client;
use whitetext::idempotency::{IdempotencyKey, RetryPolicy, random_key};
use whitetext::{
    Body, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Uri,
};

/// What the server does with a request.
#[derive(Clone, Copy)]
enum Answer {
    /// Sends this and closes the connection.
    Send(&'static str),
    /// Closes the connection without a response.
    Close,
    /// Never answers.
    Hang,
}

const CREATED: Answer =
    Answer::Send("HTTP/1.1 201 Created\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok");

/// A server that answers the requests in turn, one for each connection, with
/// its address and the requests that it got.
async fn server(answers: &'static [Answer]) -> (String, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let (seen, requests) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut hanging = Vec::new();
        for answer in answers {
            let (mut io, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            // Every request here ends with this, whatever its framing.
            while !request.ends_with(b"end") && !request.ends_with(b"end\r\n0\r\n\r\n") {
                assert_ne!(io.read_buf(&mut request).await.unwrap(), 0);
            }
            seen.send(String::from_utf8(request).unwrap()).unwrap();
            match answer {
                Answer::Send(response) => io.write_all(response.as_bytes()).await.unwrap(),
                Answer::Close => {}
                Answer::Hang => hanging.push(io),
            }
        }
        std::future::pending::<()>().await;
    });
    (address, requests)
}

fn post(address: &str, body: impl Into<Body>) -> Request<Body> {
    let uri = Uri::from_bytes(format!("http://{address}/orders").as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(Method::POST, uri), body.into())
}

/// Retries almost at once.
fn policy() -> RetryPolicy {
    let mut policy = RetryPolicy::default();
    policy.delay = Duration::from_millis(1);
    policy
}

/// The value of `Idempotency-Key` in a request.
fn key(request: &str) -> IdempotencyKey {
    let mut lines = request.split("\r\n").filter_map(|line| {
        let (name, value) = line.split_once(": ")?;
        name.eq_ignore_ascii_case("idempotency-key")
            .then_some(value)
    });
    let mut headers = HeaderMap::new();
    let value = HeaderValue::from_bytes(lines.next().unwrap().as_bytes()).unwrap();
    headers.append(HeaderName::IDEMPOTENCY_KEY, value);
    assert_eq!(lines.next(), None);
    IdempotencyKey::from_headers(&headers).unwrap().unwrap()
}

/// All requests so far.
fn all(requests: &mut mpsc::UnboundedReceiver<String>) -> Vec<String> {
    std::iter::from_fn(|| requests.try_recv().ok()).collect()
}

#[tokio::test]
async fn sends_the_same_request_until_the_response_arrives() {
    let (address, mut requests) = server(&[
        Answer::Close,
        Answer::Send("HTTP/1.1 409 Conflict\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"),
        Answer::Send(
            "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        ),
        CREATED,
    ])
    .await;
    let response = Client::new()
        .request_idempotent(post(&address, "a=1 end"), &policy())
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 201);
    assert_eq!(response.body.collect().await.unwrap(), b"ok");
    let requests = all(&mut requests);
    assert_eq!(requests.len(), 4);
    assert!(key(&requests[0]).is_uuid());
    assert!(requests.iter().all(|request| *request == requests[0]));
}

#[tokio::test]
async fn keeps_the_key_of_the_request() {
    let (address, mut requests) = server(&[Answer::Close, CREATED]).await;
    let own = random_key().unwrap();
    let mut request = post(&address, "end");
    own.apply(&mut request.head.headers);
    let client = Client::new();
    client.request_idempotent(request, &policy()).await.unwrap();
    for request in all(&mut requests) {
        assert_eq!(key(&request), own);
    }
    assert_ne!(random_key().unwrap(), own);
}

#[tokio::test]
async fn other_responses_are_final() {
    for (status, answers) in [
        (
            422,
            &[Answer::Send(
                "HTTP/1.1 422 Unprocessable Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )],
        ),
        (
            500,
            &[Answer::Send(
                "HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )],
        ),
        // It asks to wait longer than the policy lets the client.
        (
            503,
            &[Answer::Send(
                "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 3600\r\n\
                 Connection: close\r\nContent-Length: 0\r\n\r\n",
            )],
        ),
    ] {
        let (address, mut requests) = server(answers).await;
        let response = Client::new()
            .request_idempotent(post(&address, "end"), &policy())
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(all(&mut requests).len(), 1);
    }
}

#[tokio::test]
async fn retries_end() {
    const BUSY: Answer =
        Answer::Send("HTTP/1.1 409 Conflict\r\nConnection: close\r\nContent-Length: 4\r\n\r\nbusy");
    let mut policy = policy();
    policy.max_retries = 1;
    // The last answer counts: a response, or an error.
    let (address, mut requests) = server(&[Answer::Close, BUSY]).await;
    let response = Client::new()
        .request_idempotent(post(&address, "end"), &policy)
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 409);
    assert_eq!(response.body.collect().await.unwrap(), b"busy");
    assert_eq!(all(&mut requests).len(), 2);

    let (address, mut requests) = server(&[BUSY, Answer::Close]).await;
    let result = Client::new()
        .request_idempotent(post(&address, "end"), &policy)
        .await;
    assert!(result.is_err());
    assert_eq!(all(&mut requests).len(), 2);
}

#[tokio::test]
async fn each_try_has_a_time_limit() {
    let mut policy = policy();
    policy.timeout = Some(Duration::from_millis(200));
    let (address, mut requests) = server(&[Answer::Hang, CREATED]).await;
    let response = Client::new()
        .request_idempotent(post(&address, "end"), &policy)
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 201);
    let requests = all(&mut requests);
    assert_eq!(requests.len(), 2);
    assert_eq!(key(&requests[0]), key(&requests[1]));

    policy.max_retries = 0;
    let (address, _requests) = server(&[Answer::Hang]).await;
    let error = Client::new()
        .request_idempotent(post(&address, "end"), &policy)
        .await
        .unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Timeout), "{error:?}");
}

#[tokio::test]
async fn waits_as_long_as_the_server_asks() {
    let (address, _requests) = server(&[
        Answer::Send(
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        ),
        CREATED,
    ])
    .await;
    let start = Instant::now();
    let response = Client::new()
        .request_idempotent(post(&address, "end"), &policy())
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 201);
    assert!(start.elapsed() >= Duration::from_secs(1));
}

#[tokio::test]
async fn a_streamed_body_is_sent_once() {
    let (address, mut requests) = server(&[Answer::Close, CREATED]).await;
    let (mut sender, body) = Body::channel(1);
    let request = tokio::spawn(async move {
        Client::new()
            .request_idempotent(post(&address, body), &policy())
            .await
    });
    sender.send_data("end").await.unwrap();
    sender.finish();
    assert!(request.await.unwrap().is_err());
    let requests = all(&mut requests);
    assert_eq!(requests.len(), 1);
    assert!(key(&requests[0]).is_uuid());
}

#[tokio::test]
async fn a_request_that_cannot_be_sent_fails_at_once() {
    let mut policy = policy();
    policy.delay = Duration::from_secs(3600);
    policy.max_delay = policy.delay;
    let client = Client::new();

    let mut request = post("127.0.0.1:9", "end");
    request.head.authority = None;
    let error = client.request_idempotent(request, &policy).await;
    assert!(matches!(error.unwrap_err().kind(), ErrorKind::InvalidUri));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut request = post(&listener.local_addr().unwrap().to_string(), "end");
    for length in ["3", "4"] {
        let length = HeaderValue::from_static(length);
        let headers = &mut request.head.headers;
        headers.append(HeaderName::CONTENT_LENGTH, length);
    }
    let error = client.request_idempotent(request, &policy).await;
    assert!(matches!(error.unwrap_err().kind(), ErrorKind::Http1(_)));
}

/// With the server of this crate: the connection breaks after the order was
/// placed, and the retry gets the response to it.
#[cfg(feature = "rustcrypto")]
#[tokio::test]
async fn an_order_is_placed_once() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use whitetext::security::crypto::rustcrypto::provider;
    use whitetext::server::{IdempotencyKeys, Idempotent, KeyUse, Server};
    use whitetext::{Response, ResponseHead, StatusCode};

    let orders = Arc::new(AtomicUsize::new(0));
    let placed = Arc::clone(&orders);
    let keys = IdempotencyKeys::new(provider())
        .unwrap()
        .key_use(|_| KeyUse::Required);
    let service = Idempotent::new(
        keys,
        |_: &Request<Body>| "anyone",
        move |request: Request<Body>| {
            let placed = Arc::clone(&placed);
            async move {
                let _ = request.body.collect().await;
                // Longer than the client waits for the first try.
                tokio::time::sleep(Duration::from_millis(400)).await;
                let n = placed.fetch_add(1, Ordering::SeqCst) + 1;
                let head = ResponseHead::new(StatusCode::CREATED);
                Response::new(head, Body::from(format!("order {n}")))
            }
        },
    );
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap().to_string();
    tokio::spawn(server.serve(service));

    let mut policy = RetryPolicy::default();
    policy.delay = Duration::from_millis(50);
    policy.max_retries = 20;
    policy.timeout = Some(Duration::from_millis(200));
    let response = Client::new()
        .request_idempotent(post(&address, "end"), &policy)
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 201);
    assert_eq!(response.body.collect().await.unwrap(), b"order 1");
    assert_eq!(orders.load(Ordering::SeqCst), 1);
}
