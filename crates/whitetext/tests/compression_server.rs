//! `server::Compress` and `server::Decompress`.

#![cfg(all(feature = "h1", feature = "gzip", feature = "zstd"))]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;

use whitetext::client::{Builder, Client};
use whitetext::compression::negotiate::ResponsePolicy;
use whitetext::compression::{
    ContentCoding, DecodeError, DecodeOptions, EncodeOptions, content_codings, encode_request,
};
use whitetext::server::{Compress, Decompress, Server, Service};
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

async fn spawn(service: impl Service) -> SocketAddr {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    addr
}

/// The clients of each protocol.
fn clients(build: impl Fn(Builder) -> Builder) -> Vec<Client> {
    vec![
        build(Client::builder()).build(),
        #[cfg(feature = "h2")]
        build(Client::builder().http2_prior_knowledge(true)).build(),
    ]
}

fn request(
    addr: SocketAddr,
    method: Method,
    fields: &[(&'static str, &'static str)],
    body: Body,
) -> Request<Body> {
    let uri = Uri::from_bytes(format!("http://{addr}/").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(method, uri);
    for &(name, value) in fields {
        let name = HeaderName::from_static(name);
        head.headers.append(name, HeaderValue::from_static(value));
    }
    Request::new(head, body)
}

fn page() -> String {
    "whitetext ".repeat(20_000)
}

async fn serve_page(request: Request<Body>) -> Response<Body> {
    let mut head = ResponseHead::new(StatusCode::OK);
    for (name, value) in [("content-type", "text/plain"), ("etag", "\"1\"")] {
        let name = HeaderName::from_static(name);
        head.headers.insert(name, HeaderValue::from_static(value));
    }
    if *request.method() == Method::HEAD {
        head.headers.insert(
            HeaderName::CONTENT_LENGTH,
            HeaderValue::from_u64(page().len() as u64),
        );
        return Response::new(head, Body::empty());
    }
    Response::new(head, Body::from(page()))
}

fn field<'a>(response: &'a Response<Body>, name: &str) -> &'a str {
    let value = response.headers().get(name);
    value.map_or("", |value| value.to_str().unwrap())
}

#[tokio::test]
async fn responses_are_encoded_for_those_who_ask() {
    let addr = spawn(Compress::new(serve_page)).await;
    for client in clients(|builder| builder) {
        let send = async |method: Method, accept: &'static str| {
            let fields = [("accept-encoding", accept)];
            let request = request(addr, method, &fields, Body::empty());
            client.request(request).await.unwrap()
        };
        let response = send(Method::GET, "gzip").await;
        assert_eq!(field(&response, "content-encoding"), "gzip");
        assert_eq!(field(&response, "vary"), "accept-encoding");
        assert_eq!(field(&response, "etag"), "W/\"1\"");
        let encoded = response.body.collect().await.unwrap();
        assert!(encoded.starts_with(&[0x1f, 0x8b]) && encoded.len() < 10_000);

        let response = send(Method::HEAD, "gzip;q=0.5, zstd").await;
        assert_eq!(field(&response, "content-encoding"), "zstd");
        assert!(response.headers().get("content-length").is_none());

        let response = send(Method::GET, "identity").await;
        assert_eq!(field(&response, "content-encoding"), "");
        assert_eq!(field(&response, "vary"), "accept-encoding");
        assert_eq!(field(&response, "etag"), "\"1\"");
        assert!(response.body.collect().await.unwrap() == page().as_bytes());
    }
    for client in clients(|builder| builder.decompress(DecodeOptions::new())) {
        let request = request(addr, Method::GET, &[], Body::empty());
        let response = client.request(request).await.unwrap();
        assert_eq!(field(&response, "etag"), "W/\"1\"");
        assert!(response.body.collect().await.unwrap() == page().as_bytes());
    }
}

#[tokio::test]
async fn settings() {
    let policy = ResponsePolicy::new().codings(&[ContentCoding::Gzip]);
    let options = EncodeOptions::new().level(ContentCoding::Gzip, 1).unwrap();
    let addr = spawn(Compress::new(serve_page).policy(policy).options(options)).await;
    for (accept, coding) in [("zstd", ""), ("zstd, gzip;q=0.1", "gzip")] {
        let fields = [("accept-encoding", accept)];
        let request = request(addr, Method::GET, &fields, Body::empty());
        let response = Client::new().request(request).await.unwrap();
        assert_eq!(field(&response, "content-encoding"), coding);
    }
}

/// What the service has so far reaches the client while it waits for more.
#[tokio::test]
async fn streamed_content_is_not_held_back() {
    let (events, received) = tokio::sync::mpsc::channel::<&str>(1);
    let received = std::sync::Arc::new(tokio::sync::Mutex::new(received));
    let addr = spawn(Compress::new(move |_request: Request<Body>| {
        let received = std::sync::Arc::clone(&received);
        async move {
            let mut head = ResponseHead::new(StatusCode::OK);
            let value = HeaderValue::from_static("text/event-stream");
            head.headers.insert(HeaderName::CONTENT_TYPE, value);
            let (mut tx, body) = Body::channel(1);
            tokio::spawn(async move {
                let mut received = received.lock().await;
                while let Some(event) = received.recv().await {
                    if event == "end" {
                        break;
                    }
                    tx.send_data(event).await.unwrap();
                }
                tx.finish();
            });
            Response::new(head, body)
        }
    }))
    .await;
    for client in clients(|builder| builder.decompress(DecodeOptions::new())) {
        let request = request(addr, Method::GET, &[], Body::empty());
        let mut response = client.request(request).await.unwrap();
        for event in ["data: 1\n\n", "data: 2\n\n"] {
            events.send(event).await.unwrap();
            let data = response.body.data().await.unwrap().unwrap();
            assert_eq!(data, event.as_bytes());
        }
        events.send("end").await.unwrap();
        assert!(response.body.data().await.is_none());
    }
}

/// Answers with the content, or 413 or 400 if it cannot be decoded.
async fn echo(request: Request<Body>) -> Response<Body> {
    assert!(content_codings(request.headers()).is_empty());
    let (status, body) = match request.body.collect().await {
        Ok(data) => (StatusCode::OK, data),
        Err(error) => match error.into_kind() {
            ErrorKind::ContentCoding(DecodeError::OutputLimit) => {
                (StatusCode::CONTENT_TOO_LARGE, Vec::new())
            }
            ErrorKind::ContentCoding(_) => (StatusCode::BAD_REQUEST, Vec::new()),
            _ => (StatusCode::INTERNAL_SERVER_ERROR, Vec::new()),
        },
    };
    Response::new(ResponseHead::new(status), Body::from(body))
}

#[tokio::test]
async fn requests_are_decoded() {
    let limit = DecodeOptions::new().max_output(Some(page().len() as u64));
    let addr = spawn(Decompress::new(echo).options(limit)).await;
    for client in clients(|builder| builder) {
        for (coding, extra, status) in [
            (Some(ContentCoding::Gzip), "", 200),
            (Some(ContentCoding::Zstd), "", 200),
            (Some(ContentCoding::Zstd), "!", 413),
            (None, "!", 200),
        ] {
            let sent = page() + extra;
            let mut request = request(addr, Method::POST, &[], Body::from(sent.clone()));
            if let Some(coding) = coding {
                request = encode_request(request, coding, &EncodeOptions::new()).unwrap();
            }
            let response = client.request(request).await.unwrap();
            assert_eq!(response.status().as_u16(), status);
            let body = response.body.collect().await.unwrap();
            assert!(status != 200 || body == sent.as_bytes());
        }
        for (fields, status) in [
            (&[("content-encoding", "gzip")][..], 400),
            (&[("content-encoding", "compress")], 415),
            (&[("content-encoding", "gzip, gzip, gzip, gzip")], 415),
            (
                &[
                    ("content-encoding", "gzip"),
                    ("content-range", "bytes 0-3/9"),
                ],
                415,
            ),
        ] {
            let request = request(addr, Method::PUT, fields, Body::from("data"));
            let response = client.request(request).await.unwrap();
            assert_eq!(response.status().as_u16(), status, "{fields:?}");
            let accepted = field(&response, "accept-encoding").contains("gzip");
            assert_eq!(accepted, status == 415);
        }
    }
}

#[tokio::test]
async fn accepted_codings() {
    let addr = spawn(Decompress::new(echo).codings(&[ContentCoding::Gzip])).await;
    let request = request(addr, Method::POST, &[], Body::from("data"));
    let request = encode_request(request, ContentCoding::Zstd, &EncodeOptions::new()).unwrap();
    let response = Client::new().request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(field(&response, "accept-encoding"), "gzip");
}
