//! JSON (RFC 8259) and CBOR (RFC 8949) as message content, between the
//! client and the server over HTTP/1.1 and `h2c`.

#![cfg(all(feature = "h1", feature = "json", feature = "cbor"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use whitetext::client::Client;
use whitetext::server::Server;
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri, cbor, json,
};

const LIMIT: usize = 1000;

/// Converts JSON content to CBOR and CBOR to JSON.
async fn convert(request: Request<Body>) -> Response<Body> {
    let headers = &request.head.headers;
    let head = ResponseHead::new(StatusCode::OK);
    if cbor::is_cbor(headers) {
        match cbor::read(headers, request.body, LIMIT).await {
            Ok(value) => json::response(head, &value.to_json().unwrap()),
            Err(error) => error.response(),
        }
    } else {
        match json::read(headers, request.body, LIMIT).await {
            Ok(value) => cbor::response(head, &cbor::Value::from_json(&value)),
            Err(error) => error.response(),
        }
    }
}

async fn start() -> String {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(convert));
    format!("http://{addr}/")
}

fn post(base: &str) -> RequestHead {
    RequestHead::from_uri(Method::POST, Uri::from_bytes(base.as_bytes()).unwrap())
}

fn set(head: &mut RequestHead, name: HeaderName, value: &'static str) {
    head.headers.append(name, HeaderValue::from_static(value));
}

fn field(response: &Response<Body>, name: HeaderName) -> &str {
    let value = response.head.headers.get(name).unwrap();
    std::str::from_utf8(value.as_bytes()).unwrap()
}

async fn round_trip(client: Client) {
    let base = start().await;
    let value = json::Value::parse(br#"{"a": [1, 2.5, "x"], "b": null}"#).unwrap();

    let request = json::request(post(&base), &value);
    let response = client.request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        field(&response, HeaderName::CONTENT_TYPE),
        "application/cbor"
    );
    let answer = cbor::read(&response.head.headers, response.body, LIMIT);
    let answer = answer.await.unwrap();
    assert_eq!(answer, cbor::Value::from_json(&value));

    let request = cbor::request(post(&base), &answer);
    let response = client.request(request).await.unwrap();
    assert_eq!(
        field(&response, HeaderName::CONTENT_TYPE),
        "application/json"
    );
    let answer = json::read(&response.head.headers, response.body, LIMIT);
    assert_eq!(answer.await.unwrap(), value);
}

#[tokio::test]
async fn over_http1() {
    round_trip(Client::new()).await;
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn over_h2c() {
    let client = Client::builder().http2_prior_knowledge(true).build();
    round_trip(client).await;
}

#[tokio::test]
async fn servers_refuse_other_content() {
    let base = start().await;
    let send = async |content_type: Option<&'static str>, coding: Option<&'static str>, body| {
        let mut head = post(&base);
        if let Some(value) = content_type {
            set(&mut head, HeaderName::CONTENT_TYPE, value);
        }
        if let Some(value) = coding {
            set(&mut head, HeaderName::CONTENT_ENCODING, value);
        }
        let request = Request::new(head, body);
        Client::new().request(request).await.unwrap()
    };
    let json = Some("application/json");

    for other in [None, Some("text/plain"), Some("application/xml")] {
        let response = send(other, None, Body::from("{}")).await;
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(field(&response, HeaderName::ACCEPT), "application/json");
    }
    let response = send(json, Some("gzip"), Body::from("{}")).await;
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(field(&response, HeaderName::ACCEPT_ENCODING), "identity");

    let response = send(json, None, Body::from("{,}")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response = send(Some("application/cbor"), None, Body::from("{}")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Too large, with a declared length and without.
    let large = format!("[{}]", " ".repeat(LIMIT));
    let response = send(json, None, Body::from(large.clone())).await;
    assert_eq!(response.status(), StatusCode::CONTENT_TOO_LARGE);
    let (mut sender, body) = Body::channel(1);
    tokio::spawn(async move {
        if sender.send_data(large).await.is_ok() {
            sender.finish();
        }
    });
    let response = send(json, None, body).await;
    assert_eq!(response.status(), StatusCode::CONTENT_TOO_LARGE);

    let response = send(json, Some("identity"), Body::from("{}")).await;
    assert_eq!(response.status(), StatusCode::OK);
}

fn headers(content_types: &[&'static str]) -> whitetext::HeaderMap {
    let fields = content_types.iter();
    fields
        .map(|v| (HeaderName::CONTENT_TYPE, HeaderValue::from_static(v)))
        .collect()
}

#[test]
fn recognizes_media_types() {
    for json in [
        "application/json",
        "Application/JSON; charset=utf-8",
        "application/problem+json",
        "application/vnd.example.v1+JSON;x=\"y\"",
    ] {
        assert!(json::is_json(&headers(&[json])), "{json}");
        assert!(!cbor::is_cbor(&headers(&[json])), "{json}");
    }
    for cbor in ["application/cbor", "application/senml+cbor"] {
        assert!(cbor::is_cbor(&headers(&[cbor])), "{cbor}");
        assert!(!json::is_json(&headers(&[cbor])), "{cbor}");
    }
    for other in [
        "text/plain",
        "application/jsonx",
        "application/x-json",
        "application/json-seq",
        "application/+json",
        "application/json+xml",
        "application/cbor-seq",
        "application/json, text/plain",
        "json",
        "",
    ] {
        assert!(!json::is_json(&headers(&[other])), "{other}");
        assert!(!cbor::is_cbor(&headers(&[other])), "{other}");
    }
    assert!(!json::is_json(&headers(&[])));
    assert!(!json::is_json(&headers(&[
        "application/json",
        "application/json"
    ])));
}

#[tokio::test]
async fn keeps_a_more_specific_media_type() {
    let mut head = ResponseHead::new(StatusCode::NOT_FOUND);
    let problem = HeaderValue::from_static("application/problem+json");
    head.headers.append(HeaderName::CONTENT_TYPE, problem);
    let response = json::response(head, &json::Value::from("x"));
    assert_eq!(
        field(&response, HeaderName::CONTENT_TYPE),
        "application/problem+json"
    );
    assert_eq!(response.head.headers.len(), 1);
    assert_eq!(response.body.collect().await.unwrap(), b"\"x\"");
}

#[tokio::test]
async fn options_reach_the_parsers() {
    let json = headers(&["application/json"]);
    let text = r#"{"a":1,"a":2}"#;
    let error = json::read(&json, Body::from(text), LIMIT)
        .await
        .unwrap_err();
    assert!(matches!(error, json::ReadError::Syntax(_)));
    assert_eq!(
        error.to_string(),
        "invalid JSON at byte 7: duplicate member name"
    );
    let options = json::ParseOptions::rfc8259();
    let value = json::read_with(&json, Body::from(text), LIMIT, options).await;
    assert_eq!(value.unwrap().to_json(), r#"{"a":2}"#);

    let cbor = headers(&["application/cbor"]);
    let data = b"\xA2\x01\x01\x01\x02";
    assert!(
        cbor::read(&cbor, Body::from(&data[..]), LIMIT)
            .await
            .is_err()
    );
    let options = cbor::DecodeOptions::new().allow_duplicate_keys(true);
    let value = cbor::read_with(&cbor, Body::from(&data[..]), LIMIT, options).await;
    assert_eq!(value.unwrap().to_string(), "{1: 1, 1: 2}");
}

#[tokio::test]
async fn a_truncated_body_is_an_error() {
    let (mut sender, body) = Body::channel(1);
    // A complete JSON text, but not the complete body.
    sender.send_data("1").await.unwrap();
    drop(sender);
    let error = json::read(&headers(&["application/json"]), body, LIMIT).await;
    match error.unwrap_err() {
        json::ReadError::Body(e) => assert!(matches!(e.kind(), ErrorKind::BodyIncomplete)),
        other => panic!("{other:?}"),
    }
}
