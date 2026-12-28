//! JSON Patch (RFC 6902) and JSON Merge Patch (RFC 7396) in `PATCH`
//! requests, between the client and the server over HTTP/1.1 and `h2c`.

#![cfg(all(feature = "h1", feature = "json-patch", feature = "json-merge-patch"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use whitetext::client::Client;
use whitetext::json::{self, Value};
use whitetext::json_patch::{ApplyErrorKind, InvalidPatch, Patch};
use whitetext::patch::{self, JsonPatchFormat};
use whitetext::server::Server;
use whitetext::{
    Body, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Response,
    ResponseHead, StatusCode, Uri, json_merge_patch, json_patch,
};

const LIMIT: usize = 1000;

/// Serves one document, which `PATCH` changes in either format.
async fn start(document: &str) -> (String, Arc<Mutex<Value>>) {
    let document = Value::parse(document.as_bytes()).unwrap();
    let document = Arc::new(Mutex::new(document));
    let shared = Arc::clone(&document);
    let service = move |request: Request<Body>| {
        let document = Arc::clone(&shared);
        async move {
            assert_eq!(*request.method(), Method::PATCH);
            let patch = match patch::read_json(&request.head.headers, request.body, LIMIT).await {
                Ok(patch) => patch,
                Err(error) => return error.response(),
            };
            let mut document = document.lock().unwrap();
            match patch.apply(&document) {
                Ok(changed) => *document = changed,
                Err(e) => return Response::new(ResponseHead::new(e.status()), Body::empty()),
            }
            json::response(ResponseHead::new(StatusCode::OK), &document)
        }
    };
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    (format!("http://{addr}/"), document)
}

fn head(base: &str) -> RequestHead {
    RequestHead::from_uri(Method::PATCH, Uri::from_bytes(base.as_bytes()).unwrap())
}

fn patch_of(text: &str) -> Patch {
    Patch::parse(text.as_bytes()).unwrap()
}

async fn both_formats(client: Client) {
    let (base, document) = start(r#"{"a":[1],"b":"x"}"#).await;

    let patch = patch_of(r#"[{"op":"add","path":"/a/-","value":2},{"op":"remove","path":"/b"}]"#);
    let request = json_patch::request(head(&base), &patch);
    let response = client.request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let changed = json::read(&response.head.headers, response.body, LIMIT);
    assert_eq!(changed.await.unwrap().to_json(), r#"{"a":[1,2]}"#);

    let merge = Value::parse(br#"{"a":null,"c":{"d":null,"e":3}}"#).unwrap();
    let request = json_merge_patch::request(head(&base), &merge);
    let response = client.request(request).await.unwrap();
    let changed = json::read(&response.head.headers, response.body, LIMIT);
    assert_eq!(changed.await.unwrap().to_json(), r#"{"c":{"e":3}}"#);

    // The first operation would apply, but the patch does not.
    let patch = patch_of(r#"[{"op":"remove","path":"/c"},{"op":"remove","path":"/c"}]"#);
    let request = json_patch::request(head(&base), &patch);
    let response = client.request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(document.lock().unwrap().to_json(), r#"{"c":{"e":3}}"#);

    // Plain JSON is refused, with the formats that the server takes.
    let request = json::request(head(&base), &merge);
    let response = client.request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let accept = patch::AcceptPatch::from_headers(&response.head.headers);
    let accept = accept.unwrap().unwrap();
    assert!(accept.accepts(json_patch::MEDIA_TYPE.as_bytes()));
    assert!(accept.accepts(json_merge_patch::MEDIA_TYPE.as_bytes()));
}

#[tokio::test]
async fn over_http1() {
    both_formats(Client::new()).await;
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn over_h2c() {
    let client = Client::builder().http2_prior_knowledge(true).build();
    both_formats(client).await;
}

fn typed(content_type: &'static str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let value = HeaderValue::from_static(content_type);
    headers.append(HeaderName::CONTENT_TYPE, value);
    headers
}

#[tokio::test]
async fn the_media_type_must_be_that_of_the_format() {
    for content_type in [
        "application/json",
        "application/problem+json",
        "text/plain",
        "json-patch",
    ] {
        let headers = typed(content_type);
        let error = json_patch::read(&headers, Body::full("[]"), LIMIT).await;
        let response = error.unwrap_err().response();
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let accept = response.head.headers.get(HeaderName::ACCEPT_PATCH).unwrap();
        assert_eq!(accept.as_bytes(), json_patch::MEDIA_TYPE.as_bytes());
        assert!(!response.head.headers.contains(HeaderName::ACCEPT));
        let error = json_merge_patch::read(&headers, Body::full("{}"), LIMIT).await;
        let response = error.unwrap_err().response();
        let accept = response.head.headers.get(HeaderName::ACCEPT_PATCH).unwrap();
        assert_eq!(accept.as_bytes(), json_merge_patch::MEDIA_TYPE.as_bytes());
        let error = patch::read_json(&headers, Body::full("{}"), LIMIT).await;
        let response = error.unwrap_err().response();
        let accept = response.head.headers.get(HeaderName::ACCEPT_PATCH).unwrap();
        assert_eq!(accept.as_bytes(), JsonPatchFormat::ACCEPT_PATCH.as_bytes());
    }
    // Each format refuses the other, and two types are none.
    let headers = typed(json_merge_patch::MEDIA_TYPE);
    assert!(
        json_patch::read(&headers, Body::full("[]"), LIMIT)
            .await
            .is_err()
    );
    let mut headers = typed(json_patch::MEDIA_TYPE);
    assert!(
        json_merge_patch::read(&headers, Body::full("[]"), LIMIT)
            .await
            .is_err()
    );
    assert!(
        json_patch::read(&headers, Body::full("[]"), LIMIT)
            .await
            .is_ok()
    );
    let again = HeaderValue::from_static(json_patch::MEDIA_TYPE);
    headers.append(HeaderName::CONTENT_TYPE, again);
    assert!(
        json_patch::read(&headers, Body::full("[]"), LIMIT)
            .await
            .is_err()
    );
    assert!(
        patch::read_json(&headers, Body::full("[]"), LIMIT)
            .await
            .is_err()
    );

    let headers = typed("Application/JSON-Patch+JSON; charset=utf-8");
    let patch = patch::read_json(&headers, Body::full("[]"), LIMIT)
        .await
        .unwrap();
    assert_eq!(patch.format(), JsonPatchFormat::JsonPatch);
}

#[tokio::test]
async fn requests_replace_the_media_type() {
    let mut json = head("http://localhost/");
    json.headers.append(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let request = json_patch::request(json.clone(), &Patch::new());
    let mut types = request.head.headers.get_all(HeaderName::CONTENT_TYPE);
    assert_eq!(
        types.next().unwrap().as_bytes(),
        json_patch::MEDIA_TYPE.as_bytes()
    );
    assert!(types.next().is_none());
    let request = json_merge_patch::request(json, &Value::Null);
    let content_type = request.head.headers.get(HeaderName::CONTENT_TYPE).unwrap();
    assert_eq!(
        content_type.as_bytes(),
        json_merge_patch::MEDIA_TYPE.as_bytes()
    );
}

#[tokio::test]
async fn bad_content_is_refused() {
    let headers = typed(json_patch::MEDIA_TYPE);
    let error = json_patch::read(&headers, Body::full("{}"), LIMIT).await;
    let error = error.unwrap_err();
    assert!(matches!(
        &error,
        json_patch::ReadError::Syntax(InvalidPatch::NotAnArray)
    ));
    assert_eq!(error.response().status(), StatusCode::BAD_REQUEST);
    let long = Body::full(" ".repeat(LIMIT + 1));
    let error = json_patch::read(&headers, long, LIMIT).await.unwrap_err();
    assert!(matches!(
        &error,
        json_patch::ReadError::Body(e) if matches!(e.kind(), ErrorKind::BodyTooLarge)
    ));
    assert_eq!(error.response().status(), StatusCode::CONTENT_TOO_LARGE);
    let mut encoded = headers.clone();
    let gzip = HeaderValue::from_static("gzip");
    encoded.append(HeaderName::CONTENT_ENCODING, gzip);
    let error = json_patch::read(&encoded, Body::full("[]"), LIMIT).await;
    assert!(matches!(error, Err(json_patch::ReadError::ContentEncoding)));

    let headers = typed(json_merge_patch::MEDIA_TYPE);
    let error = json_merge_patch::read(&headers, Body::full(r#"{"a":1,"a":2}"#), LIMIT).await;
    assert_eq!(error.unwrap_err().status(), StatusCode::BAD_REQUEST);

    let patch = patch_of(r#"[{"op":"remove","path":""}]"#);
    let error = patch.apply(&Value::Null).unwrap_err();
    assert_eq!(error.kind(), ApplyErrorKind::RemovesDocument);
}
