//! JSON (RFC 8259) and CBOR (RFC 8949) content scenarios.
//!
//! - `data-server <protocol> <port>` takes a `POST` of JSON on
//!   [`FROM_JSON`] and answers with the value in CBOR, and a `POST` of CBOR
//!   on [`FROM_CBOR`] and answers with the value in JSON; it refuses other
//!   content as `ReadError::response` does;
//! - `data-client <protocol> <base> convert` sends the value of [`JSON`]
//!   and [`CBOR`] to both paths of that server and checks the answers;
//! - `data-client <protocol> <base> store` stores it in both formats under
//!   [`STORE`] on a WebDAV server (the suites' own), reads it back and
//!   removes it: a server other than whitetext carries the content.
//!
//! The client prints a `PASS` or `FAIL` line per check and fails when any
//! check failed.

use std::time::Duration;

use whitetext::cbor;
use whitetext::client::Client;
use whitetext::json;
use whitetext::server::Server;
use whitetext::{Body, HeaderName, Method, Request, RequestHead, Response, ResponseHead};
use whitetext::{StatusCode, Uri};

use crate::H2C;

/// Takes JSON and answers with CBOR.
pub(crate) const FROM_JSON: &str = "/data/from-json";
/// Takes CBOR and answers with JSON.
pub(crate) const FROM_CBOR: &str = "/data/from-cbor";
/// The path without extension of the resources that the client stores.
pub(crate) const STORE: &str = "/dav/data";

/// A value with escapes, numbers of every kind, `null` and nested items, as
/// `tests/e2e/data.py` has it too.
const JSON: &str = r#"{"text":"\u00fc\ud83d\ude00","numbers":[0,-1,1.5,18446744073709551615,1e300],"flags":[true,false,null],"nested":{"a":{"b":[]}}}"#;
/// The same value in the preferred serialization of CBOR.
const CBOR: &[u8] = b"\xA4\x64text\x66\xC3\xBC\xF0\x9F\x98\x80\x67numbers\x85\x00\x20\xF9\x3E\x00\x1B\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFB\x7E\x37\xE4\x3C\x88\x00\x75\x9C\x65flags\x83\xF5\xF4\xF6\x66nested\xA1\x61a\xA1\x61b\x80";

/// The largest content that the server and the client read.
const LIMIT: usize = 4096;

/// How long the client waits for all checks.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Runs the client checks of `mode` against `base` (scheme and authority).
pub(crate) async fn client(protocol: &str, base: &str, mode: &str) -> Result<(), String> {
    let client = Client::builder()
        .http2_prior_knowledge(protocol == H2C)
        .build();
    let checks = async {
        match mode {
            "convert" => Ok(vec![
                ("json-to-cbor", from_json(&client, base).await),
                ("cbor-to-json", from_cbor(&client, base).await),
            ]),
            "store" => Ok(vec![
                ("store-json", store_json(&client, base).await),
                ("store-cbor", store_cbor(&client, base).await),
            ]),
            _ => Err(format!("unknown mode `{mode}`")),
        }
    };
    let results = tokio::time::timeout(TIMEOUT, checks)
        .await
        .map_err(|_| format!("no result within {TIMEOUT:?}"))??;
    let mut failed = Vec::new();
    for (name, result) in results {
        match result {
            Ok(()) => println!("PASS {name}"),
            Err(failure) => {
                println!("FAIL {name}: {failure}");
                failed.push(name);
            }
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("checks failed: {}", failed.join(", ")))
    }
}

async fn from_json(client: &Client, base: &str) -> Result<(), String> {
    let request = json::request(head(Method::POST, base, FROM_JSON)?, &json_value()?);
    check_cbor(send(client, request).await?).await
}

async fn from_cbor(client: &Client, base: &str) -> Result<(), String> {
    let request = cbor::request(head(Method::POST, base, FROM_CBOR)?, &cbor_value()?);
    check_json(send(client, request).await?).await
}

async fn store_json(client: &Client, base: &str) -> Result<(), String> {
    let path = &format!("{STORE}.json");
    let request = json::request(head(Method::PUT, base, path)?, &json_value()?);
    check_json(store(client, base, path, request).await?).await?;
    remove(client, base, path).await
}

async fn store_cbor(client: &Client, base: &str) -> Result<(), String> {
    let path = &format!("{STORE}.cbor");
    let request = cbor::request(head(Method::PUT, base, path)?, &cbor_value()?);
    check_cbor(store(client, base, path, request).await?).await?;
    remove(client, base, path).await
}

fn json_value() -> Result<json::Value, String> {
    json::Value::parse(JSON.as_bytes()).map_err(|error| error.to_string())
}

fn cbor_value() -> Result<cbor::Value, String> {
    cbor::Value::decode(CBOR).map_err(|error| error.to_string())
}

fn head(method: Method, base: &str, path: &str) -> Result<RequestHead, String> {
    let uri = Uri::from_bytes(format!("{base}{path}").as_bytes())
        .map_err(|error| format!("{base}{path}: {error}"))?;
    Ok(RequestHead::from_uri(method, uri))
}

/// Sends a request and returns the response if it is a success.
async fn send(client: &Client, request: Request<Body>) -> Result<Response<Body>, String> {
    let method = request.method().clone();
    let response = client
        .request(request)
        .await
        .map_err(|error| format!("{method}: {error}"))?;
    if response.status().is_success() {
        Ok(response)
    } else {
        Err(format!("{method}: {}", response.status()))
    }
}

/// Stores the content of `request` at `path` and gets it back.
async fn store(
    client: &Client,
    base: &str,
    path: &str,
    request: Request<Body>,
) -> Result<Response<Body>, String> {
    finish(send(client, request).await?).await?;
    send(
        client,
        Request::new(head(Method::GET, base, path)?, Body::empty()),
    )
    .await
}

async fn remove(client: &Client, base: &str, path: &str) -> Result<(), String> {
    let request = Request::new(head(Method::DELETE, base, path)?, Body::empty());
    finish(send(client, request).await?).await
}

/// Reads the rest of a response that does not matter.
async fn finish(response: Response<Body>) -> Result<(), String> {
    match response.body.collect_limited(LIMIT).await {
        Ok(_) => Ok(()),
        Err(error) => Err(format!("body: {error}")),
    }
}

async fn check_json(response: Response<Body>) -> Result<(), String> {
    let value = json::read(&response.head.headers, response.body, LIMIT)
        .await
        .map_err(|error| error.to_string())?;
    // Compared as CBOR, in which a number has one form.
    if cbor::Value::from_json(&value).to_cbor() == CBOR {
        Ok(())
    } else {
        Err(format!("got {value}"))
    }
}

async fn check_cbor(response: Response<Body>) -> Result<(), String> {
    let value = cbor::read(&response.head.headers, response.body, LIMIT)
        .await
        .map_err(|error| error.to_string())?;
    if value.to_cbor() == CBOR {
        Ok(())
    } else {
        Err(format!("got {value}"))
    }
}

/// Serves the two paths on `port`.
pub(crate) async fn server(protocol: &str, port: u16) -> Result<(), String> {
    let server = Server::builder()
        .http2(protocol == H2C)
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("data server on port {port} ({protocol})");
    server
        .serve(answer)
        .await
        .map_err(|error| format!("server failed: {error}"))
}

async fn answer(request: Request<Body>) -> Response<Body> {
    let path = request.head.path.as_ref().map_or("", |p| p.path());
    eprintln!("{} {path} {}", request.method(), request.head.version);
    let ok = ResponseHead::new(StatusCode::OK);
    match (request.method(), path) {
        (&Method::POST, FROM_JSON) => {
            match json::read(&request.head.headers, request.body, LIMIT).await {
                Ok(value) => cbor::response(ok, &cbor::Value::from_json(&value)),
                Err(error) => error.response(),
            }
        }
        (&Method::POST, FROM_CBOR) => {
            let value = match cbor::read(&request.head.headers, request.body, LIMIT).await {
                Ok(value) => value,
                Err(error) => return error.response(),
            };
            match value.to_json() {
                Ok(value) => json::response(ok, &value),
                Err(error) => {
                    eprintln!("not in JSON: {error}");
                    empty(StatusCode::UNPROCESSABLE_CONTENT)
                }
            }
        }
        (_, FROM_JSON | FROM_CBOR) => {
            let mut response = empty(StatusCode::METHOD_NOT_ALLOWED);
            response.head.headers.insert(
                HeaderName::ALLOW,
                whitetext::HeaderValue::from_static("POST"),
            );
            response
        }
        _ => empty(StatusCode::NOT_FOUND),
    }
}

fn empty(status: StatusCode) -> Response<Body> {
    Response::new(ResponseHead::new(status), Body::empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_forms_are_the_same_value() {
        let value = json_value().unwrap();
        assert_eq!(cbor::Value::from_json(&value).to_cbor(), CBOR);
        assert_eq!(cbor_value().unwrap().to_cbor(), CBOR);
    }

    #[tokio::test]
    async fn the_server_converts_and_refuses() {
        let request = |path: &str, method| {
            let mut head = head(method, "http://server", path).unwrap();
            head.headers.remove(HeaderName::CONTENT_TYPE);
            head
        };
        let post = json::request(request(FROM_JSON, Method::POST), &json_value().unwrap());
        check_cbor(answer(post).await).await.unwrap();
        let post = cbor::request(request(FROM_CBOR, Method::POST), &cbor_value().unwrap());
        check_json(answer(post).await).await.unwrap();
        let bytes = cbor::Value::Integer(1.into());
        let map: cbor::Map = [(bytes, cbor::Value::Null)].into_iter().collect();
        let post = cbor::request(request(FROM_CBOR, Method::POST), &map.into());
        assert_eq!(answer(post).await.status(), 422);
        let wrong = json::request(request(FROM_CBOR, Method::POST), &json::Value::Null);
        assert_eq!(answer(wrong).await.status(), 415);
        let get = Request::new(request(FROM_JSON, Method::GET), Body::empty());
        assert_eq!(answer(get).await.status(), 405);
    }
}
