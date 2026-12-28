//! JSON Patch (RFC 6902) and JSON Merge Patch (RFC 7396) scenarios.
//!
//! - `patch-server <protocol> <port>` has one JSON document, which `PUT`
//!   replaces and `GET` returns with its `ETag`. `PATCH` changes it, with
//!   either format on [`ANY`] and with only one on [`JSON_PATCH_ONLY`] and
//!   [`MERGE_PATCH_ONLY`], and returns the changed document. `OPTIONS` says
//!   which formats the resource takes (`Accept-Patch`, RFC 5789 §3.1);
//! - `patch-client <protocol> <base>` changes the document with both formats
//!   and checks what the server refuses.
//!
//! The client prints a `PASS` or `FAIL` line per check and fails when any
//! check failed.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use whitetext::client::Client;
use whitetext::conditional::{Preconditions, Validators};
use whitetext::etag::EntityTag;
use whitetext::json::{self, Value};
use whitetext::json_patch::{self, Operation, Patch};
use whitetext::json_pointer::JsonPointer;
use whitetext::patch::{self, AcceptPatch, JsonPatchDocument, JsonPatchFormat};
use whitetext::server::check_preconditions;
use whitetext::{Body, HeaderName, HeaderValue, Method, Request, RequestHead};
use whitetext::{Response, ResponseHead, StatusCode, Uri, json_merge_patch};

use crate::transport;

/// The document, to change with a patch in either format.
pub(crate) const ANY: &str = "/document";
/// The same document, to change with a JSON Patch only.
pub(crate) const JSON_PATCH_ONLY: &str = "/document/json-patch";
/// The same document, to change with a JSON merge patch only.
pub(crate) const MERGE_PATCH_ONLY: &str = "/document/merge-patch";

/// The document that is changed, as `tests/e2e/patches.py` has it too: the
/// one of RFC 7396 §3, and a member that a JSON Pointer has to escape.
const DOCUMENT: &str = r#"{"title":"Goodbye!","author":{"givenName":"John","familyName":"Doe"},"tags":["example","sample"],"content":"This will be unchanged","a/b":{"m~n":1.50}}"#;
/// The JSON Patch of [`operations`], which has every operation.
#[cfg(test)]
const JSON_PATCH: &str = r#"[{"op":"test","path":"/a~1b/m~0n","value":1.5},{"op":"add","path":"/tags/1","value":"middle"},{"op":"add","path":"/tags/-","value":null},{"op":"remove","path":"/author/familyName"},{"op":"replace","path":"/title","value":"Hello!"},{"op":"copy","from":"/author","path":"/editor"},{"op":"move","from":"/content","path":"/author/note"}]"#;
/// [`DOCUMENT`] after the patch of [`operations`].
const PATCHED: &str = r#"{"title":"Hello!","author":{"givenName":"John","note":"This will be unchanged"},"tags":["example","middle","sample",null],"a/b":{"m~n":1.50},"editor":{"givenName":"John"}}"#;
/// The merge patch of RFC 7396 §3.
const MERGE_PATCH: &str = r#"{"title":"Hello!","phoneNumber":"+01-123-456-7890","author":{"familyName":null},"tags":["example"]}"#;
/// [`DOCUMENT`] after [`MERGE_PATCH`].
const MERGED: &str = r#"{"title":"Hello!","author":{"givenName":"John"},"tags":["example"],"content":"This will be unchanged","a/b":{"m~n":1.50},"phoneNumber":"+01-123-456-7890"}"#;

/// The largest content that the server and the client read.
const LIMIT: usize = 4096;

/// How long the client waits for all checks.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Runs the client checks against `base` (scheme and authority).
pub(crate) async fn client(protocol: &str, base: &str) -> Result<(), String> {
    let client = transport::client(protocol)?.build();
    let peer = Peer {
        client: &client,
        base,
    };
    let checks = async {
        [
            ("accept-patch", peer.accept_patch().await),
            ("json-patch", peer.json_patch().await),
            ("merge-patch", peer.merge_patch().await),
            ("conditional", peer.conditional().await),
            ("refused", peer.refused().await),
        ]
    };
    let results = tokio::time::timeout(TIMEOUT, checks)
        .await
        .map_err(|_| format!("no result within {TIMEOUT:?}"))?;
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

/// The server that the client checks.
struct Peer<'a> {
    client: &'a Client,
    base: &'a str,
}

impl Peer<'_> {
    /// `OPTIONS` names the formats that each resource takes.
    async fn accept_patch(&self) -> Result<(), String> {
        for (path, json_patch, merge_patch) in [
            (ANY, true, true),
            (JSON_PATCH_ONLY, true, false),
            (MERGE_PATCH_ONLY, false, true),
        ] {
            let request = Request::new(self.head(Method::OPTIONS, path)?, Body::empty());
            let response = self.send(request, StatusCode::NO_CONTENT).await?;
            check_accept_patch(&response, json_patch, merge_patch)
                .map_err(|error| format!("{path}: {error}"))?;
        }
        Ok(())
    }

    async fn json_patch(&self) -> Result<(), String> {
        for path in [ANY, JSON_PATCH_ONLY] {
            self.put(DOCUMENT).await?;
            let request = json_patch::request(self.head(Method::PATCH, path)?, &operations()?);
            check_document(self.send(request, StatusCode::OK).await?, PATCHED).await?;
            self.check(PATCHED).await?;
        }
        Ok(())
    }

    async fn merge_patch(&self) -> Result<(), String> {
        for path in [ANY, MERGE_PATCH_ONLY] {
            self.put(DOCUMENT).await?;
            let head = self.head(Method::PATCH, path)?;
            let request = json_merge_patch::request(head, &value(MERGE_PATCH)?);
            check_document(self.send(request, StatusCode::OK).await?, MERGED).await?;
            self.check(MERGED).await?;
        }
        Ok(())
    }

    /// Of two patches made for the same state, only the first applies.
    async fn conditional(&self) -> Result<(), String> {
        self.put(DOCUMENT).await?;
        let get = Request::new(self.head(Method::GET, ANY)?, Body::empty());
        let response = self.send(get, StatusCode::OK).await?;
        let etag = match response.head.headers.get(HeaderName::ETAG) {
            Some(etag) => etag.clone(),
            None => return Err("no ETag".into()),
        };
        check_document(response, DOCUMENT).await?;
        for status in [StatusCode::OK, StatusCode::PRECONDITION_FAILED] {
            let mut head = self.head(Method::PATCH, ANY)?;
            head.headers.insert(HeaderName::IF_MATCH, etag.clone());
            let request = json_merge_patch::request(head, &value(MERGE_PATCH)?);
            finish(self.send(request, status).await?).await?;
        }
        self.check(MERGED).await
    }

    /// Patches that do not apply leave the document as it is.
    async fn refused(&self) -> Result<(), String> {
        self.put(DOCUMENT).await?;
        let changed = Operation::Remove {
            path: pointer("/title")?,
        };
        let tested = Operation::Test {
            path: pointer("/content")?,
            value: Value::Null,
        };
        let whole = Operation::Remove { path: pointer("")? };
        for (operation, status) in [
            (tested, StatusCode::CONFLICT),
            (whole, StatusCode::UNPROCESSABLE_CONTENT),
        ] {
            let patch = Patch::from(vec![changed.clone(), operation]);
            let request = json_patch::request(self.head(Method::PATCH, ANY)?, &patch);
            finish(self.send(request, status).await?).await?;
        }
        let head = self.head(Method::PATCH, JSON_PATCH_ONLY)?;
        let request = json_merge_patch::request(head, &value(MERGE_PATCH)?);
        let response = self
            .send(request, StatusCode::UNSUPPORTED_MEDIA_TYPE)
            .await?;
        check_accept_patch(&response, true, false)?;
        finish(response).await?;
        self.check(DOCUMENT).await
    }

    fn head(&self, method: Method, path: &str) -> Result<RequestHead, String> {
        let base = self.base;
        let uri = Uri::from_bytes(format!("{base}{path}").as_bytes())
            .map_err(|error| format!("{base}{path}: {error}"))?;
        Ok(RequestHead::from_uri(method, uri))
    }

    /// Sends a request and returns the response if it has the status.
    async fn send(
        &self,
        request: Request<Body>,
        status: StatusCode,
    ) -> Result<Response<Body>, String> {
        let method = request.method().clone();
        let response = self
            .client
            .request(request)
            .await
            .map_err(|error| format!("{method}: {error}"))?;
        if response.status() == status {
            Ok(response)
        } else {
            let got = response.status();
            Err(format!("{method}: {got}, expected {status}"))
        }
    }

    /// Makes `document` the server's document.
    async fn put(&self, document: &str) -> Result<(), String> {
        let request = json::request(self.head(Method::PUT, ANY)?, &value(document)?);
        finish(self.send(request, StatusCode::NO_CONTENT).await?).await
    }

    /// Checks that the server's document is `expected`.
    async fn check(&self, expected: &str) -> Result<(), String> {
        let request = Request::new(self.head(Method::GET, ANY)?, Body::empty());
        check_document(self.send(request, StatusCode::OK).await?, expected).await
    }
}

/// A JSON Patch with every operation, `JSON_PATCH` in the tests.
fn operations() -> Result<Patch, String> {
    Ok(Patch::from(vec![
        Operation::Test {
            path: JsonPointer::from_tokens(["a/b", "m~n"]),
            value: value("1.5")?,
        },
        Operation::Add {
            path: pointer("/tags/1")?,
            value: Value::from("middle"),
        },
        Operation::Add {
            path: pointer("/tags/-")?,
            value: Value::Null,
        },
        Operation::Remove {
            path: pointer("/author/familyName")?,
        },
        Operation::Replace {
            path: pointer("/title")?,
            value: Value::from("Hello!"),
        },
        Operation::Copy {
            from: pointer("/author")?,
            path: pointer("/editor")?,
        },
        Operation::Move {
            from: pointer("/content")?,
            path: pointer("/author/note")?,
        },
    ]))
}

fn pointer(text: &str) -> Result<JsonPointer, String> {
    JsonPointer::parse(text).map_err(|error| error.to_string())
}

fn value(text: &str) -> Result<Value, String> {
    Value::parse(text.as_bytes()).map_err(|error| error.to_string())
}

/// Reads the rest of a response that does not matter.
async fn finish(response: Response<Body>) -> Result<(), String> {
    match response.body.collect_limited(LIMIT).await {
        Ok(_) => Ok(()),
        Err(error) => Err(format!("body: {error}")),
    }
}

/// Checks that the content of a response is the document `expected`, with
/// its members in the same order.
async fn check_document(response: Response<Body>, expected: &str) -> Result<(), String> {
    let got = json::read(&response.head.headers, response.body, LIMIT)
        .await
        .map_err(|error| error.to_string())?;
    if got.to_json() == expected {
        Ok(())
    } else {
        Err(format!("got {got}, expected {expected}"))
    }
}

fn check_accept_patch(
    response: &Response<Body>,
    json_patch: bool,
    merge_patch: bool,
) -> Result<(), String> {
    let accept = AcceptPatch::from_headers(&response.head.headers)
        .map_err(|error| error.to_string())?
        .ok_or("no Accept-Patch")?;
    for (media_type, expected) in [
        (json_patch::MEDIA_TYPE, json_patch),
        (json_merge_patch::MEDIA_TYPE, merge_patch),
    ] {
        if accept.accepts(media_type.as_bytes()) != expected {
            return Err(format!("{media_type} in Accept-Patch: {}", !expected));
        }
    }
    Ok(())
}

/// The document of the server, and how often it was changed.
struct Document {
    value: Value,
    version: u64,
}

impl Document {
    fn etag(&self) -> Result<EntityTag, StatusCode> {
        EntityTag::strong(format!("v{}", self.version))
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    }

    fn set(&mut self, value: Value) {
        self.value = value;
        self.version += 1;
    }
}

/// Serves the document on `port`.
pub(crate) async fn server(protocol: &str, port: u16) -> Result<(), String> {
    let server = transport::server(protocol)?
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("patch server on port {port} ({protocol})");
    let document = new_document();
    server
        .serve(move |request| answer(Arc::clone(&document), request))
        .await
        .map_err(|error| format!("server failed: {error}"))
}

fn new_document() -> Arc<Mutex<Document>> {
    Arc::new(Mutex::new(Document {
        value: Value::Null,
        version: 0,
    }))
}

async fn answer(document: Arc<Mutex<Document>>, request: Request<Body>) -> Response<Body> {
    let path = request.head.path.as_ref().map_or("", |p| p.path());
    eprintln!("{} {path} {}", request.method(), request.head.version);
    let accept_patch = match path {
        ANY => JsonPatchFormat::ACCEPT_PATCH,
        JSON_PATCH_ONLY => json_patch::MEDIA_TYPE,
        MERGE_PATCH_ONLY => json_merge_patch::MEDIA_TYPE,
        _ => return empty(StatusCode::NOT_FOUND),
    };
    let method = request.method().clone();
    let answer = match method {
        Method::PATCH => change(&document, request, accept_patch).await,
        Method::PUT => match json::read(&request.head.headers, request.body, LIMIT).await {
            Ok(value) => {
                lock(&document).set(value);
                Ok(empty(StatusCode::NO_CONTENT))
            }
            Err(error) => Ok(error.response()),
        },
        Method::GET => current(&lock(&document)),
        Method::OPTIONS => Ok(options(StatusCode::NO_CONTENT, accept_patch)),
        _ => Ok(options(StatusCode::METHOD_NOT_ALLOWED, accept_patch)),
    };
    answer.unwrap_or_else(empty)
}

/// Answers a `PATCH` request with the changed document.
async fn change(
    document: &Mutex<Document>,
    request: Request<Body>,
    accept_patch: &'static str,
) -> Result<Response<Body>, StatusCode> {
    let headers = &request.head.headers;
    let read = match accept_patch {
        json_patch::MEDIA_TYPE => json_patch::read(headers, request.body, LIMIT)
            .await
            .map(JsonPatchDocument::JsonPatch)
            .map_err(|error| error.response()),
        json_merge_patch::MEDIA_TYPE => json_merge_patch::read(headers, request.body, LIMIT)
            .await
            .map(JsonPatchDocument::MergePatch)
            .map_err(|error| error.response()),
        _ => patch::read_json(headers, request.body, LIMIT)
            .await
            .map_err(|error| error.response()),
    };
    let patch = match read {
        Ok(patch) => patch,
        Err(response) => return Ok(response),
    };
    // Nobody else changes the document between the check of the
    // preconditions and the change (RFC 5789 §2).
    let mut document = lock(document);
    let etag = document.etag()?;
    let refused = check_preconditions(
        &request.head,
        &Preconditions::from_headers(headers),
        &Validators::new().etag(&etag),
        &ResponseHead::new(StatusCode::OK),
    );
    if let Some(response) = refused {
        return Ok(response);
    }
    let changed = patch.apply(&document.value).map_err(|error| {
        eprintln!("not applied: {error}");
        error.status()
    })?;
    document.set(changed);
    current(&document)
}

/// The document as a response.
fn current(document: &Document) -> Result<Response<Body>, StatusCode> {
    let mut ok = ResponseHead::new(StatusCode::OK);
    let etag = document.etag()?.to_header_value();
    ok.headers.insert(HeaderName::ETAG, etag);
    Ok(json::response(ok, &document.value))
}

/// A response that says what a resource takes.
fn options(status: StatusCode, accept_patch: &'static str) -> Response<Body> {
    let mut response = empty(status);
    for (name, value) in [
        (HeaderName::ALLOW, "GET, OPTIONS, PATCH, PUT"),
        (HeaderName::ACCEPT_PATCH, accept_patch),
    ] {
        let value = HeaderValue::from_static(value);
        response.head.headers.insert(name, value);
    }
    response
}

fn lock(document: &Mutex<Document>) -> std::sync::MutexGuard<'_, Document> {
    document.lock().unwrap_or_else(PoisonError::into_inner)
}

fn empty(status: StatusCode) -> Response<Body> {
    Response::new(ResponseHead::new(status), Body::empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_operations_are_the_patch() {
        assert_eq!(operations().unwrap().to_json(), JSON_PATCH);
        let document = value(DOCUMENT).unwrap();
        let patched = operations().unwrap().apply(&document).unwrap();
        assert_eq!(patched.to_json(), PATCHED);
    }

    #[tokio::test]
    async fn the_server_changes_and_refuses() {
        let document = new_document();
        lock(&document).set(value(DOCUMENT).unwrap());
        let send = |method, path: &str, media_type, content: &str| {
            let uri = Uri::from_bytes(format!("http://server{path}").as_bytes()).unwrap();
            let mut head = RequestHead::from_uri(method, uri);
            let media_type = HeaderValue::from_static(media_type);
            head.headers.insert(HeaderName::CONTENT_TYPE, media_type);
            let request = Request::new(head, Body::full(content.to_owned()));
            answer(Arc::clone(&document), request)
        };
        for (path, media_type, content, status) in [
            (JSON_PATCH_ONLY, json_merge_patch::MEDIA_TYPE, "{}", 415),
            (MERGE_PATCH_ONLY, json_patch::MEDIA_TYPE, "[]", 415),
            (ANY, "application/json", "{}", 415),
            (ANY, json_patch::MEDIA_TYPE, "{}", 400),
            (ANY, json_merge_patch::MEDIA_TYPE, "{", 400),
            ("/", json_merge_patch::MEDIA_TYPE, "{}", 404),
        ] {
            let response = send(Method::PATCH, path, media_type, content).await;
            assert_eq!(response.status(), status, "{path} {media_type} {content}");
        }
        assert_eq!(send(Method::POST, ANY, "", "").await.status(), 405);
        let response = send(
            Method::PATCH,
            MERGE_PATCH_ONLY,
            json_merge_patch::MEDIA_TYPE,
            MERGE_PATCH,
        );
        check_document(response.await, MERGED).await.unwrap();
        let response = send(Method::GET, ANY, "", "").await;
        check_document(response, MERGED).await.unwrap();
    }
}
