//! JSON Patch (RFC 6902), and `PATCH` requests that carry it.
//!
//! This module holds everything of `whitetext_core::json_patch`, the format
//! without I/O, and adds:
//!
//! - [`request`], which makes a request with a patch as its content;
//! - [`read`], which reads the patch of a received request if its media type
//!   is right and its size within a limit, and [`ReadError::response`], with
//!   which a server refuses other requests.
//!
//! ```
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use whitetext::json::{self, Value};
//! use whitetext::json_patch::{self, Operation, Patch};
//! use whitetext::json_pointer::JsonPointer;
//! use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
//!
//! /// Answers a `PATCH` request with the changed document.
//! async fn change(document: &Value, request: Request<Body>) -> Response<Body> {
//!     let patch = match json_patch::read(&request.head.headers, request.body, 1 << 16).await {
//!         Ok(patch) => patch,
//!         Err(error) => return error.response(),
//!     };
//!     match patch.apply(document) {
//!         // A server would store the document here, if nobody else changed
//!         // it since it was read.
//!         Ok(changed) => json::response(ResponseHead::new(StatusCode::OK), &changed),
//!         Err(error) => Response::new(ResponseHead::new(error.status()), Body::empty()),
//!     }
//! }
//!
//! # use whitetext::{Method, RequestHead, Uri};
//! let document = Value::parse(br#"{"n": 1}"#)?;
//! let patch = Patch::from(vec![Operation::Replace {
//!     path: JsonPointer::parse("/n")?,
//!     value: Value::from(2u64),
//! }]);
//! let uri = Uri::from_bytes(b"http://example.com/document")?;
//! let request = json_patch::request(RequestHead::from_uri(Method::PATCH, uri), &patch);
//! let response = change(&document, request).await;
//! let changed = json::read(&response.head.headers, response.body, 1 << 16).await?;
//! assert_eq!(changed.to_string(), r#"{"n":2}"#);
//! # Ok(())
//! # }
//! # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(run()).unwrap();
//! ```
//!
//! With the feature `json-merge-patch` too, `whitetext::patch::read_json`
//! takes requests in either format.

#[doc(inline)]
pub use whitetext_core::json_patch::*;

use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Request, RequestHead};

use crate::body::Body;
use crate::content;

/// Why [`read`] could not read a request's content as a JSON Patch.
pub type ReadError = content::ReadError<InvalidPatch>;

/// A request with `patch` as its content; `head` normally has the method
/// `PATCH`. Its `Content-Type` becomes [`MEDIA_TYPE`], which tells the server
/// what the content means.
pub fn request(mut head: RequestHead, patch: &Patch) -> Request<Body> {
    let media_type = HeaderValue::from_static(MEDIA_TYPE);
    head.headers.insert(HeaderName::CONTENT_TYPE, media_type);
    Request::new(head, Body::full(patch.to_json()))
}

/// Reads the content of a request with these header fields, of at most
/// `limit` bytes, with [`Patch::parse`].
///
/// The content must be declared as [`MEDIA_TYPE`]; other JSON is no patch.
/// Otherwise [`ReadError::response`] has the `Accept-Patch` field (RFC 5789
/// §2.2). There must be no content coding. Parsing can take about 40 times
/// as much memory as the content has bytes ([`whitetext_core::json`]), so
/// `limit` should allow for that.
pub async fn read(headers: &HeaderMap, body: Body, limit: usize) -> Result<Patch, ReadError> {
    let content = content::read_patch(headers, body, limit, MEDIA_TYPE).await?;
    Patch::parse(&content).map_err(ReadError::Syntax)
}
