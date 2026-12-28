//! JSON Merge Patch (RFC 7396), and `PATCH` requests that carry it.
//!
//! This module holds everything of `whitetext_core::json_merge_patch`, the
//! format without I/O, and adds:
//!
//! - [`request`], which makes a request with a merge patch as its content;
//! - [`read`], which reads the merge patch of a received request if its
//!   media type is right and its size within a limit, and
//!   [`ReadError::response`], with which a server refuses other requests.
//!
//! ```
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use whitetext::json::Value;
//! use whitetext::json_merge_patch;
//! use whitetext::{Method, RequestHead, Uri};
//!
//! let uri = Uri::from_bytes(b"http://example.com/document")?;
//! let patch = Value::parse(br#"{"title": "Hello!", "draft": null}"#)?;
//! let head = RequestHead::from_uri(Method::PATCH, uri);
//! let request = json_merge_patch::request(head, &patch);
//!
//! // On the server:
//! let mut document = Value::parse(br#"{"title": "Goodbye!", "draft": true}"#)?;
//! let patch = json_merge_patch::read(&request.head.headers, request.body, 1 << 16).await?;
//! json_merge_patch::apply(&mut document, patch);
//! assert_eq!(document.to_string(), r#"{"title":"Hello!"}"#);
//! # Ok(())
//! # }
//! # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(run()).unwrap();
//! ```
//!
//! With the feature `json-patch` too, `whitetext::patch::read_json` takes
//! requests in either format.

#[doc(inline)]
pub use whitetext_core::json_merge_patch::*;

use whitetext_core::json::{ParseError, Value};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Request, RequestHead};

use crate::body::Body;
use crate::content;

/// Why [`read`] could not read a request's content as a JSON merge patch.
pub type ReadError = content::ReadError<ParseError>;

/// A request with `patch` as its content; `head` normally has the method
/// `PATCH`. Its `Content-Type` becomes [`MEDIA_TYPE`], which tells the server
/// what the content means.
pub fn request(mut head: RequestHead, patch: &Value) -> Request<Body> {
    let media_type = HeaderValue::from_static(MEDIA_TYPE);
    head.headers.insert(HeaderName::CONTENT_TYPE, media_type);
    Request::new(head, Body::full(patch.to_json()))
}

/// Reads the content of a request with these header fields, of at most
/// `limit` bytes, with [`Value::parse`].
///
/// The content must be declared as [`MEDIA_TYPE`]; other JSON is no patch.
/// Otherwise [`ReadError::response`] has the `Accept-Patch` field (RFC 5789
/// §2.2). There must be no content coding. Parsing can take about 40 times
/// as much memory as the content has bytes ([`whitetext_core::json`]), so
/// `limit` should allow for that.
pub async fn read(headers: &HeaderMap, body: Body, limit: usize) -> Result<Value, ReadError> {
    let content = content::read_patch(headers, body, limit, MEDIA_TYPE).await?;
    Value::parse(&content).map_err(ReadError::Syntax)
}
