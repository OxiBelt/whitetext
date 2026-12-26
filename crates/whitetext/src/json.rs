//! JSON (RFC 8259), and message content in it.
//!
//! This module holds everything of `whitetext_core::json`, the format
//! without I/O, and adds:
//!
//! - [`request`] and [`response`], which make messages with a value as
//!   their content;
//! - [`read`], which reads the content of a received message into a value
//!   if its media type is right and its size within a limit, and
//!   [`ReadError::response`], with which a server refuses other requests.
//!
//! ```
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use whitetext::json::{self, Object, Value};
//! use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
//!
//! /// A service that takes `{"n": 1}` and answers with `n + 1`.
//! async fn increment(request: Request<Body>) -> Response<Body> {
//!     let value = match json::read(&request.head.headers, request.body, 1 << 16).await {
//!         Ok(value) => value,
//!         Err(error) => return error.response(),
//!     };
//!     let n = value.as_object().and_then(|o| o.get("n")).and_then(Value::as_i64);
//!     let Some(next) = n.and_then(|n| n.checked_add(1)) else {
//!         let head = ResponseHead::new(StatusCode::UNPROCESSABLE_CONTENT);
//!         return Response::new(head, Body::empty());
//!     };
//!     let answer: Object = [("n", next)].into_iter().collect();
//!     json::response(ResponseHead::new(StatusCode::OK), &answer.into())
//! }
//!
//! # use whitetext::{Method, RequestHead, Uri};
//! let uri = Uri::from_bytes(b"http://example.com/increment")?;
//! let content: Object = [("n", 41i64)].into_iter().collect();
//! let request = json::request(RequestHead::from_uri(Method::POST, uri), &content.into());
//! let response = increment(request).await;
//! let answer = json::read(&response.head.headers, response.body, 1 << 16).await?;
//! assert_eq!(answer.to_string(), r#"{"n":42}"#);
//! # Ok(())
//! # }
//! # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(run()).unwrap();
//! ```

#[doc(inline)]
pub use whitetext_core::json::*;

use whitetext_core::{HeaderMap, Request, RequestHead, Response, ResponseHead};

use crate::body::Body;
use crate::content::{self, Format};

/// Why [`read`] could not read a message's content as JSON.
pub type ReadError = content::ReadError<ParseError>;

const FORMAT: Format = Format {
    media_type: MEDIA_TYPE,
    suffix: "+json",
};

/// Whether `Content-Type` says that a message's content is JSON:
/// `application/json`, or any media type with the `+json` suffix (RFC 6839
/// §3.1), such as `application/problem+json`. Parameters do not matter.
pub fn is_json(headers: &HeaderMap) -> bool {
    FORMAT.matches(headers)
}

/// A request with `value` as its content. Its `Content-Type` is
/// `application/json` unless `head` has the field, for a more specific media
/// type.
pub fn request(mut head: RequestHead, value: &Value) -> Request<Body> {
    FORMAT.label(&mut head.headers);
    Request::new(head, Body::full(value.to_json()))
}

/// A response with `value` as its content. Its `Content-Type` is
/// `application/json` unless `head` has the field, for a more specific media
/// type.
pub fn response(mut head: ResponseHead, value: &Value) -> Response<Body> {
    FORMAT.label(&mut head.headers);
    Response::new(head, Body::full(value.to_json()))
}

/// Reads the content of a message with these header fields, of at most
/// `limit` bytes, with [`Value::parse`].
///
/// The content must be [declared as JSON](is_json) and have no content
/// coding. Parsing can take about 40 times as much memory as the content
/// has bytes ([`whitetext_core::json`]), so `limit` should allow for that.
pub async fn read(headers: &HeaderMap, body: Body, limit: usize) -> Result<Value, ReadError> {
    read_with(headers, body, limit, ParseOptions::new()).await
}

/// Reads the content of a message as [`read`] does, but with
/// [`Value::parse_with`].
pub async fn read_with(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
    options: ParseOptions,
) -> Result<Value, ReadError> {
    let content = FORMAT.read(headers, body, limit).await?;
    Value::parse_with(&content, options).map_err(ReadError::Syntax)
}
