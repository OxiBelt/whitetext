//! `PATCH` (RFC 5789), and requests with a patch for a JSON resource.
//!
//! This module holds everything of `whitetext_core::patch` and, with the
//! features `json-patch` and `json-merge-patch`, adds [`read_json`], which
//! reads a patch document in either format.
//!
//! ```
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use whitetext::json::Value;
//! use whitetext::patch::{self, JsonPatchFormat};
//! use whitetext::{Body, HeaderMap, HeaderName, HeaderValue};
//!
//! let document = Value::parse(br#"{"n": 1}"#)?;
//! let mut headers = HeaderMap::new();
//! let media_type = HeaderValue::from_static("application/merge-patch+json");
//! headers.append(HeaderName::CONTENT_TYPE, media_type);
//! let patch = patch::read_json(&headers, Body::full(r#"{"n": 2}"#), 1 << 16).await?;
//! assert_eq!(patch.format(), JsonPatchFormat::MergePatch);
//! assert_eq!(patch.apply(&document)?.to_string(), r#"{"n":2}"#);
//! # Ok(())
//! # }
//! # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(run()).unwrap();
//! ```

#[doc(inline)]
pub use whitetext_core::patch::*;

use whitetext_core::HeaderMap;
use whitetext_core::json_patch::InvalidPatch;

use crate::body::Body;
use crate::content;

/// Why [`read_json`] could not read a request's content as a patch
/// document.
pub type ReadError = content::ReadError<InvalidPatch>;

/// Reads the content of a request with these header fields, of at most
/// `limit` bytes, as a JSON Patch (RFC 6902) or a JSON merge patch (RFC
/// 7396), whichever its `Content-Type` says.
///
/// For any other media type, [`ReadError::response`] has both formats in the
/// `Accept-Patch` field (RFC 5789 §2.2). There must be no content coding.
/// Parsing can take about 40 times as much memory as the content has bytes
/// ([`whitetext_core::json`]), so `limit` should allow for that.
pub async fn read_json(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<JsonPatchDocument, ReadError> {
    let media_type = content::media_type(headers);
    let format = media_type
        .as_ref()
        .and_then(JsonPatchFormat::from_media_type);
    let Some(format) = format else {
        return Err(ReadError::PatchFormat {
            accept: JsonPatchFormat::ACCEPT_PATCH,
        });
    };
    let content = content::collect(headers, body, limit).await?;
    format.parse(&content).map_err(ReadError::Syntax)
}
