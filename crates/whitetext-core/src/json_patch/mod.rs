//! JSON Patch (RFC 6902): a sequence of operations that change a JSON
//! document, for the `PATCH` method (RFC 5789).
//!
//! ```
//! use whitetext_core::json::Value;
//! use whitetext_core::json_patch::{ApplyErrorKind, Patch};
//!
//! let document = Value::parse(br#"{"name": "Ada", "tags": ["a"]}"#)?;
//! let patch = Patch::parse(
//!     br#"[
//!         {"op": "test", "path": "/name", "value": "Ada"},
//!         {"op": "add", "path": "/tags/-", "value": "b"},
//!         {"op": "move", "from": "/name", "path": "/title"}
//!     ]"#,
//! )?;
//! let changed = patch.apply(&document)?;
//! assert_eq!(changed.to_json(), r#"{"tags":["a","b"],"title":"Ada"}"#);
//!
//! // The name is gone now, so the patch does not apply again.
//! let error = patch.apply(&changed).unwrap_err();
//! assert_eq!(error.kind(), ApplyErrorKind::TargetNotFound);
//! assert_eq!(error.status().as_u16(), 409);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! A patch applies whole or not at all (§5, RFC 5789 §2):
//! [`Patch::apply`] returns the changed document and leaves the original
//! as it is. A server also has to keep the resource from changing between
//! reading the document and storing the result, and the client can say
//! with `If-Match` or a `test` operation which state it means.
//!
//! A patch is untrusted input. A `copy` can double the document, so a few
//! of them could fill any memory, and an operation at the front of a long
//! array moves all of it, so many of them take quadratic time.
//! [`ApplyLimits`] bounds both, and the result nests at most
//! [`MAX_DEPTH`](crate::json::MAX_DEPTH) levels deep where the patch
//! changed it, so that it can be parsed again. Whether the client may make
//! the change, and whether the result is a valid state of the resource, is
//! for the application to check.

mod apply;
mod operation;

#[cfg(test)]
mod tests;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::json::{ParseError, Value};

pub use apply::{ApplyError, ApplyErrorKind, ApplyLimits};
pub use operation::Operation;

/// The media type of a JSON Patch document,
/// `application/json-patch+json` (RFC 6902 §6).
pub const MEDIA_TYPE: &str = "application/json-patch+json";

/// A JSON Patch document (RFC 6902 §3): operations, applied in order.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Patch {
    operations: Vec<Operation>,
}

/// Content that is not a JSON Patch document. A server answers it with 400
/// (Bad Request, RFC 5789 §2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidPatch {
    /// The content is not JSON, or an object in it repeats a name (RFC 6902
    /// §A.13).
    Json(ParseError),
    /// The document is not an array.
    NotAnArray,
    /// An element of the array is not an operation (RFC 6902 §4).
    Operation {
        /// The position of the element, from 0.
        index: usize,
        /// What is wrong.
        reason: &'static str,
    },
}

impl fmt::Display for InvalidPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(e) => e.fmt(f),
            Self::NotAnArray => f.write_str("the JSON Patch document is not an array"),
            Self::Operation { index, reason } => {
                write!(f, "invalid operation {index} of the JSON Patch: {reason}")
            }
        }
    }
}

impl core::error::Error for InvalidPatch {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Json(e) => Some(e),
            _ => None,
        }
    }
}

impl From<ParseError> for InvalidPatch {
    fn from(e: ParseError) -> Self {
        Self::Json(e)
    }
}

impl Patch {
    /// A patch without operations, which changes nothing.
    pub const fn new() -> Self {
        Self {
            operations: Vec::new(),
        }
    }

    /// Parses a JSON Patch document, with [`Value::parse`] and
    /// [`from_value`](Self::from_value). The caller limits the size of
    /// `input`.
    pub fn parse(input: &[u8]) -> Result<Self, InvalidPatch> {
        Self::from_value(Value::parse(input)?)
    }

    /// Reads the operations of a JSON Patch document that is already
    /// parsed. Members that an operation does not define are ignored
    /// (§4).
    pub fn from_value(document: Value) -> Result<Self, InvalidPatch> {
        let Value::Array(items) = document else {
            return Err(InvalidPatch::NotAnArray);
        };
        let read = |(index, item)| {
            Operation::from_value(item).map_err(|reason| InvalidPatch::Operation { index, reason })
        };
        let operations = items.into_iter().enumerate().map(read);
        Ok(Self {
            operations: operations.collect::<Result<_, _>>()?,
        })
    }

    /// The operations, in order.
    pub fn operations(&self) -> &[Operation] {
        &self.operations
    }

    /// Appends an operation.
    pub fn push(&mut self, operation: Operation) {
        self.operations.push(operation);
    }

    /// The JSON Patch document.
    pub fn to_value(&self) -> Value {
        Value::Array(self.operations.iter().map(Operation::to_value).collect())
    }

    /// The compact JSON text of the document.
    pub fn to_json(&self) -> String {
        self.to_value().to_json()
    }

    /// Applies the operations to `document` in order and returns the
    /// changed document, or the first error. The limits are those of
    /// [`ApplyLimits::DEFAULT`].
    pub fn apply(&self, document: &Value) -> Result<Value, ApplyError> {
        self.apply_with(document, ApplyLimits::DEFAULT)
    }

    /// [`apply`](Self::apply) with other limits.
    pub fn apply_with(&self, document: &Value, limits: ApplyLimits) -> Result<Value, ApplyError> {
        apply::apply(&self.operations, document, limits)
    }
}

impl From<Vec<Operation>> for Patch {
    fn from(operations: Vec<Operation>) -> Self {
        Self { operations }
    }
}

impl FromIterator<Operation> for Patch {
    fn from_iter<I: IntoIterator<Item = Operation>>(operations: I) -> Self {
        Self {
            operations: operations.into_iter().collect(),
        }
    }
}
