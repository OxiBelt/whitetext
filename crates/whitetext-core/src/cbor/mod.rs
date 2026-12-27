//! CBOR, the Concise Binary Object Representation (RFC 8949, which
//! obsoletes RFC 7049).
//!
//! ```
//! use whitetext_core::cbor::{Map, Value};
//!
//! let mut reading = Map::new();
//! reading.insert("sensor", "attic");
//! reading.insert("celsius", 21.5);
//! let data = Value::from(reading).to_cbor();
//! assert_eq!(data, b"\xA2\x66sensor\x65attic\x67celsius\xF9\x4D\x60");
//!
//! let value = Value::decode(&data)?;
//! let celsius = value.as_map().and_then(|m| m.get("celsius"));
//! assert_eq!(celsius.and_then(Value::as_f64), Some(21.5));
//! # Ok::<(), whitetext_core::cbor::DecodeError>(())
//! ```
//!
//! [`Value`] holds a whole data item. [`Decoder`] and [`Encoder`] read and
//! write data items token by token. None of them does any I/O; all use the
//! whole range of the format, including items of indefinite length,
//! integers from -2^64 to 2^64-1, half-, single- and double-precision
//! floating-point numbers with the bits of a NaN, and simple values and
//! tags without a meaning yet.
//!
//! `Value` writes its diagnostic notation (§8) with
//! [`Display`](core::fmt::Display). With the `json` feature,
//! `Value::to_json` and `Value::from_json` convert to and from JSON (§6).
//!
//! # Decoding untrusted data
//!
//! Only well-formed data decodes (§5.3, Appendix C). Nesting is limited to
//! [`MAX_DEPTH`] levels, so the decoder's stack use is bounded, and the
//! length that an array or map announces reserves room for a few items at
//! most before they are there (§10).
//!
//! [`Value::decode`] accepts only valid data as well: text strings are
//! UTF-8, the keys of a map differ, and tags that RFC 8949 defines have
//! the content it asks for; [`Value::validate`] lists the rules. It passes
//! on tags and simple values that it does not know. [`DecodeOptions`]
//! turns the checks of keys and tags off, or asks for deterministic
//! encoding.
//!
//! Decoding takes time in proportion to the size of the data for each
//! level of nesting, and O(n log n) in the number of map entries. A value
//! takes at most about 45 times the size of its encoding in memory, and up
//! to about 65 times while it is decoded (many tiny items are the worst
//! case), besides at most 0.5 MB for the lengths of nested items, so the
//! caller's body size limit should allow for that factor.
//!
//! A value built in code may nest deeper than [`MAX_DEPTH`]. The methods
//! of [`Value`] recurse, so values of many thousands of levels can
//! overflow the stack, and their encoding does not decode.

#[cfg(feature = "json")]
mod convert;
mod decode;
mod diagnostic;
mod encode;
mod number;
mod options;
pub mod tag;
mod validate;
mod value;

#[cfg(test)]
mod tests;

#[cfg(feature = "json")]
pub use convert::ToJsonError;
pub use decode::{DecodeError, DecodeErrorKind, Decoder, Token};
pub use encode::{EncodeError, Encoder, KeyOrder};
pub use number::{Integer, OutOfRange, Simple};
pub use options::DecodeOptions;
pub use validate::InvalidValue;
pub use value::{Map, Value};

/// The deepest nesting of arrays, maps and tags that decodes.
pub const MAX_DEPTH: usize = 128;

/// The media type of a CBOR data item, `application/cbor` (RFC 8949 §9.3).
pub const MEDIA_TYPE: &str = "application/cbor";
