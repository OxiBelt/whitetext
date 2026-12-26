//! CBOR, the Concise Binary Object Representation (RFC 8949, which
//! obsoletes RFC 7049).
//!
//! [`Decoder`] and [`Encoder`] read and write data items token by token.
//! Neither does any I/O; both use the whole range of the format,
//! including items of indefinite length, integers from -2^64 to 2^64-1,
//! half-, single- and double-precision floating-point numbers with the
//! bits of a NaN, and simple values and tags without a meaning yet.
//!
//! Only well-formed data decodes (§5.3, Appendix C). Nesting is limited to
//! [`MAX_DEPTH`] levels, so the decoder's stack use is bounded, and a
//! length that the data announces costs nothing before the data is there
//! (§10).

mod decode;
mod encode;
mod number;
pub mod tag;

#[cfg(test)]
mod tests;

pub use decode::{DecodeError, DecodeErrorKind, Decoder, Token};
pub use encode::{EncodeError, Encoder};
pub use number::{Integer, OutOfRange, Simple};

/// The deepest nesting of arrays, maps and tags that decodes.
pub const MAX_DEPTH: usize = 128;

/// The media type of a CBOR data item, `application/cbor` (RFC 8949 §9.3).
pub const MEDIA_TYPE: &str = "application/cbor";
