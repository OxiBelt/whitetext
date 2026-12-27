//! MIME entities (RFC 2045) as HTTP carries them, without I/O: the header
//! fields that describe a body part, and the content transfer encodings.
//!
//! An HTTP message is not a MIME entity (RFC 9112 Appendix B): it has no
//! `Content-Transfer-Encoding`, and its `Content-Type` follows RFC 9110
//! ([`MediaType::parse`]). The parts of a `multipart` body and the content
//! of `message/rfc822` are entities, though, and this module reads them:
//!
//! - [`Entity`]: what the header fields of an entity say, with the defaults
//!   of RFC 2045 §5.2 and §6.1;
//! - [`parse_headers`] and [`write_headers`]: a header section (RFC 2045
//!   §3), folded lines included;
//! - [`parse_content_type`], [`parse_mime_version`], [`ContentId`]: fields
//!   with the comments and folding white space that RFC 822 syntax allows;
//! - [`TransferEncoding`], with the codecs [`quoted_printable`] (§6.7) and
//!   [`base64`] (§6.8), which work piece by piece;
//! - [`message`]: the `message` types of RFC 2046 §5.2.
//!
//! ```
//! use whitetext_core::mime::{self, Entity};
//! use whitetext_core::media_type::MediaType;
//!
//! let headers = mime::parse_headers(
//!     b"Content-Type: text/plain (a note); charset=utf-8\r\n\
//!       Content-Transfer-Encoding: Quoted-Printable\r\n",
//!     16,
//! )?;
//! let entity = Entity::from_headers(&headers, &MediaType::new("text", "plain")?)?;
//! assert_eq!(entity.charset(), Some("utf-8"));
//! let mut text = Vec::new();
//! let mut decoder = entity.transfer_encoding().decoder();
//! decoder.decode(b"Joe owes =E2=82=AC100.", &mut text)?;
//! decoder.finish()?;
//! assert_eq!(text, "Joe owes \u{20ac}100.".as_bytes());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Not supported: the parameter continuations and charsets of RFC 2231 and
//! the encoded words of RFC 2047, which HTTP does not use (RFC 7578 §4.2
//! forbids the former in forms, and RFC 8187 replaces them in fields).

pub mod base64;
mod content_id;
mod encoding;
mod entity;
mod headers;
pub mod message;
pub mod quoted_printable;

#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use crate::field::{Cursor, InvalidField, ParamValue, Parameters, is_tchar};
use crate::media_type::MediaType;

pub use content_id::ContentId;
pub use encoding::{DecodeError, Decoder, TransferEncoding};
pub use entity::{Entity, EntityError};
pub use headers::{HeadersError, parse_headers, write_headers};

/// The value of `MIME-Version` for entities that follow RFC 2045 (§4).
pub const MIME_VERSION: &str = "1.0";

/// Skips white space and comments between the tokens of a structured field
/// (RFC 822 §3.1.4, RFC 2045 §5.1).
fn skip_cfws(cursor: &mut Cursor<'_>) -> Result<(), InvalidField> {
    loop {
        cursor.skip_ows();
        if cursor.comment()?.is_none() {
            return Ok(());
        }
    }
}

/// Parses a `Content-Type` field of a MIME entity (RFC 2045 §5.1).
///
/// This accepts everything that [`MediaType::parse`] does, and also white
/// space and comments between the tokens, and `{` and `}` in unquoted
/// parameter values, which RFC 2045 has in tokens and RFC 9110 does not.
/// Names with those two are refused.
pub fn parse_content_type(value: &[u8]) -> Result<MediaType, InvalidField> {
    let mut cursor = Cursor::new(value);
    skip_cfws(&mut cursor)?;
    let type_ = cursor.token().ok_or(InvalidField)?;
    skip_cfws(&mut cursor)?;
    if !cursor.eat(b'/') {
        return Err(InvalidField);
    }
    skip_cfws(&mut cursor)?;
    let subtype = cursor.token().ok_or(InvalidField)?;
    let params = parse_parameters(&mut cursor)?;
    Ok(MediaType::new(type_, subtype)?.with_parameters(params))
}

/// Parses `*(";" attribute "=" value)` to the end of the field, with white
/// space and comments between the tokens. Empty parameters are skipped.
pub(crate) fn parse_parameters(
    cursor: &mut Cursor<'_>,
) -> Result<Parameters<'static>, InvalidField> {
    let mut params = Vec::new();
    loop {
        skip_cfws(cursor)?;
        if cursor.is_empty() {
            return Ok(params.into_iter().collect());
        }
        if !cursor.eat(b';') {
            return Err(InvalidField);
        }
        skip_cfws(cursor)?;
        let Some(name) = cursor.token() else {
            continue;
        };
        skip_cfws(cursor)?;
        if !cursor.eat(b'=') {
            return Err(InvalidField);
        }
        skip_cfws(cursor)?;
        let value = parameter_value(cursor)?;
        params.push((name.into(), ParamValue::new(value)));
    }
}

/// A token of RFC 2045 §5.1, or a quoted string.
fn parameter_value(cursor: &mut Cursor<'_>) -> Result<Vec<u8>, InvalidField> {
    if let Some(quoted) = cursor.quoted_string()? {
        return Ok(quoted.into_owned());
    }
    let mut value = Vec::new();
    while let Some(b) = cursor.peek().filter(|&b| is_mime_tchar(b)) {
        value.push(b);
        cursor.eat(b);
    }
    if value.is_empty() {
        return Err(InvalidField);
    }
    Ok(value)
}

/// Whether `byte` is allowed in a token of RFC 2045 §5.1: any visible
/// ASCII character that is not one of the `tspecials`.
const fn is_mime_tchar(byte: u8) -> bool {
    is_tchar(byte) || matches!(byte, b'{' | b'}')
}

/// Parses a `MIME-Version` field (RFC 2045 §4) into its major and minor
/// numbers, ignoring comments: `1.0 (produced by example)` is `(1, 0)`.
///
/// An entity with another version cannot be assumed to follow RFC 2045.
pub fn parse_mime_version(value: &[u8]) -> Result<(u16, u16), InvalidField> {
    fn number(cursor: &mut Cursor<'_>) -> Result<u16, InvalidField> {
        skip_cfws(cursor)?;
        cursor
            .digits()
            .and_then(|digits| core::str::from_utf8(digits).ok()?.parse().ok())
            .ok_or(InvalidField)
    }
    let mut cursor = Cursor::new(value);
    let major = number(&mut cursor)?;
    skip_cfws(&mut cursor)?;
    if !cursor.eat(b'.') {
        return Err(InvalidField);
    }
    let minor = number(&mut cursor)?;
    skip_cfws(&mut cursor)?;
    if !cursor.is_empty() {
        return Err(InvalidField);
    }
    Ok((major, minor))
}
