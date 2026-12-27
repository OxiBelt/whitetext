//! Header sections of MIME entities (RFC 2045 §3, RFC 2046 §5.1).

use alloc::vec::Vec;
use core::fmt;

use crate::field::trim_ows;
use crate::header::{HeaderMap, HeaderName, HeaderValue};

/// Parses a header section: field lines that each end with CRLF, without
/// the empty line that ends the section. Fails beyond `max_fields` fields.
///
/// A line that starts with white space continues the one before it (RFC 822
/// §3.1.1); the two are joined with a space. As in HTTP, white space
/// between a field name and the colon, a CR or LF outside of a CRLF, and
/// NUL are refused, since recipients disagree on what they mean.
pub fn parse_headers(section: &[u8], max_fields: usize) -> Result<HeaderMap, HeadersError> {
    let mut headers = HeaderMap::new();
    let mut rest = section;
    while !rest.is_empty() {
        let (line, after) = split_line(rest).ok_or(HeadersError::InvalidLine)?;
        rest = after;
        if headers.len() == max_fields {
            return Err(HeadersError::TooManyFields);
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(HeadersError::InvalidLine)?;
        let name = HeaderName::from_bytes(&line[..colon]).map_err(|_| HeadersError::InvalidLine)?;
        let mut value = trim_ows(&line[colon + 1..]).to_vec();
        while matches!(rest.first(), Some(b' ' | b'\t')) {
            let (line, after) = split_line(rest).ok_or(HeadersError::InvalidLine)?;
            rest = after;
            let text = trim_ows(line);
            if !value.is_empty() && !text.is_empty() {
                value.push(b' ');
            }
            value.extend_from_slice(text);
        }
        let value = HeaderValue::from_vec(value).map_err(|_| HeadersError::InvalidLine)?;
        headers.append(name, value);
    }
    Ok(headers)
}

/// The first line of `text`, without its CRLF, and what follows it. A CR or
/// LF left in the line makes the field value invalid.
fn split_line(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = text.windows(2).position(|pair| pair == b"\r\n")?;
    Some((&text[..end], &text[end + 2..]))
}

/// Appends the field lines of `headers` to `out`, each ending with CRLF,
/// without the empty line that ends a header section. Lines are not folded.
///
/// Well-known names are written the way MIME spells them (`Content-Type`):
/// each word of a name starts with a capital letter. Names are compared
/// without regard to case, but some old recipients look for this form.
pub fn write_headers(headers: &HeaderMap, out: &mut Vec<u8>) {
    for (name, value) in headers.iter() {
        let mut start = true;
        for b in name.as_str().bytes() {
            out.push(if start { b.to_ascii_uppercase() } else { b });
            start = b == b'-';
        }
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
}

/// Why a header section does not parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeadersError {
    /// A line is not `name: value` or the continuation of one.
    InvalidLine,
    /// The section has more fields than allowed.
    TooManyFields,
}

impl fmt::Display for HeadersError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLine => "invalid field line in a MIME header section",
            Self::TooManyFields => "too many fields in a MIME header section",
        })
    }
}

impl core::error::Error for HeadersError {}
