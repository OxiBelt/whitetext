//! The key and its field (§2.1, §2.2).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::sf::{BareItem, Item};
use crate::{HeaderMap, HeaderName, HeaderValue};

/// The value of an `Idempotency-Key` field: a Structured Field String (RFC
/// 9651 §3.3.3), so printable ASCII, and opaque. Two keys are the same only
/// if they match exactly (§2.2).
///
/// Any String is a key here, even an empty one: what else a key must be is
/// up to the resource, which should publish it and check it (§5).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    /// The key `value`, which must be printable ASCII.
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidKey> {
        let value = value.into();
        if value.bytes().all(|b| matches!(b, b' '..=b'~')) {
            Ok(Self(value))
        } else {
            Err(InvalidKey)
        }
    }

    /// A UUID of version 4 (RFC 9562 §5.4), the kind of key that the draft
    /// recommends (§2.2), made of `random`, which must come from a source
    /// that nobody can predict. Six of its bits give way to the version and
    /// the variant.
    pub fn from_random(random: [u8; 16]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut bytes = random;
        bytes[6] = bytes[6] & 0x0f | 0x40;
        bytes[8] = bytes[8] & 0x3f | 0x80;
        let mut out = String::with_capacity(36);
        for (i, byte) in bytes.into_iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                out.push('-');
            }
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 15)]));
        }
        Self(out)
    }

    /// The key of a request with `headers`: `Ok(None)` without the field.
    ///
    /// A field that is not one String, such as a UUID without its quotes,
    /// is an error rather than absent: the client asked for a guarantee,
    /// and a server that went on as if it had not could act twice. RFC 9651
    /// §4.2 allows either. Parameters are ignored, since the draft defines
    /// none.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>, InvalidKey> {
        let mut lines = headers.get_all(HeaderName::IDEMPOTENCY_KEY).peekable();
        if lines.peek().is_none() {
            return Ok(None);
        }
        match Item::parse_lines(lines) {
            Ok(Item {
                bare_item: BareItem::String(value),
                ..
            }) => Ok(Some(Self(value))),
            _ => Err(InvalidKey),
        }
    }

    /// The key, without the quotes of the field.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the key is a UUID (RFC 9562 §4) of any version, in lowercase
    /// or uppercase: a format that a resource can ask for (§5).
    pub fn is_uuid(&self) -> bool {
        let key = self.0.as_bytes();
        key.len() == 36
            && key.iter().enumerate().all(|(i, b)| match i {
                8 | 13 | 18 | 23 => *b == b'-',
                _ => b.is_ascii_hexdigit(),
            })
    }

    /// The field value, marked as sensitive, so that it is not logged nor
    /// kept in the tables of HTTP/2 header compression. The client of
    /// `whitetext` sends it in cleartext nonetheless.
    pub fn to_header_value(&self) -> HeaderValue {
        let mut out = Vec::with_capacity(self.0.len() + 2);
        out.push(b'"');
        for byte in self.0.bytes() {
            if matches!(byte, b'"' | b'\\') {
                out.push(b'\\');
            }
            out.push(byte);
        }
        out.push(b'"');
        // Printable ASCII between quotes is always a valid field value.
        let mut value = HeaderValue::from_vec(out).unwrap_or(HeaderValue::from_static("\"\""));
        value.set_sensitive(true);
        value
    }

    /// Sets the key of a request with `headers`, replacing any it has.
    pub fn apply(&self, headers: &mut HeaderMap) {
        headers.insert(HeaderName::IDEMPOTENCY_KEY, self.to_header_value());
    }
}

impl fmt::Display for IdempotencyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A key that is not a Structured Field String.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidKey;

impl fmt::Display for InvalidKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the idempotency key is not a structured field string")
    }
}

impl core::error::Error for InvalidKey {}
