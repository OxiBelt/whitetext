//! The `Content-ID` field (RFC 2045 §7).

use alloc::string::String;
use core::fmt;

use super::skip_cfws;
use crate::field::{Cursor, InvalidField};
use crate::header::HeaderValue;

/// A `Content-ID` (RFC 2045 §7): an identifier in the syntax of a message
/// identifier, `<left@right>`, that should be unique in the world.
///
/// Parts refer to each other by it, for example through `cid:` URLs (RFC
/// 2392). Identifiers are compared exactly.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ContentId(String);

impl ContentId {
    /// An identifier, without the angle brackets: visible ASCII characters
    /// other than `<`, `>` and `\`, with an `@` that has text on both
    /// sides.
    pub fn new(id: &str) -> Result<Self, InvalidField> {
        let visible = id
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>' | b'\\'));
        let (left, right) = id.rsplit_once('@').ok_or(InvalidField)?;
        if !visible || left.is_empty() || right.is_empty() {
            return Err(InvalidField);
        }
        Ok(Self(String::from(id)))
    }

    /// Parses the field value: the identifier in angle brackets, with
    /// comments around it.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidField> {
        let mut cursor = Cursor::new(value);
        skip_cfws(&mut cursor)?;
        if !cursor.eat(b'<') {
            return Err(InvalidField);
        }
        let rest = cursor.rest();
        let end = rest.iter().position(|&b| b == b'>').ok_or(InvalidField)?;
        let id = core::str::from_utf8(&rest[..end]).map_err(|_| InvalidField)?;
        let mut cursor = Cursor::new(&rest[end + 1..]);
        skip_cfws(&mut cursor)?;
        if !cursor.is_empty() {
            return Err(InvalidField);
        }
        Self::new(id)
    }

    /// The identifier, without the angle brackets.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The field value, `<left@right>`.
    pub fn to_header_value(&self) -> HeaderValue {
        // Visible ASCII only.
        HeaderValue::from_vec(alloc::format!("{self}").into_bytes())
            .unwrap_or_else(|_| HeaderValue::from_static(""))
    }
}

impl fmt::Display for ContentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{}>", self.0)
    }
}
