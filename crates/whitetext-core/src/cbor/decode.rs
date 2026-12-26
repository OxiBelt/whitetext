//! The decoder (RFC 8949 §3).

use core::fmt;

use super::MAX_DEPTH;
use super::number::{Integer, Simple, from_half, from_single};

/// The start of a data item, or a whole one that has no items inside, as
/// [`Decoder::token`] reads it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Token<'a> {
    /// An integer (major types 0 and 1).
    Integer(Integer),
    /// A byte string of definite length (major type 2).
    Bytes(&'a [u8]),
    /// A text string of definite length (major type 3).
    Text(&'a str),
    /// The start of a byte string of indefinite length: its chunks follow
    /// as [`Bytes`](Self::Bytes), then a [`Break`](Self::Break).
    BytesStart,
    /// The start of a text string of indefinite length: its chunks follow
    /// as [`Text`](Self::Text), then a [`Break`](Self::Break).
    TextStart,
    /// The start of an array (major type 4) with this many items after it,
    /// or `None` for an array that ends with a [`Break`](Self::Break).
    Array(Option<u64>),
    /// The start of a map (major type 5) with this many pairs of a key and
    /// a value after it, or `None` for a map that ends with a
    /// [`Break`](Self::Break).
    Map(Option<u64>),
    /// A tag number (major type 6), which applies to the next item.
    Tag(u64),
    /// `false` or `true`.
    Bool(bool),
    /// `null`.
    Null,
    /// `undefined`.
    Undefined,
    /// Another simple value.
    Simple(Simple),
    /// A floating-point number of any precision.
    Float(f64),
    /// The end of an item of indefinite length.
    Break,
}

/// Why CBOR data does not decode, and where.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeError {
    offset: usize,
    kind: DecodeErrorKind,
}

/// What is wrong with CBOR data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeErrorKind {
    /// The data ends inside an item. With more data it may decode.
    UnexpectedEnd,
    /// There is more data after the item.
    TrailingData,
    /// An initial byte with reserved additional information (28 to 30), or
    /// an indefinite length (31) where the type has none.
    ReservedInformation,
    /// A simple value below 32 in two bytes.
    InvalidSimple,
    /// A string of indefinite length holds something other than strings of
    /// its type with definite lengths.
    InvalidChunk,
    /// A "break" outside an item of indefinite length, or in place of a
    /// value in a map.
    UnexpectedBreak,
    /// Items are nested more deeply than the limit.
    TooDeep,
    /// A text string is not UTF-8.
    InvalidUtf8,
}

impl DecodeError {
    pub(super) const fn new(offset: usize, kind: DecodeErrorKind) -> Self {
        Self { offset, kind }
    }

    /// The byte offset in the input of the item, or the initial byte, that
    /// is wrong; the input's length if it ends too early.
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// What is wrong.
    pub const fn kind(&self) -> DecodeErrorKind {
        self.kind
    }
}

impl fmt::Display for DecodeErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnexpectedEnd => "unexpected end of input",
            Self::TrailingData => "data after the item",
            Self::ReservedInformation => "reserved additional information",
            Self::InvalidSimple => "simple value below 32 in two bytes",
            Self::InvalidChunk => "invalid chunk in a string of indefinite length",
            Self::UnexpectedBreak => "unexpected break",
            Self::TooDeep => "nested too deeply",
            Self::InvalidUtf8 => "text string is not UTF-8",
        })
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid CBOR at byte {}: {}", self.offset, self.kind)
    }
}

impl core::error::Error for DecodeError {}

/// An initial byte with its argument (RFC 8949 §3).
struct Head {
    offset: usize,
    major: u8,
    /// The additional information.
    info: u8,
    /// `None` for additional information 31: an indefinite length, or the
    /// "break" of major type 7.
    argument: Option<u64>,
}

impl Head {
    fn is_break(&self) -> bool {
        self.major == 7 && self.argument.is_none()
    }

    fn error(&self, kind: DecodeErrorKind) -> DecodeError {
        DecodeError::new(self.offset, kind)
    }
}

/// Reads data items from a slice, without allocating.
///
/// [`token`](Self::token) reads one item start at a time, for applications
/// that handle large items piece by piece; it does not check how the
/// tokens fit together. [`skip`](Self::skip) passes over a whole item and
/// checks that it is well-formed (RFC 8949 §5.3 and Appendix C).
///
/// The decoder does no I/O. When a call fails with
/// [`DecodeErrorKind::UnexpectedEnd`], the position stays before the item:
/// read more data and decode again from there.
///
/// ```
/// use whitetext_core::cbor::{Decoder, Integer, Token};
///
/// // {"a": [1, 2]}
/// let mut decoder = Decoder::new(b"\xA1\x61a\x82\x01\x02");
/// assert_eq!(decoder.token()?, Token::Map(Some(1)));
/// assert_eq!(decoder.token()?, Token::Text("a"));
/// assert_eq!(decoder.token()?, Token::Array(Some(2)));
/// assert_eq!(decoder.token()?, Token::Integer(Integer::from(1)));
/// assert_eq!(decoder.skip()?, b"\x02");
/// assert!(decoder.remaining().is_empty());
/// # Ok::<(), whitetext_core::cbor::DecodeError>(())
/// ```
#[derive(Clone, Debug)]
pub struct Decoder<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Decoder<'a> {
    /// A decoder at the start of `input`.
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    /// The number of bytes read so far.
    pub const fn position(&self) -> usize {
        self.position
    }

    /// The bytes not read yet.
    pub fn remaining(&self) -> &'a [u8] {
        &self.input[self.position..]
    }

    /// Reads the next token.
    pub fn token(&mut self) -> Result<Token<'a>, DecodeError> {
        self.atomic(|d| {
            let head = d.head()?;
            d.token_of(&head)
        })
    }

    /// Passes over the next item with everything in it, up to
    /// [`MAX_DEPTH`] levels of nesting, and returns its bytes.
    ///
    /// The item is well-formed then. It need not be valid: text strings
    /// are not checked to be UTF-8, map keys can repeat and tags can hold
    /// anything.
    pub fn skip(&mut self) -> Result<&'a [u8], DecodeError> {
        let start = self.position;
        self.atomic(|d| d.skip_item(0, false))?;
        Ok(&self.input[start..self.position])
    }

    /// Runs `read`, going back to the current position if it fails.
    pub(super) fn atomic<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, DecodeError>,
    ) -> Result<T, DecodeError> {
        let start = self.position;
        let result = read(self);
        if result.is_err() {
            self.position = start;
        }
        result
    }

    fn take(&mut self, len: u64) -> Result<&'a [u8], DecodeError> {
        let rest = self.remaining();
        match usize::try_from(len).ok().and_then(|len| rest.get(..len)) {
            Some(bytes) => {
                self.position += bytes.len();
                Ok(bytes)
            }
            None => Err(DecodeError::new(
                self.input.len(),
                DecodeErrorKind::UnexpectedEnd,
            )),
        }
    }

    fn head(&mut self) -> Result<Head, DecodeError> {
        let offset = self.position;
        let initial = self.take(1)?[0];
        let mut head = Head {
            offset,
            major: initial >> 5,
            info: initial & 0x1F,
            argument: None,
        };
        head.argument = match head.info {
            info @ 0..=23 => Some(info.into()),
            info @ 24..=27 => {
                let bytes = self.take(1 << (info - 24))?;
                Some(bytes.iter().fold(0, |n, &b| (n << 8) | u64::from(b)))
            }
            31 if !matches!(head.major, 0 | 1 | 6) => None,
            _ => return Err(head.error(DecodeErrorKind::ReservedInformation)),
        };
        // RFC 8949 §3.3: not well-formed.
        if head.major == 7 && head.info == 24 && head.argument < Some(32) {
            return Err(head.error(DecodeErrorKind::InvalidSimple));
        }
        Ok(head)
    }

    fn token_of(&mut self, head: &Head) -> Result<Token<'a>, DecodeError> {
        Ok(match (head.major, head.argument) {
            (0, Some(n)) => Token::Integer(Integer::new(false, n)),
            (1, Some(n)) => Token::Integer(Integer::new(true, n)),
            (2, Some(len)) => Token::Bytes(self.take(len)?),
            (3, Some(len)) => {
                let bytes = self.take(len)?;
                let text = core::str::from_utf8(bytes)
                    .map_err(|_| head.error(DecodeErrorKind::InvalidUtf8))?;
                Token::Text(text)
            }
            (2, None) => Token::BytesStart,
            (3, None) => Token::TextStart,
            (4, len) => Token::Array(len),
            (5, len) => Token::Map(len),
            (6, Some(number)) => Token::Tag(number),
            (_, None) => Token::Break,
            (_, Some(bits)) => simple_or_float(head.info, bits),
        })
    }

    /// Passes over an item inside `depth` others. Returns `false`, having
    /// read it, for a "break", which only `breakable` positions may have.
    fn skip_item(&mut self, depth: usize, breakable: bool) -> Result<bool, DecodeError> {
        let head = self.head()?;
        if head.is_break() {
            return if breakable {
                Ok(false)
            } else {
                Err(head.error(DecodeErrorKind::UnexpectedBreak))
            };
        }
        if head.major >= 4 && head.major <= 6 && depth >= MAX_DEPTH {
            return Err(head.error(DecodeErrorKind::TooDeep));
        }
        match (head.major, head.argument) {
            (2 | 3, Some(len)) => {
                self.take(len)?;
            }
            (2 | 3, None) => while self.chunk(head.major)?.is_some() {},
            // Each item takes at least a byte, so a wrong length ends the
            // loop at the end of the input.
            (4, Some(len)) => {
                for _ in 0..len {
                    self.skip_item(depth + 1, false)?;
                }
            }
            (4, None) => while self.skip_item(depth + 1, true)? {},
            (5, Some(len)) => {
                for _ in 0..len {
                    self.skip_item(depth + 1, false)?;
                    self.skip_item(depth + 1, false)?;
                }
            }
            (5, None) => {
                while self.skip_item(depth + 1, true)? {
                    self.skip_item(depth + 1, false)?;
                }
            }
            (6, _) => {
                self.skip_item(depth + 1, false)?;
            }
            _ => {}
        }
        Ok(true)
    }

    /// The next chunk of a string of indefinite length and major type
    /// `major`, or `None` at its end.
    fn chunk(&mut self, major: u8) -> Result<Option<&'a [u8]>, DecodeError> {
        let head = self.head()?;
        if head.is_break() {
            return Ok(None);
        }
        match head.argument {
            Some(len) if head.major == major => self.take(len).map(Some),
            _ => Err(head.error(DecodeErrorKind::InvalidChunk)),
        }
    }
}

/// An item of major type 7 with additional information `info`, which
/// [`Decoder::head`] checked, and the argument `bits`.
fn simple_or_float<'a>(info: u8, bits: u64) -> Token<'a> {
    // The argument has as many bytes as each arm keeps.
    #[allow(clippy::cast_possible_truncation)]
    match info {
        20 => Token::Bool(false),
        21 => Token::Bool(true),
        22 => Token::Null,
        25 => Token::Float(from_half(bits as u16)),
        26 => Token::Float(from_single(bits as u32)),
        27 => Token::Float(f64::from_bits(bits)),
        _ => Simple::new(bits as u8).map_or(Token::Undefined, Token::Simple),
    }
}
