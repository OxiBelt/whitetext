//! The encoder (RFC 8949 §3, §4.1).

use alloc::vec::Vec;
use core::fmt;

use super::number::{Integer, Shortest, Simple, shortest};

/// Writes an initial byte with its argument in the shortest form (§4.1).
pub(super) fn head(out: &mut Vec<u8>, major: u8, argument: u64) {
    let bytes = argument.to_be_bytes();
    // The additional information, and the bytes of the argument it stands
    // for.
    let (info, from) = match argument {
        0..=23 => (bytes[7], 8),
        24..=0xFF => (24, 7),
        0x100..=0xFFFF => (25, 6),
        0x1_0000..=0xFFFF_FFFF => (26, 4),
        _ => (27, 0),
    };
    out.push(major << 5 | info);
    out.extend_from_slice(&bytes[from..]);
}

pub(super) fn integer(out: &mut Vec<u8>, n: Integer) {
    head(out, u8::from(n.is_negative()), n.argument());
}

pub(super) fn bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    head(out, 2, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

pub(super) fn text(out: &mut Vec<u8>, text: &str) {
    head(out, 3, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}

pub(super) const fn bool(b: bool) -> u8 {
    if b { 0xF5 } else { 0xF4 }
}
pub(super) const NULL: u8 = 0xF6;
pub(super) const UNDEFINED: u8 = 0xF7;

/// Writes a number in the shortest format that preserves its value (§4.1).
pub(super) fn float(out: &mut Vec<u8>, number: f64) {
    match shortest(number) {
        Shortest::Half(bits) => {
            out.push(0xF9);
            out.extend_from_slice(&bits.to_be_bytes());
        }
        Shortest::Single(bits) => {
            out.push(0xFA);
            out.extend_from_slice(&bits.to_be_bytes());
        }
        Shortest::Double(bits) => {
            out.push(0xFB);
            out.extend_from_slice(&bits.to_be_bytes());
        }
    }
}

/// What the items that an [`Encoder`] writes are part of.
#[derive(Clone, Copy, Debug)]
enum Open {
    /// An array or map of definite length or a tag, with this many items
    /// to come. Never 0 between calls.
    Items(u64),
    /// An array of indefinite length.
    Array,
    /// A map of indefinite length, and whether a key waits for its value.
    Map { value_next: bool },
    /// A byte string of indefinite length.
    Bytes,
    /// A text string of indefinite length.
    Text,
}

/// Writes one data item token by token, for items that are not in memory
/// as a whole.
///
/// Integers, lengths and floating-point numbers get the shortest form
/// (preferred serialization, RFC 8949 §4.1). The encoder checks that the
/// tokens make up one well-formed item: a call that does not fit makes
/// [`finish`](Self::finish) fail. It does not check validity, such as that
/// the keys of a map differ.
///
/// ```
/// use whitetext_core::cbor::Encoder;
///
/// let mut encoder = Encoder::new();
/// encoder.map(1).text("ids").begin_array();
/// for id in [1, 500] {
///     encoder.integer(id);
/// }
/// encoder.end();
/// assert_eq!(encoder.finish()?, b"\xA1\x63ids\x9F\x01\x19\x01\xF4\xFF");
/// # Ok::<(), whitetext_core::cbor::EncodeError>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct Encoder {
    out: Vec<u8>,
    open: Vec<Open>,
    error: Option<EncodeError>,
}

/// The calls of an [`Encoder`] do not make up one well-formed item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// Nothing was written, or an array, map, tag or item of indefinite
    /// length is not complete.
    Incomplete,
    /// An item was written after the first one was complete.
    TrailingItem,
    /// A string of indefinite length got something other than a string of
    /// its type.
    InvalidChunk,
    /// [`Encoder::end`] was called where no item of indefinite length can
    /// end, such as between a key and its value.
    UnexpectedEnd,
    /// A map has more than 2^63 pairs.
    TooLong,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Incomplete => "the CBOR item is not complete",
            Self::TrailingItem => "an item after the CBOR item was complete",
            Self::InvalidChunk => "an invalid chunk in a string of indefinite length",
            Self::UnexpectedEnd => "no item of indefinite length can end here",
            Self::TooLong => "a map of too many pairs",
        })
    }
}

impl core::error::Error for EncodeError {}

impl Encoder {
    /// An encoder that has written nothing.
    pub const fn new() -> Self {
        Self {
            out: Vec::new(),
            open: Vec::new(),
            error: None,
        }
    }

    /// Writes an integer.
    pub fn integer(&mut self, n: impl Into<Integer>) -> &mut Self {
        let n = n.into();
        self.item(|out| integer(out, n))
    }

    /// Writes a byte string, or a chunk after
    /// [`begin_bytes`](Self::begin_bytes).
    pub fn bytes(&mut self, data: &[u8]) -> &mut Self {
        if matches!(self.open.last(), Some(Open::Bytes)) {
            return self.write(|out| bytes(out, data));
        }
        self.item(|out| bytes(out, data))
    }

    /// Writes a text string, or a chunk after
    /// [`begin_text`](Self::begin_text).
    pub fn text(&mut self, data: &str) -> &mut Self {
        if matches!(self.open.last(), Some(Open::Text)) {
            return self.write(|out| text(out, data));
        }
        self.item(|out| text(out, data))
    }

    /// Writes `false` or `true`.
    pub fn bool(&mut self, b: bool) -> &mut Self {
        self.item(|out| out.push(bool(b)))
    }

    /// Writes `null`.
    pub fn null(&mut self) -> &mut Self {
        self.item(|out| out.push(NULL))
    }

    /// Writes `undefined`.
    pub fn undefined(&mut self) -> &mut Self {
        self.item(|out| out.push(UNDEFINED))
    }

    /// Writes another simple value.
    pub fn simple(&mut self, simple: Simple) -> &mut Self {
        self.item(|out| head(out, 7, simple.value().into()))
    }

    /// Writes a floating-point number.
    pub fn float(&mut self, number: impl Into<f64>) -> &mut Self {
        let number = number.into();
        self.item(|out| float(out, number))
    }

    /// Starts an array; the next `len` items are its content.
    pub fn array(&mut self, len: u64) -> &mut Self {
        self.start(Open::Items(len), |out| head(out, 4, len))
    }

    /// Starts a map; the next `len` pairs of a key and a value are its
    /// content.
    pub fn map(&mut self, len: u64) -> &mut Self {
        match len.checked_mul(2) {
            Some(items) => self.start(Open::Items(items), |out| head(out, 5, len)),
            None => self.fail(EncodeError::TooLong),
        }
    }

    /// Writes a tag number, which applies to the next item.
    pub fn tag(&mut self, number: u64) -> &mut Self {
        self.start(Open::Items(1), |out| head(out, 6, number))
    }

    /// Starts a byte string of indefinite length; [`bytes`](Self::bytes)
    /// writes its chunks.
    pub fn begin_bytes(&mut self) -> &mut Self {
        self.start(Open::Bytes, |out| out.push(0x5F))
    }

    /// Starts a text string of indefinite length; [`text`](Self::text)
    /// writes its chunks.
    pub fn begin_text(&mut self) -> &mut Self {
        self.start(Open::Text, |out| out.push(0x7F))
    }

    /// Starts an array of indefinite length.
    pub fn begin_array(&mut self) -> &mut Self {
        self.start(Open::Array, |out| out.push(0x9F))
    }

    /// Starts a map of indefinite length.
    pub fn begin_map(&mut self) -> &mut Self {
        self.start(Open::Map { value_next: false }, |out| out.push(0xBF))
    }

    /// Ends the innermost item, which must be one of indefinite length.
    pub fn end(&mut self) -> &mut Self {
        match self.open.last() {
            None | Some(Open::Items(_) | Open::Map { value_next: true }) => {
                self.fail(EncodeError::UnexpectedEnd)
            }
            Some(_) => {
                self.write(|out| out.push(0xFF));
                self.open.pop();
                self.close();
                self
            }
        }
    }

    /// The encoded item, if it is complete and every call fitted.
    pub fn finish(self) -> Result<Vec<u8>, EncodeError> {
        match self.error {
            Some(error) => Err(error),
            None if self.out.is_empty() || !self.open.is_empty() => Err(EncodeError::Incomplete),
            None => Ok(self.out),
        }
    }

    /// Keeps the first error.
    fn fail(&mut self, error: EncodeError) -> &mut Self {
        self.error.get_or_insert(error);
        self
    }

    /// Writes unless a call failed, when the output is lost anyway.
    fn write(&mut self, write: impl FnOnce(&mut Vec<u8>)) -> &mut Self {
        if self.error.is_none() {
            write(&mut self.out);
        }
        self
    }

    /// Writes an item without content.
    fn item(&mut self, write: impl FnOnce(&mut Vec<u8>)) -> &mut Self {
        self.start(Open::Items(0), write)
    }

    /// Writes the start of an item whose content is `open`.
    fn start(&mut self, open: Open, write: impl FnOnce(&mut Vec<u8>)) -> &mut Self {
        match self.open.last_mut() {
            None if !self.out.is_empty() => return self.fail(EncodeError::TrailingItem),
            None | Some(Open::Array) => {}
            // `close` leaves no 0 behind.
            Some(Open::Items(left)) => *left -= 1,
            Some(Open::Map { value_next }) => *value_next = !*value_next,
            Some(Open::Bytes | Open::Text) => return self.fail(EncodeError::InvalidChunk),
        }
        self.write(write);
        self.open.push(open);
        self.close();
        self
    }

    /// Drops the items that are complete.
    fn close(&mut self) {
        while matches!(self.open.last(), Some(Open::Items(0))) {
            self.open.pop();
        }
    }
}
