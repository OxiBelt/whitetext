//! `application/byteranges` (§3.3): parts in a binary format, whose field
//! sections and content are those of `message/bhttp` (RFC 9292 §3).

use alloc::vec::Vec;

use super::parser::{Error, Raw};
use super::varint;
use crate::header::{HeaderMap, HeaderName, HeaderValue};
use crate::multipart::Limits;

/// The framing indicator of a part with known lengths.
pub(super) const KNOWN_LENGTH: u64 = 8;
/// The framing indicator of a part with indeterminate lengths.
pub(super) const INDETERMINATE_LENGTH: u64 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Before a framing indicator, or at the end of the patch.
    Framing,
    /// Before the length of a known-length field section.
    HeadLength,
    /// In a known-length field section of this length.
    Head(usize),
    /// In an indeterminate-length field section.
    Fields,
    /// Before the length of known-length content.
    ContentLength,
    /// Before the length of a chunk, or the zero that ends the content.
    ChunkLength,
    /// In known-length content or a chunk, with this many bytes to go.
    Content {
        left: u64,
        known: bool,
    },
    End,
}

/// Parses an `application/byteranges` document from pieces.
///
/// The draft has no padding and no truncation, which RFC 9292 §3.8 allows
/// at the end of a message, so neither is accepted.
#[derive(Clone, Debug)]
pub(super) struct BinaryParser {
    limits: Limits,
    state: State,
    buffer: Vec<u8>,
    /// Where the bytes not parsed yet start in `buffer`.
    start: usize,
    /// The fields read of an indeterminate-length section, and its length
    /// so far.
    fields: HeaderMap,
    fields_len: usize,
    parts: usize,
}

impl BinaryParser {
    pub(super) fn new(limits: Limits) -> Self {
        Self {
            limits,
            state: State::Framing,
            buffer: Vec::new(),
            start: 0,
            fields: HeaderMap::new(),
            fields_len: 0,
            parts: 0,
        }
    }

    pub(super) fn push(&mut self, data: &[u8]) {
        if self.start > 0 {
            self.buffer.drain(..self.start);
            self.start = 0;
        }
        self.buffer.extend_from_slice(data);
    }

    fn rest(&self) -> &[u8] {
        &self.buffer[self.start..]
    }

    /// Takes the variable-length integer that is next, if it is complete.
    fn varint(&mut self) -> Option<u64> {
        let (value, len) = varint::decode(self.rest())?;
        self.start += len;
        Some(value)
    }

    /// The next event, or `None` if it takes more content; `last` says that
    /// there is no more.
    pub(super) fn next(&mut self, last: bool) -> Result<Option<Raw>, Error> {
        loop {
            // Whether the state went on, and with what event.
            let step = match self.state {
                State::End => return Ok(None),
                State::Framing if last && self.rest().is_empty() => {
                    self.state = State::End;
                    return Ok(Some(Raw::End));
                }
                State::Framing => self.framing()?,
                State::HeadLength => self.head_length()?,
                State::Head(len) => self.head(len)?,
                State::Fields => self.field()?,
                State::ContentLength => self.varint().map(|left| {
                    self.state = State::Content { left, known: true };
                    None
                }),
                State::ChunkLength => self.varint().map(|left| {
                    if left == 0 {
                        self.state = State::Framing;
                        Some(Raw::PartEnd)
                    } else {
                        self.state = State::Content { left, known: false };
                        None
                    }
                }),
                State::Content { left: 0, known } => {
                    if known {
                        self.state = State::Framing;
                        return Ok(Some(Raw::PartEnd));
                    }
                    self.state = State::ChunkLength;
                    Some(None)
                }
                State::Content { left, known } => self.content(left, known),
            };
            match step {
                Some(None) => {}
                Some(event) => return Ok(event),
                None if last => return Err(Error::Truncated),
                None => return Ok(None),
            }
        }
    }

    fn framing(&mut self) -> Result<Option<Option<Raw>>, Error> {
        let Some(framing) = self.varint() else {
            return Ok(None);
        };
        self.state = match framing {
            KNOWN_LENGTH => State::HeadLength,
            INDETERMINATE_LENGTH => State::Fields,
            _ => return Err(Error::Binary("unknown framing indicator")),
        };
        if self.parts == self.limits.max_parts {
            return Err(Error::TooManyParts);
        }
        self.parts += 1;
        self.fields_len = 0;
        Ok(Some(None))
    }

    fn head_length(&mut self) -> Result<Option<Option<Raw>>, Error> {
        let Some(len) = self.varint() else {
            return Ok(None);
        };
        let len = usize::try_from(len)
            .ok()
            .filter(|len| *len <= self.limits.max_head_len)
            .ok_or(Error::HeadTooLong)?;
        self.state = State::Head(len);
        Ok(Some(None))
    }

    fn head(&mut self, len: usize) -> Result<Option<Option<Raw>>, Error> {
        let Some(mut lines) = self.rest().get(..len) else {
            return Ok(None);
        };
        let mut fields = HeaderMap::new();
        while !lines.is_empty() {
            if fields.len() == self.limits.max_fields {
                return Err(Error::Head(crate::mime::HeadersError::TooManyFields));
            }
            let overrun = Error::Binary("a field line ends after its section");
            let (line, line_len) = field_line(lines, usize::MAX)?.ok_or(overrun)?;
            let Some((name, value)) = line else {
                return Err(Error::Binary("empty field name"));
            };
            fields.append(name, value);
            lines = &lines[line_len..];
        }
        self.start += len;
        self.state = State::ContentLength;
        Ok(Some(Some(Raw::Part(fields))))
    }

    /// Reads a field line of an indeterminate-length section, or the zero
    /// that ends it.
    fn field(&mut self) -> Result<Option<Option<Raw>>, Error> {
        let room = self.limits.max_head_len.saturating_sub(self.fields_len);
        let Some((line, len)) = field_line(self.rest(), room)? else {
            return Ok(None);
        };
        self.start += len;
        let Some((name, value)) = line else {
            self.state = State::ChunkLength;
            return Ok(Some(Some(Raw::Part(core::mem::take(&mut self.fields)))));
        };
        if self.fields.len() == self.limits.max_fields {
            return Err(Error::Head(crate::mime::HeadersError::TooManyFields));
        }
        self.fields_len += len;
        self.fields.append(name, value);
        Ok(Some(None))
    }

    fn content(&mut self, left: u64, known: bool) -> Option<Option<Raw>> {
        let rest = self.rest();
        if rest.is_empty() {
            return None;
        }
        let len = usize::try_from(left).map_or(rest.len(), |left| left.min(rest.len()));
        let data = if self.start == 0 && len == self.buffer.len() {
            core::mem::take(&mut self.buffer)
        } else {
            let data = rest[..len].to_vec();
            self.start += len;
            data
        };
        self.state = State::Content {
            left: left - len as u64,
            known,
        };
        Some(Some(Raw::Data(data)))
    }
}

/// A field line and its length, with `None` for the line if its name has no
/// length, which ends an indeterminate-length section. The outer `None` is
/// for bytes that end before it does; a line of more than `max` bytes is an
/// error as soon as its lengths are known.
#[allow(clippy::type_complexity)]
fn field_line(
    bytes: &[u8],
    max: usize,
) -> Result<Option<(Option<(HeaderName, HeaderValue)>, usize)>, Error> {
    let mut at = 0;
    let mut strings = [&[][..]; 2];
    for (i, string) in strings.iter_mut().enumerate() {
        let Some((len, len_len)) = varint::decode(&bytes[at..]) else {
            return Ok(None);
        };
        at += len_len;
        if i == 0 && len == 0 {
            return Ok(Some((None, at)));
        }
        let end = usize::try_from(len)
            .ok()
            .and_then(|len| at.checked_add(len))
            .filter(|end| *end <= max)
            .ok_or(Error::HeadTooLong)?;
        let Some(text) = bytes.get(at..end) else {
            return Ok(None);
        };
        *string = text;
        at = end;
    }
    let [name, value] = strings;
    // As in `message/bhttp`, names are in lowercase, pseudo-fields have no
    // meaning here, and values have no white space around them (RFC 9292
    // §3.6, RFC 9113 §8.2.1).
    let name = HeaderName::from_lowercase(name)
        .map_err(|_| Error::Binary("invalid field name in a binary part"))?;
    if has_surrounding_whitespace(value) {
        return Err(Error::Binary("field value with surrounding white space"));
    }
    let value = HeaderValue::from_bytes(value)
        .map_err(|_| Error::Binary("invalid field value in a binary part"))?;
    Ok(Some((Some((name, value)), at)))
}

/// Whether `value` starts or ends with a space or a tab.
pub(super) fn has_surrounding_whitespace(value: &[u8]) -> bool {
    let ws = |b: &u8| matches!(b, b' ' | b'\t');
    value.first().is_some_and(ws) || value.last().is_some_and(ws)
}
