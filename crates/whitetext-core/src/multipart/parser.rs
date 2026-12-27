//! Parsing `multipart` bodies.

use alloc::vec::Vec;
use core::fmt;

use super::Boundary;
use crate::header::HeaderMap;
use crate::mime::{HeadersError, parse_headers};

/// What a [`Parser`] accepts at most, so that a peer cannot make it hold or
/// skip data without bound. The data of the parts is not limited here: the
/// parser gives it back as it arrives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// The parts of a body. 1024 by default.
    pub max_parts: usize,
    /// The bytes of a part's header section. 16 KiB by default.
    pub max_head_len: usize,
    /// The fields of a part's header section. 64 by default.
    pub max_fields: usize,
    /// The bytes before the first delimiter, which are ignored. 64 KiB by
    /// default.
    pub max_preamble_len: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_parts: 1024,
            max_head_len: 16 << 10,
            max_fields: 64,
            max_preamble_len: 64 << 10,
        }
    }
}

/// What a [`Parser`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A part starts, with these header fields.
    Part(HeaderMap),
    /// Data of the part, never empty.
    Data(Vec<u8>),
    /// The part ends.
    PartEnd,
    /// The body ends with its closing delimiter. What follows is ignored.
    End,
}

/// Parses a `multipart` body (RFC 2046 §5.1.1) from pieces of any size.
///
/// [`push`](Self::push) the body as it arrives and take the events with
/// [`next`](Self::next) after each piece, until it returns `None`; call
/// [`finish`](Self::finish) at the end of the body. The parser then never
/// holds more than the last piece and a header section.
///
/// A delimiter is a line that starts with `--` and the boundary, and may end
/// with white space. A line that starts so and goes on differently is an
/// error: RFC 2046 forbids it in a part, and recipients disagree on whether
/// it separates parts. Lines end with CRLF; a bare LF is data. A part whose
/// body is missing altogether, as the grammar allows, is a part without
/// data.
///
/// The parser does not look into parts that are `multipart` themselves:
/// give their data to a parser of their own. The outer parser finds its
/// delimiters at any depth, as §5.1.2 requires, so an inner body that lacks
/// its closing delimiter ends with the part that holds it.
#[derive(Clone, Debug)]
pub struct Parser {
    /// CRLF, `--` and the boundary.
    delimiter: Vec<u8>,
    limits: Limits,
    state: State,
    buffer: Vec<u8>,
    /// Where the bytes not parsed yet start in `buffer`.
    start: usize,
    /// The bytes from `start` on that were already searched for the end of
    /// a header section.
    searched: usize,
    parts: usize,
    /// Whether a part started whose end was not given yet.
    in_part: bool,
    /// The bytes of the preamble skipped so far.
    skipped: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Before the first delimiter.
    Preamble,
    /// After the boundary of a delimiter: `--` closes the body.
    Delimiter,
    /// In the white space that may follow a delimiter.
    Padding,
    /// After a delimiter's line, before the part that it starts.
    PartStart,
    /// In the header section of a part.
    Head,
    /// At the start of a part's data, where a delimiter needs no CRLF of
    /// its own.
    DataStart,
    /// In the data of a part.
    Data,
    /// After the closing delimiter, whose event was not given yet.
    End,
    /// In the line of the closing delimiter.
    Closing,
    /// After that line.
    Epilogue,
    Failed(Error),
}

/// The outcome of looking for a delimiter in the buffer.
enum Search {
    /// It starts at this offset.
    Found(usize),
    /// Not before this offset; the bytes from it on may start one.
    NotBefore(usize),
}

impl Parser {
    /// A parser for a body with `boundary`.
    pub fn new(boundary: &Boundary, limits: Limits) -> Self {
        Self {
            delimiter: [b"\r\n--", boundary.as_str().as_bytes()].concat(),
            limits,
            state: State::Preamble,
            // The delimiter that starts a body has no CRLF before it. With
            // one in place, it is like the others.
            buffer: b"\r\n".to_vec(),
            start: 0,
            searched: 0,
            parts: 0,
            in_part: false,
            skipped: 0,
        }
    }

    /// Adds the next piece of the body.
    pub fn push(&mut self, data: &[u8]) {
        if matches!(self.state, State::Epilogue | State::Failed(_)) {
            return;
        }
        if self.start > 0 {
            self.buffer.drain(..self.start);
            self.start = 0;
        }
        self.buffer.extend_from_slice(data);
    }

    /// The next event, or `None` if it takes more of the body. After an
    /// error, every call returns that error.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<Event>, Error> {
        let result = self.advance();
        if let Err(error) = result {
            self.state = State::Failed(error);
            self.buffer = Vec::new();
            self.start = 0;
        }
        result
    }

    /// Checks at the end of the body, once [`next`](Self::next) returned
    /// `None`, that the body is complete: that it had its closing
    /// delimiter.
    pub fn finish(&self) -> Result<(), Error> {
        match self.state {
            State::Epilogue => Ok(()),
            // The CRLF after the closing delimiter is optional.
            State::Closing if self.rest().is_empty() => Ok(()),
            State::Closing => Err(Error::InvalidDelimiter),
            State::Failed(error) => Err(error),
            _ => Err(Error::Truncated),
        }
    }

    fn rest(&self) -> &[u8] {
        &self.buffer[self.start..]
    }

    fn advance(&mut self) -> Result<Option<Event>, Error> {
        loop {
            match self.state {
                State::Preamble => {
                    let search = self.find_delimiter();
                    let (Search::Found(at) | Search::NotBefore(at)) = search;
                    self.start += at;
                    self.skipped = self.skipped.saturating_add(at);
                    // The CRLF that `new` put in place is not the peer's.
                    if self.skipped > self.limits.max_preamble_len.saturating_add(2) {
                        return Err(Error::PreambleTooLong);
                    }
                    let Search::Found(_) = search else {
                        return Ok(None);
                    };
                    self.start += self.delimiter.len();
                    self.state = State::Delimiter;
                }
                State::Delimiter => match self.rest() {
                    [] | [b'-'] => return Ok(None),
                    [b'-', b'-', ..] => {
                        self.start += 2;
                        self.state = State::End;
                        if self.end_part() {
                            return Ok(Some(Event::PartEnd));
                        }
                    }
                    _ => self.state = State::Padding,
                },
                State::Padding => {
                    if !self.end_line()? {
                        return Ok(None);
                    }
                    // The CRLF stays, so that CRLF CRLF ends the header
                    // section even if it is empty.
                    self.start -= 2;
                    self.state = State::PartStart;
                    if self.end_part() {
                        return Ok(Some(Event::PartEnd));
                    }
                }
                State::PartStart => {
                    if self.parts == self.limits.max_parts {
                        return Err(Error::TooManyParts);
                    }
                    self.parts += 1;
                    self.in_part = true;
                    self.searched = 0;
                    self.state = State::Head;
                }
                State::Head => {
                    let Some(headers) = self.head()? else {
                        return Ok(None);
                    };
                    self.state = State::DataStart;
                    return Ok(Some(Event::Part(headers)));
                }
                State::DataStart => {
                    // The CRLF of the empty line is still in the buffer.
                    let rest = self.rest();
                    if rest.starts_with(&self.delimiter) {
                        self.start += self.delimiter.len();
                        self.state = State::Delimiter;
                    } else if self.delimiter.starts_with(rest) {
                        return Ok(None);
                    } else {
                        self.start += 2;
                        self.state = State::Data;
                    }
                }
                State::Data => {
                    let search = self.find_delimiter();
                    let (Search::Found(at) | Search::NotBefore(at)) = search;
                    let data = self.take(at);
                    if let Search::Found(_) = search {
                        self.start += self.delimiter.len();
                        self.state = State::Delimiter;
                    }
                    if !data.is_empty() {
                        return Ok(Some(Event::Data(data)));
                    }
                    if self.state == State::Data {
                        return Ok(None);
                    }
                }
                State::End => {
                    self.state = State::Closing;
                    return Ok(Some(Event::End));
                }
                State::Closing => {
                    if !self.end_line()? {
                        return Ok(None);
                    }
                    self.state = State::Epilogue;
                }
                State::Epilogue => {
                    self.buffer = Vec::new();
                    self.start = 0;
                    return Ok(None);
                }
                State::Failed(error) => return Err(error),
            }
        }
    }

    /// Whether a part was open, which it no longer is.
    fn end_part(&mut self) -> bool {
        core::mem::take(&mut self.in_part)
    }

    /// Looks for a delimiter in the bytes not parsed yet. A CR occurs only
    /// at its start, so each CR is one candidate, and the time is linear.
    fn find_delimiter(&self) -> Search {
        let rest = self.rest();
        let mut from = 0;
        while let Some(at) = find_byte(b'\r', &rest[from..]) {
            let at = from + at;
            let candidate = &rest[at..];
            if candidate.starts_with(&self.delimiter) {
                return Search::Found(at);
            }
            if self.delimiter.starts_with(candidate) {
                return Search::NotBefore(at);
            }
            from = at + 1;
        }
        Search::NotBefore(rest.len())
    }

    /// Takes the next `len` bytes out of the buffer.
    fn take(&mut self, len: usize) -> Vec<u8> {
        if self.start == 0 && len == self.buffer.len() {
            return core::mem::take(&mut self.buffer);
        }
        let data = self.buffer[self.start..self.start + len].to_vec();
        self.start += len;
        data
    }

    /// Skips the rest of a delimiter's line: white space and CRLF. Returns
    /// whether the line ended.
    fn end_line(&mut self) -> Result<bool, Error> {
        let padding = self
            .rest()
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        self.start += padding;
        match self.rest() {
            [] | [b'\r'] => Ok(false),
            [b'\r', b'\n', ..] => {
                self.start += 2;
                Ok(true)
            }
            _ => Err(Error::InvalidDelimiter),
        }
    }

    /// The header section, from the CRLF before it to the CRLF of the empty
    /// line after it, which stays in the buffer.
    fn head(&mut self) -> Result<Option<HeaderMap>, Error> {
        let max = self.limits.max_head_len;
        let rest = self.rest();
        let end = rest[self.searched..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n");
        let Some(end) = end.map(|end| self.searched + end) else {
            if rest.len() >= max.saturating_add(4) {
                return Err(Error::HeadTooLong);
            }
            self.searched = rest.len().saturating_sub(3);
            return Ok(None);
        };
        if end > max {
            return Err(Error::HeadTooLong);
        }
        // `--` and a boundary with a colon could pass for a field.
        let head = &rest[..end + 2];
        if head
            .windows(self.delimiter.len())
            .any(|window| window == self.delimiter)
        {
            return Err(Error::InvalidDelimiter);
        }
        let headers = parse_headers(&head[2..], self.limits.max_fields).map_err(Error::Head)?;
        self.start += end + 2;
        Ok(Some(headers))
    }
}

/// The first position of `byte`. `contains` is optimized in the standard
/// library where `position` is not, so whole blocks are passed over with
/// it.
fn find_byte(byte: u8, data: &[u8]) -> Option<usize> {
    const BLOCK: usize = 256;
    let mut base = 0;
    for block in data.chunks(BLOCK) {
        if block.contains(&byte) {
            return block.iter().position(|&b| b == byte).map(|at| base + at);
        }
        base += block.len();
    }
    None
}

/// Why a `multipart` body does not parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A line starts with a delimiter and does not end after it, or is in a
    /// header section.
    InvalidDelimiter,
    /// The header section of a part does not parse.
    Head(HeadersError),
    /// A header section is longer than [`Limits::max_head_len`].
    HeadTooLong,
    /// More parts than [`Limits::max_parts`].
    TooManyParts,
    /// More bytes before the first delimiter than
    /// [`Limits::max_preamble_len`].
    PreambleTooLong,
    /// The body ends without its closing delimiter.
    Truncated,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidDelimiter => "invalid multipart delimiter",
            Self::Head(error) => return error.fmt(f),
            Self::HeadTooLong => "header section of a part is too long",
            Self::TooManyParts => "too many parts in a multipart body",
            Self::PreambleTooLong => "too much data before the first part",
            Self::Truncated => "multipart body without its closing delimiter",
        })
    }
}

impl core::error::Error for Error {}
