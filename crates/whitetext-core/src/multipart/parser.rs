//! Parsing `multipart` bodies.

use alloc::vec::Vec;
use core::fmt;

use super::Boundary;
use crate::header::HeaderMap;
use crate::mime::{HeadersError, parse_headers};

/// The white space that may follow a delimiter in its line.
const MAX_PADDING: usize = 1024;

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
    /// The bytes after the line of the closing delimiter, which are ignored
    /// too. 64 KiB by default.
    pub max_epilogue_len: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_parts: 1024,
            max_head_len: 16 << 10,
            max_fields: 64,
            max_preamble_len: 64 << 10,
            max_epilogue_len: 64 << 10,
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
    /// The body ends with its closing delimiter. What follows is ignored,
    /// but the line of that delimiter can still be invalid: the body is
    /// complete once [`Parser::finish`] says so.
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
/// with up to 1024 spaces and tabs. A line that starts so and goes on
/// differently is an error: RFC 2046 forbids it in a part, and recipients
/// disagree on whether it separates parts. For the same reason, a line break
/// that is only a CR or only a LF is data, but an error before `--` and the
/// boundary. A part whose body is missing altogether, as the grammar allows, is
/// a part without data.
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
    /// The bytes of the preamble, or then of the epilogue, skipped so far.
    skipped: usize,
    /// The white space after the current delimiter skipped so far.
    padding: usize,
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
    /// At this offset, `--` and the boundary follow a CR or LF that is not
    /// a CRLF.
    Bare(usize),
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
            padding: 0,
        }
    }

    /// Adds the next piece of the body.
    pub fn push(&mut self, data: &[u8]) {
        match self.state {
            State::Epilogue => return self.skip_epilogue(data.len()),
            State::Failed(_) => return,
            _ => {}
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
                    let (Search::Found(at) | Search::NotBefore(at) | Search::Bare(at)) = search;
                    self.start += at;
                    self.skipped = self.skipped.saturating_add(at);
                    // The CRLF that `new` put in place is not the peer's.
                    if self.skipped > self.limits.max_preamble_len.saturating_add(2) {
                        return Err(Error::PreambleTooLong);
                    }
                    match search {
                        Search::Found(_) => {}
                        Search::NotBefore(_) => return Ok(None),
                        Search::Bare(_) => return Err(Error::InvalidDelimiter),
                    }
                    self.start += self.delimiter.len();
                    self.state = State::Delimiter;
                }
                State::Delimiter => match self.rest() {
                    [] | [b'-'] => return Ok(None),
                    [b'-', b'-', ..] => {
                        self.start += 2;
                        self.padding = 0;
                        self.state = State::End;
                        if self.end_part() {
                            return Ok(Some(Event::PartEnd));
                        }
                    }
                    _ => {
                        self.padding = 0;
                        self.state = State::Padding;
                    }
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
                    let (Search::Found(at) | Search::NotBefore(at) | Search::Bare(at)) = search;
                    let data = self.take(at);
                    if let Search::Found(_) = search {
                        self.start += self.delimiter.len();
                        self.state = State::Delimiter;
                    }
                    if !data.is_empty() {
                        return Ok(Some(Event::Data(data)));
                    }
                    match search {
                        Search::Found(_) => {}
                        Search::NotBefore(_) => return Ok(None),
                        Search::Bare(_) => return Err(Error::InvalidDelimiter),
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
                    let rest = self.rest().len();
                    self.buffer = Vec::new();
                    self.start = 0;
                    self.skipped = 0;
                    self.state = State::Epilogue;
                    self.skip_epilogue(rest);
                }
                State::Epilogue => return Ok(None),
                State::Failed(error) => return Err(error),
            }
        }
    }

    /// Whether a part was open, which it no longer is.
    fn end_part(&mut self) -> bool {
        core::mem::take(&mut self.in_part)
    }

    /// Ignores `len` more bytes after the closing delimiter.
    fn skip_epilogue(&mut self, len: usize) {
        self.skipped = self.skipped.saturating_add(len);
        if self.skipped > self.limits.max_epilogue_len {
            self.state = State::Failed(Error::EpilogueTooLong);
        }
    }

    /// Looks for a delimiter in the bytes not parsed yet. A CR or LF occurs
    /// only at its start, so each is one candidate, and the time is linear.
    fn find_delimiter(&self) -> Search {
        let rest = self.rest();
        // `--` and the boundary.
        let dashes = &self.delimiter[2..];
        let mut from = 0;
        while let Some(at) = find_line_break(&rest[from..]) {
            let at = from + at;
            let candidate = &rest[at..];
            if candidate.starts_with(&self.delimiter) {
                return Search::Found(at);
            }
            let after = &candidate[1..];
            if after.starts_with(dashes) {
                return Search::Bare(at);
            }
            if self.delimiter.starts_with(candidate) || dashes.starts_with(after) {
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
        self.padding = self.padding.saturating_add(padding);
        if self.padding > MAX_PADDING {
            return Err(Error::InvalidDelimiter);
        }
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

/// The first position of a CR or LF. `contains` is optimized in the
/// standard library where `position` is not, so whole blocks are passed
/// over with it.
fn find_line_break(data: &[u8]) -> Option<usize> {
    const BLOCK: usize = 256;
    let mut base = 0;
    for block in data.chunks(BLOCK) {
        if block.contains(&b'\n') || block.contains(&b'\r') {
            return block
                .iter()
                .position(|b| matches!(b, b'\r' | b'\n'))
                .map(|at| base + at);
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
    /// header section, or the line break before it is not a CRLF, or too
    /// much white space follows it.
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
    /// More bytes after the closing delimiter than
    /// [`Limits::max_epilogue_len`].
    EpilogueTooLong,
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
            Self::EpilogueTooLong => "too much data after the last part",
            Self::Truncated => "multipart body without its closing delimiter",
        })
    }
}

impl core::error::Error for Error {}
