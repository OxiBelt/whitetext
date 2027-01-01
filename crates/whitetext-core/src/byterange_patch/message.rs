//! `message/byterange` (§3.2): a header section, an empty line and the
//! data, which goes on to the end of the content.

use alloc::vec::Vec;

use super::parser::{Error, Raw};
use crate::mime::{HeadersError, parse_headers};
use crate::multipart::Limits;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Head,
    Data,
    /// The end of the part was given.
    PartEnd,
    End,
}

/// Parses a `message/byterange` document from pieces.
#[derive(Clone, Debug)]
pub(super) struct MessageParser {
    limits: Limits,
    state: State,
    buffer: Vec<u8>,
    /// The bytes already searched for the end of the header section.
    searched: usize,
}

impl MessageParser {
    pub(super) fn new(limits: Limits) -> Self {
        Self {
            limits,
            state: State::Head,
            // With a CRLF in place, CRLF CRLF ends the header section even
            // if it is empty.
            buffer: b"\r\n".to_vec(),
            searched: 0,
        }
    }

    pub(super) fn push(&mut self, data: &[u8]) {
        self.buffer.extend_from_slice(data);
    }

    /// The next event, or `None` if it takes more content; `last` says that
    /// there is no more.
    pub(super) fn next(&mut self, last: bool) -> Result<Option<Raw>, Error> {
        match self.state {
            State::Head => self.head(last),
            State::Data if !self.buffer.is_empty() => {
                Ok(Some(Raw::Data(core::mem::take(&mut self.buffer))))
            }
            State::Data if last => {
                self.state = State::PartEnd;
                Ok(Some(Raw::PartEnd))
            }
            State::PartEnd => {
                self.state = State::End;
                Ok(Some(Raw::End))
            }
            State::Data | State::End => Ok(None),
        }
    }

    fn head(&mut self, last: bool) -> Result<Option<Raw>, Error> {
        let max = self.limits.max_head_len;
        let end = self.buffer[self.searched..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|at| self.searched + at);
        let Some(end) = end else {
            if self.buffer.len() >= max.saturating_add(4) {
                return Err(Error::HeadTooLong);
            }
            if last {
                return Err(Error::Truncated);
            }
            self.searched = self.buffer.len().saturating_sub(3);
            return Ok(None);
        };
        // The field lines are from 2 to the CRLF at `end`, which ends the
        // last one.
        if end > max {
            return Err(Error::HeadTooLong);
        }
        let lines = self.buffer.get(2..end + 2).unwrap_or_default();
        // The syntax is that of HTTP, which has no folded lines (RFC 9112
        // §5.2), while the one of MIME has.
        let folded = self.buffer[..end]
            .windows(3)
            .any(|window| matches!(window, b"\r\n " | b"\r\n\t"));
        if folded {
            return Err(Error::Head(HeadersError::InvalidLine));
        }
        let headers = parse_headers(lines, self.limits.max_fields).map_err(Error::Head)?;
        self.buffer.drain(..end + 4);
        self.state = State::Data;
        Ok(Some(Raw::Part(headers)))
    }
}
