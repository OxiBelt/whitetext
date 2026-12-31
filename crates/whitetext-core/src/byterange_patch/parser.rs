//! Parsing patches in each format.

use alloc::vec::Vec;
use core::fmt;

use super::binary::BinaryParser;
use super::message::MessageParser;
use super::{Format, Limits, Target, TargetError};
use crate::mime::HeadersError;
use crate::{HeaderMap, StatusCode, multipart};

/// A part of a patch, without its data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// The header fields. Besides those of the target, they mean what they
    /// would in a `PUT` of the whole resource (§2.4, §2.5), as
    /// `Content-Type` does when the patch creates the resource; the ones
    /// that a server does not know are ignored (§3.2.1).
    pub headers: HeaderMap,
    /// Where the data goes.
    pub target: Target,
}

/// What a [`Parser`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A part starts.
    Part(Part),
    /// Data of the part, never empty, and never more than its target takes.
    Data(Vec<u8>),
    /// The part ends, with all the data that its target takes.
    PartEnd,
    /// The patch ends, and was complete.
    End,
}

/// What the parser of a format found.
pub(super) type Raw = multipart::Event;

#[derive(Clone, Debug)]
enum Inner {
    Message(MessageParser),
    Multipart(multipart::Parser),
    Binary(BinaryParser),
}

/// Parses a byte range patch from pieces of any size.
///
/// [`push`](Self::push) the content as it arrives and take the events with
/// [`next`](Self::next) after each piece, until it returns `None`; at the
/// end of the content, call [`finish`](Self::finish) and take the rest of
/// the events, the last of which is [`Event::End`]. The parser never holds
/// more than the last piece and a header section.
///
/// The length of the data is checked against the header fields. If they do
/// not match, the data up to the shorter length is given and an error
/// follows, for which [`Error::is_interruption`] is true (§2.6).
#[derive(Clone, Debug)]
pub struct Parser {
    inner: Inner,
    /// Whether the content ended.
    finished: bool,
    /// Whether [`Event::End`] was given.
    ended: bool,
    failed: Option<Error>,
    parts: usize,
    /// The target of the current part.
    target: Option<Target>,
    /// How much data the current part had.
    received: u64,
}

impl Parser {
    /// A parser for content in `format`. The preamble and epilogue of
    /// [`Limits`] are those of `multipart/byteranges`.
    pub fn new(format: &Format, limits: Limits) -> Self {
        Self {
            inner: match format {
                Format::Message => Inner::Message(MessageParser::new(limits)),
                Format::Multipart(boundary) => {
                    Inner::Multipart(multipart::Parser::new(boundary, limits))
                }
                Format::Binary => Inner::Binary(BinaryParser::new(limits)),
            },
            finished: false,
            ended: false,
            failed: None,
            parts: 0,
            target: None,
            received: 0,
        }
    }

    /// Adds the next piece of the content.
    pub fn push(&mut self, data: &[u8]) {
        if self.failed.is_some() || self.finished {
            return;
        }
        match &mut self.inner {
            Inner::Message(parser) => parser.push(data),
            Inner::Multipart(parser) => parser.push(data),
            Inner::Binary(parser) => parser.push(data),
        }
    }

    /// Says that the content is complete. Do not call it if the content was
    /// cut short: the end of a `message/byterange` patch is that of the
    /// content.
    pub fn finish(&mut self) {
        self.finished = true;
    }

    /// The next event, or `None` if it takes more of the content or
    /// [`Event::End`] was given. After an error, every call returns that
    /// error.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<Event>, Error> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let result = self.advance();
        if let Err(error) = result {
            self.failed = Some(error);
        }
        result
    }

    fn raw(&mut self) -> Result<Option<Raw>, Error> {
        match &mut self.inner {
            Inner::Message(parser) => parser.next(self.finished),
            Inner::Binary(parser) => parser.next(self.finished),
            Inner::Multipart(parser) => match parser.next()? {
                // What follows the closing delimiter can still be invalid.
                Some(Raw::End) | None if !self.finished => Ok(None),
                Some(Raw::End) | None => {
                    while parser.next()?.is_some() {}
                    parser.finish()?;
                    Ok(Some(Raw::End))
                }
                event => Ok(event),
            },
        }
    }

    fn advance(&mut self) -> Result<Option<Event>, Error> {
        if self.ended {
            return Ok(None);
        }
        let Some(raw) = self.raw()? else {
            return Ok(None);
        };
        Ok(Some(match raw {
            Raw::Part(headers) => {
                let target = Target::from_headers(&headers)?;
                self.parts += 1;
                self.received = 0;
                self.target = Some(target.clone());
                Event::Part(Part { headers, target })
            }
            Raw::Data(mut data) => {
                let max = self.target.as_ref().and_then(Target::max_length);
                let room = max.map_or(u64::MAX, |max| max.saturating_sub(self.received));
                if data.len() as u64 > room {
                    if matches!(self.target, Some(Target::Length(_))) {
                        return Err(Error::UnexpectedData);
                    }
                    // `room` is less than a length in memory.
                    data.truncate(room as usize);
                    self.failed = Some(Error::TooMuchData);
                    if data.is_empty() {
                        return Err(Error::TooMuchData);
                    }
                }
                self.received += data.len() as u64;
                Event::Data(data)
            }
            Raw::PartEnd => {
                let length = self.target.take().and_then(|target| target.length());
                if length.is_some_and(|length| self.received < length) {
                    return Err(Error::MissingData);
                }
                Event::PartEnd
            }
            Raw::End => {
                if self.parts == 0 {
                    return Err(Error::NoParts);
                }
                self.ended = true;
                Event::End
            }
        }))
    }
}

/// Why content is not a byte range patch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The content is not valid `multipart/byteranges`, or over a limit.
    Multipart(multipart::Error),
    /// The content is not valid `application/byteranges`, for this reason.
    Binary(&'static str),
    /// The header section of a part does not parse.
    Head(HeadersError),
    /// A header section is longer than [`Limits::max_head_len`].
    HeadTooLong,
    /// More parts than [`Limits::max_parts`].
    TooManyParts,
    /// The patch has no part, so it changes nothing that it says.
    NoParts,
    /// The header fields of a part do not say where its data goes.
    Target(TargetError),
    /// A part that only gives the length of the document has data (§2.1).
    UnexpectedData,
    /// A part has less data than its header fields say.
    MissingData,
    /// A part has more data than its header fields say.
    TooMuchData,
    /// The content ends within a part or its header section.
    Truncated,
}

impl Error {
    /// Whether the data given so far is good and only the rest is missing
    /// or wrong. The patch then counts as an upload that was interrupted
    /// there (§2.6): a server can keep the data if the client prefers that.
    pub fn is_interruption(&self) -> bool {
        matches!(
            self,
            Self::MissingData
                | Self::TooMuchData
                | Self::Truncated
                | Self::Multipart(multipart::Error::Truncated)
        )
    }

    /// The status code that answers the patch: 422 (Unprocessable Content)
    /// if it has no range that is known (§2), 413 (Content Too Large) for
    /// more than [`Limits`] allows, otherwise 400 (Bad Request).
    pub fn status(&self) -> StatusCode {
        match self {
            Self::NoParts => StatusCode::UNPROCESSABLE_CONTENT,
            Self::Target(error) => error.status(),
            Self::TooManyParts | Self::Multipart(multipart::Error::TooManyParts) => {
                StatusCode::CONTENT_TOO_LARGE
            }
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Multipart(error) => return error.fmt(f),
            Self::Binary(reason) => reason,
            Self::Head(error) => return error.fmt(f),
            Self::HeadTooLong => "header section of a part is too long",
            Self::TooManyParts => "too many parts in a byte range patch",
            Self::NoParts => "byte range patch without parts",
            Self::Target(error) => return error.fmt(f),
            Self::UnexpectedData => "data in a part that only gives a length",
            Self::MissingData => "a part has less data than its header fields say",
            Self::TooMuchData => "a part has more data than its header fields say",
            Self::Truncated => "byte range patch cut short",
        })
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Multipart(error) => Some(error),
            Self::Head(error) => Some(error),
            Self::Target(error) => Some(error),
            _ => None,
        }
    }
}

impl From<multipart::Error> for Error {
    fn from(error: multipart::Error) -> Self {
        Self::Multipart(error)
    }
}

impl From<TargetError> for Error {
    fn from(error: TargetError) -> Self {
        Self::Target(error)
    }
}
