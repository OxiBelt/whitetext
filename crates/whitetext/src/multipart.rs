//! `multipart` bodies (RFC 2046), read from and written to message bodies.
//!
//! This module holds everything of `whitetext_core::multipart`, the parsing
//! and writing without I/O, and adds:
//!
//! - [`Reader`], which gives the parts of a [`Body`] one after the other,
//!   such as those of a `multipart/byteranges` response (RFC 9110 §14.6);
//! - [`channel`], a body whose parts are sent through a [`PartSender`];
//! - [`random_boundary`].
//!
//! ```
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use whitetext::multipart::{self, Limits, Reader};
//! use whitetext::{HeaderMap, HeaderName, HeaderValue};
//!
//! let boundary = multipart::random_boundary()?;
//! let content_type = boundary.multipart_type("mixed")?;
//! let (mut sender, body) = multipart::channel(boundary, 4);
//! tokio::spawn(async move {
//!     let mut part = HeaderMap::new();
//!     part.append(HeaderName::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
//!     sender.part(&part).await?;
//!     sender.send_data("hello").await?;
//!     sender.finish().await
//! });
//!
//! let mut message = HeaderMap::new();
//! message.append(HeaderName::CONTENT_TYPE, content_type);
//! let mut reader = Reader::new(&message, body, Limits::default())?;
//! while let Some(part) = reader.next_part().await? {
//!     assert_eq!(part.headers().get("content-type").unwrap(), "text/plain");
//!     assert_eq!(part.collect_limited(1024).await?, b"hello");
//! }
//! # Ok(())
//! # }
//! # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(run()).unwrap();
//! ```

#[doc(inline)]
pub use whitetext_core::multipart::*;

use std::io;

use whitetext_core::field::InvalidField;
use whitetext_core::media_type::MediaType;
use whitetext_core::{HeaderMap, HeaderName};

use crate::body::{Body, BodySender};
use crate::error::{Error as BodyError, ErrorKind};

/// A boundary from 128 random bits of the operating system, which content
/// cannot hold by chance and whoever wrote the content cannot foresee.
/// Fails if the system has no random numbers to give.
pub fn random_boundary() -> io::Result<Boundary> {
    use std::fmt::Write as _;
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
    let mut text = String::from("whitetext-");
    for byte in random {
        let _ = write!(text, "{byte:02x}");
    }
    Boundary::new(&text).map_err(io::Error::other)
}

/// The media type in the only `Content-Type` of a message.
pub(crate) fn content_type(headers: &HeaderMap) -> Result<MediaType, InvalidField> {
    let mut values = headers.get_all(HeaderName::CONTENT_TYPE);
    match (values.next(), values.next()) {
        (Some(value), None) => MediaType::try_from(value),
        _ => Err(InvalidField),
    }
}

/// A parser without I/O that [`Pump`] feeds from a body.
pub(crate) trait Parse {
    /// What the body holds.
    type Event;
    /// Adds the next piece of the body.
    fn push(&mut self, data: &[u8]);
    /// The next event, or `None` if it takes more of the body.
    fn next(&mut self) -> Result<Option<Self::Event>, BodyError>;
    /// Checks that the body is complete.
    fn finish(&self) -> Result<(), BodyError>;
}

impl Parse for Parser {
    type Event = Event;

    fn push(&mut self, data: &[u8]) {
        self.push(data);
    }

    fn next(&mut self) -> Result<Option<Event>, BodyError> {
        self.next()
            .map_err(|error| ErrorKind::Multipart(error).into())
    }

    fn finish(&self) -> Result<(), BodyError> {
        self.finish()
            .map_err(|error| ErrorKind::Multipart(error).into())
    }
}

/// Reads a body into a parser, as its events are asked for.
#[derive(Debug)]
pub(crate) struct Pump<P> {
    body: Body,
    parser: P,
    done: bool,
    /// Whether the body failed, which it reports only once.
    failed: bool,
    /// How many bytes of the body were read.
    #[cfg(feature = "form-data")]
    read: usize,
    /// How many bytes of the body may be read in all.
    #[cfg(feature = "form-data")]
    limit: usize,
}

impl<P: Parse> Pump<P> {
    pub(crate) fn new(body: Body, parser: P) -> Self {
        Self {
            body,
            parser,
            done: false,
            failed: false,
            #[cfg(feature = "form-data")]
            read: 0,
            #[cfg(feature = "form-data")]
            limit: usize::MAX,
        }
    }

    /// Fails with [`ErrorKind::BodyTooLarge`] once the body has more than
    /// `limit` bytes, with those that were read already, and now if it is
    /// known to be longer.
    #[cfg(feature = "form-data")]
    pub(crate) fn limit(&mut self, limit: usize) -> Result<(), BodyError> {
        if self.read > limit || self.body.length().is_some_and(|len| len > limit as u64) {
            return Err(ErrorKind::BodyTooLarge.into());
        }
        self.limit = limit;
        Ok(())
    }

    /// The next event, or `None` at the end of the body. Cancel safe: a
    /// piece of the body goes to the parser as soon as it is received. After
    /// an error, every call fails.
    pub(crate) async fn event(&mut self) -> Result<Option<P::Event>, BodyError> {
        if self.failed {
            return Err(ErrorKind::BodyIncomplete.into());
        }
        while !self.done {
            if let Some(event) = self.parser.next()? {
                return Ok(Some(event));
            }
            match self.body.data().await {
                Some(data) => {
                    let data = data.inspect_err(|_| self.failed = true)?;
                    #[cfg(feature = "form-data")]
                    {
                        self.read = self.read.saturating_add(data.len());
                        if self.read > self.limit {
                            self.failed = true;
                            return Err(ErrorKind::BodyTooLarge.into());
                        }
                    }
                    self.parser.push(&data);
                }
                None => {
                    self.parser.finish()?;
                    self.done = true;
                }
            }
        }
        Ok(None)
    }
}

/// Reads the parts of a `multipart` body one after the other, as they
/// arrive.
///
/// The parts are given as the sender wrote them: a
/// `Content-Transfer-Encoding`, which `mime::Entity` reads, is not decoded.
/// The body may be of any size, as only what was received and not yet read
/// is held in memory.
///
/// The methods that wait are cancel safe: nothing is lost if their future is
/// dropped, and the next call goes on where it stopped.
#[derive(Debug)]
pub struct Reader {
    pump: Pump<Parser>,
    subtype: Subtype,
    /// Whether the data of a part is next.
    in_part: bool,
}

impl Reader {
    /// Reads `body`, of a message with `headers`. Fails if the message does
    /// not have one `Content-Type`, of a `multipart` type with a valid
    /// boundary.
    pub fn new(headers: &HeaderMap, body: Body, limits: Limits) -> Result<Self, InvalidField> {
        let media_type = content_type(headers)?;
        let subtype = Subtype::of(&media_type).ok_or(InvalidField)?;
        let boundary = Boundary::from_media_type(&media_type)?;
        Ok(Self {
            pump: Pump::new(body, Parser::new(&boundary, limits)),
            subtype,
            in_part: false,
        })
    }

    /// The subtype of the body, which gives the default media type of the
    /// parts.
    pub fn subtype(&self) -> Subtype {
        self.subtype
    }

    /// The next part, once its header section arrived, or `None` after the
    /// last one. What was not read of the part before is skipped.
    ///
    /// `None` means that the body was read to its end and was complete.
    /// After an error, every call fails.
    pub async fn next_part(&mut self) -> Result<Option<Part<'_>>, BodyError> {
        while let Some(event) = self.pump.event().await? {
            if let Event::Part(headers) = event {
                self.in_part = true;
                return Ok(Some(Part {
                    headers,
                    reader: self,
                }));
            }
        }
        Ok(None)
    }

    /// The next piece of the current part's data, or `None` at its end.
    async fn data(&mut self) -> Result<Option<Vec<u8>>, BodyError> {
        if self.in_part {
            if let Some(Event::Data(data)) = self.pump.event().await? {
                return Ok(Some(data));
            }
            self.in_part = false;
        }
        Ok(None)
    }
}

/// A part of a body that a [`Reader`] reads: its header fields and data.
#[derive(Debug)]
pub struct Part<'a> {
    headers: HeaderMap,
    reader: &'a mut Reader,
}

impl Part<'_> {
    /// The header fields.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The next piece of data, or `None` at the end of the part. Data that
    /// came before an error is not to be trusted: the part may be cut short.
    pub async fn data(&mut self) -> Option<Result<Vec<u8>, BodyError>> {
        self.reader.data().await.transpose()
    }

    /// Reads the data that is left into memory, failing with
    /// [`ErrorKind::BodyTooLarge`] beyond `limit` bytes.
    pub async fn collect_limited(mut self, limit: usize) -> Result<Vec<u8>, BodyError> {
        let mut out = Vec::new();
        while let Some(data) = self.data().await {
            append_limited(&mut out, &data?, limit)?;
        }
        Ok(out)
    }
}

/// Appends `data` to `out`, which must not grow beyond `limit` bytes.
pub(crate) fn append_limited(
    out: &mut Vec<u8>,
    data: &[u8],
    limit: usize,
) -> Result<(), BodyError> {
    if data.len() > limit.saturating_sub(out.len()) {
        return Err(ErrorKind::BodyTooLarge.into());
    }
    out.extend_from_slice(data);
    Ok(())
}

/// A streamed `multipart` body with `boundary`, and the sender that feeds
/// it. The sender waits while `capacity` pieces are unread.
///
/// The message needs a `Content-Type` with the same boundary
/// ([`Boundary::multipart_type`]). The data is not searched for the
/// boundary, so take a [`random_boundary`].
pub fn channel(boundary: Boundary, capacity: usize) -> (PartSender, Body) {
    let (sender, body) = Body::channel(capacity);
    let sender = PartSender {
        writer: Writer::new(boundary),
        sender,
        open: false,
        sending: false,
    };
    (sender, body)
}

/// Sends the parts of a streamed `multipart` body (see [`channel`]).
///
/// Call [`finish`](Self::finish) after the last part: a body whose sender is
/// dropped before ends with [`ErrorKind::BodyIncomplete`].
///
/// The methods are not cancel safe: when the future of one is dropped before it
/// completed, polled or not, what it was to send may be missing, so every call
/// after it fails with [`ErrorKind::BodyIncomplete`] and the body does not end
/// as a complete one.
#[derive(Debug)]
pub struct PartSender {
    writer: Writer,
    sender: BodySender,
    /// Whether a part was started.
    open: bool,
    /// Whether a piece is being sent, or was not.
    sending: bool,
}

impl PartSender {
    /// Ends the part before, if any, and starts one with `headers`. Fails
    /// with [`ErrorKind::BodyIncomplete`] when the body was dropped.
    pub fn part<'a>(
        &'a mut self,
        headers: &HeaderMap,
    ) -> impl Future<Output = Result<(), BodyError>> + use<'a> {
        let mut head = Vec::new();
        self.writer.part(headers, &mut head);
        self.open = true;
        self.send(head)
    }

    /// Sends a piece, and none after one that was not sent, even if its
    /// future was dropped before it was polled.
    fn send(&mut self, data: Vec<u8>) -> impl Future<Output = Result<(), BodyError>> {
        let broken = std::mem::replace(&mut self.sending, true);
        async move {
            if broken {
                return Err(ErrorKind::BodyIncomplete.into());
            }
            self.sender.send_data(data).await?;
            self.sending = false;
            Ok(())
        }
    }

    /// Sends data of the current part. Fails with
    /// [`ErrorKind::BodyIncomplete`] when the body was dropped, and, sending
    /// nothing, before the first part.
    pub fn send_data(
        &mut self,
        data: impl Into<Vec<u8>>,
    ) -> impl Future<Output = Result<(), BodyError>> {
        let sending = self.open.then(|| self.send(data.into()));
        async move {
            match sending {
                Some(sending) => sending.await,
                None => Err(ErrorKind::BodyIncomplete.into()),
            }
        }
    }

    /// Ends the last part and the body.
    pub async fn finish(mut self) -> Result<(), BodyError> {
        let mut end = Vec::new();
        self.writer.clone().finish(&mut end);
        self.send(end).await?;
        self.sender.finish();
        Ok(())
    }

    /// Ends the body with an error, so that the message is not taken for a
    /// complete one.
    pub async fn abort(self, error: BodyError) {
        self.sender.abort(error).await;
    }
}
