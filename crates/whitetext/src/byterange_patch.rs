//! Byte range patches (draft-ietf-httpapi-patch-byterange-05), and `PATCH`
//! requests that carry them.
//!
//! This module holds everything of `whitetext_core::byterange_patch`, the
//! formats and rules without I/O, and adds, for a client:
//!
//! - [`request`], which makes a request with a patch in memory;
//! - [`channel`], a body whose parts are sent through a [`PatchSender`] as
//!   their data becomes known, such as that of a live recording.
//!
//! And for a server:
//!
//! - [`Reader`], which gives the parts of a request as they arrive;
//! - [`apply`], which writes them to a [`Store`], such as a file;
//! - [`read`], which reads a whole patch into memory;
//! - [`PatchError::response`], with which a server refuses a request.
//!
//! With the `webdav` feature, `webdav::FileSystem::with_byterange_patch`
//! serves all of this for the files of a directory.
//!
//! ```
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use whitetext::byterange_patch::{self, ApplyLimits, Format, Patch, PatchPart, Reader};
//! use whitetext::{Body, Method, Request, RequestHead, Response, ResponseHead, StatusCode, Uri};
//!
//! /// Answers a `PATCH` request for `document`.
//! async fn change(document: &mut Vec<u8>, request: Request<Body>) -> Response<Body> {
//!     let limits = ApplyLimits { max_length: 1 << 20, ..ApplyLimits::default() };
//!     // A patch that fails later on must not leave its first parts behind.
//!     let mut changed = document.clone();
//!     let applied = match Reader::new(&request.head.headers, request.body) {
//!         Ok(mut reader) => byterange_patch::apply(&mut reader, &mut changed, limits).await,
//!         Err(error) => Err(error),
//!     };
//!     match applied {
//!         Ok(_) => *document = changed,
//!         Err(error) => return error.response(),
//!     }
//!     Response::new(ResponseHead::new(StatusCode::NO_CONTENT), Body::empty())
//! }
//!
//! let mut document = b"0123456789".to_vec();
//! let uri = Uri::from_bytes(b"http://example.com/document")?;
//! let patch = Patch::from(vec![PatchPart::write(2, "wxyz", None)]);
//! let head = RequestHead::from_uri(Method::PATCH, uri);
//! let request = byterange_patch::request(head, &patch, Format::Message)?;
//! let response = change(&mut document, request).await;
//! assert_eq!(response.status(), StatusCode::NO_CONTENT);
//! assert_eq!(document, b"01wxyz6789");
//! # Ok(())
//! # }
//! # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(run()).unwrap();
//! ```

#[doc(inline)]
pub use whitetext_core::byterange_patch::*;

use std::fmt;
use std::io::{self, SeekFrom};

use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Request, RequestHead, Response, ResponseHead, StatusCode,
};

use crate::body::{Body, BodySender};
use crate::error::{Error as BodyError, ErrorKind};

/// Why a request could not be read as a byte range patch, or the patch not
/// be applied.
#[derive(Debug)]
#[non_exhaustive]
pub enum PatchError {
    /// `Content-Type` is absent, invalid or not that of a [`Format`].
    /// Nothing of the body was read.
    MediaType,
    /// `Content-Encoding` names a coding, so the content must be decoded
    /// first (RFC 9110 §8.4). Nothing of the body was read.
    ContentEncoding,
    /// The body failed, or is larger than the limit
    /// ([`ErrorKind::BodyTooLarge`]).
    Body(BodyError),
    /// The content is not a valid patch.
    Patch(Error),
    /// The patch does not apply to the document.
    Apply(ApplyError),
    /// The [`Store`] failed.
    Store(io::Error),
}

impl PatchError {
    /// The status with which a server answers the request: 415
    /// (Unsupported Media Type) for the wrong media type or a content
    /// coding, 413 (Content Too Large) or 400 (Bad Request) for the body,
    /// [`Error::status`] or [`ApplyError::status`], and 500 (Internal
    /// Server Error) if the store failed.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::MediaType | Self::ContentEncoding => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::Body(error) if matches!(error.kind(), ErrorKind::BodyTooLarge) => {
                StatusCode::CONTENT_TOO_LARGE
            }
            Self::Body(_) => StatusCode::BAD_REQUEST,
            Self::Patch(error) => error.status(),
            Self::Apply(error) => error.status(),
            Self::Store(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// An empty response with [`status`](Self::status). A 415 tells what
    /// the server takes in `Accept-Patch` (§5) or `Accept-Encoding`.
    pub fn response(&self) -> Response<Body> {
        let mut head = ResponseHead::new(self.status());
        match self {
            Self::MediaType => {
                let formats = HeaderValue::from_static(ACCEPT_PATCH);
                head.headers.append(HeaderName::ACCEPT_PATCH, formats);
            }
            Self::ContentEncoding => {
                let identity = HeaderValue::from_static("identity");
                head.headers.append(HeaderName::ACCEPT_ENCODING, identity);
            }
            _ => {}
        }
        Response::new(head, Body::empty())
    }

    /// Whether the upload was interrupted: the body failed, or has not the
    /// length that it says. What was applied until then is good, and a
    /// server can keep it (§2.6), as the preference `transaction=persist`
    /// asks for (§4).
    pub fn is_interruption(&self) -> bool {
        match self {
            Self::Body(error) => !matches!(error.kind(), ErrorKind::BodyTooLarge),
            Self::Patch(error) => error.is_interruption(),
            _ => false,
        }
    }
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MediaType => f.write_str("the content is not a byte range patch"),
            Self::ContentEncoding => f.write_str("the content has a content coding"),
            Self::Body(error) => error.fmt(f),
            Self::Patch(error) => error.fmt(f),
            Self::Apply(error) => error.fmt(f),
            Self::Store(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for PatchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::MediaType | Self::ContentEncoding => None,
            Self::Body(error) => Some(error),
            Self::Patch(error) => Some(error),
            Self::Apply(error) => Some(error),
            Self::Store(error) => Some(error),
        }
    }
}

impl From<Error> for PatchError {
    fn from(error: Error) -> Self {
        Self::Patch(error)
    }
}

impl From<ApplyError> for PatchError {
    fn from(error: ApplyError) -> Self {
        Self::Apply(error)
    }
}

/// The format of the content of a request with these header fields.
fn format_of(headers: &HeaderMap) -> Result<Format, PatchError> {
    let format = crate::multipart::content_type(headers)
        .ok()
        .and_then(|media_type| Format::from_media_type(&media_type))
        .ok_or(PatchError::MediaType)?;
    if crate::coding::is_encoded(headers) {
        return Err(PatchError::ContentEncoding);
    }
    Ok(format)
}

/// A request with `patch` as its content, in `format`; `head` normally has
/// the method `PATCH`. Its `Content-Type` becomes that of the format.
///
/// [`Format::Message`] takes only one part. For [`Format::Multipart`], take
/// a [`random_boundary`](crate::multipart::random_boundary).
pub fn request(
    mut head: RequestHead,
    patch: &Patch,
    format: Format,
) -> Result<Request<Body>, WriteError> {
    let content_type = format.content_type();
    let content = patch.encode(format)?;
    head.headers.insert(HeaderName::CONTENT_TYPE, content_type);
    Ok(Request::new(head, Body::full(content)))
}

/// Reads the content of a request with these header fields, of at most
/// `limit` bytes, as a whole patch, with the default [`Limits`]. Up to
/// three times `limit` is in memory meanwhile.
pub async fn read(headers: &HeaderMap, body: Body, limit: usize) -> Result<Patch, PatchError> {
    let format = format_of(headers)?;
    if body.length().is_some_and(|len| len > limit as u64) {
        return Err(PatchError::Body(ErrorKind::BodyTooLarge.into()));
    }
    let content = body.collect_limited(limit).await;
    let content = content.map_err(PatchError::Body)?;
    Ok(Patch::parse(&format, &content, Limits::default())?)
}

/// Reads the parts of a patch one after the other, as they arrive.
///
/// The patch may be of any size, as only what was received and not yet read
/// is held in memory. The methods that wait are cancel safe: nothing is lost
/// if their future is dropped, and the next call goes on where it stopped.
#[derive(Debug)]
pub struct Reader {
    body: Body,
    parser: Parser,
    /// Whether the body ended.
    done: bool,
    /// Whether the body failed, which it reports only once.
    failed: bool,
    /// Whether data of a part is next.
    in_part: bool,
}

impl Reader {
    /// Reads `body`, of a request with `headers`, with the default
    /// [`Limits`]. Fails if there is not one `Content-Type`, of a
    /// [`Format`], or if there is a content coding.
    pub fn new(headers: &HeaderMap, body: Body) -> Result<Self, PatchError> {
        Self::with_limits(headers, body, Limits::default())
    }

    /// [`new`](Self::new), with other limits.
    pub fn with_limits(
        headers: &HeaderMap,
        body: Body,
        limits: Limits,
    ) -> Result<Self, PatchError> {
        Ok(Self {
            parser: Parser::new(&format_of(headers)?, limits),
            body,
            done: false,
            failed: false,
            in_part: false,
        })
    }

    async fn event(&mut self) -> Result<Option<Event>, PatchError> {
        loop {
            if self.failed {
                return Err(PatchError::Body(ErrorKind::BodyIncomplete.into()));
            }
            if let Some(event) = self.parser.next()? {
                return Ok(Some(event));
            }
            if self.done {
                return Ok(None);
            }
            match self.body.data().await {
                Some(Ok(data)) => self.parser.push(&data),
                Some(Err(error)) => {
                    self.failed = true;
                    return Err(PatchError::Body(error));
                }
                None => {
                    self.done = true;
                    self.parser.finish();
                }
            }
        }
    }

    /// The next part, once its header section arrived, or `None` after the
    /// last one, when the patch was complete and valid. What was not read of
    /// the part before is skipped. After an error, every call fails.
    pub async fn next_part(&mut self) -> Result<Option<PartReader<'_>>, PatchError> {
        while let Some(event) = self.event().await? {
            if let Event::Part(part) = event {
                self.in_part = true;
                return Ok(Some(PartReader { part, reader: self }));
            }
        }
        Ok(None)
    }

    async fn data(&mut self) -> Result<Option<Vec<u8>>, PatchError> {
        if self.in_part {
            if let Some(Event::Data(data)) = self.event().await? {
                return Ok(Some(data));
            }
            self.in_part = false;
        }
        Ok(None)
    }
}

/// A part of a patch that a [`Reader`] reads.
#[derive(Debug)]
pub struct PartReader<'a> {
    part: Part,
    reader: &'a mut Reader,
}

impl PartReader<'_> {
    /// The header fields.
    pub fn headers(&self) -> &HeaderMap {
        &self.part.headers
    }

    /// Where the data goes.
    pub fn target(&self) -> &Target {
        &self.part.target
    }

    /// The next piece of data, or `None` at the end of the part, when it had
    /// all the data that its header fields say.
    pub async fn data(&mut self) -> Result<Option<Vec<u8>>, PatchError> {
        self.reader.data().await
    }
}

/// A document that [`apply`] changes in place: bytes in memory, or a file
/// that is open for writing.
pub trait Store: Send {
    /// The length of the document.
    fn length(&mut self) -> impl Future<Output = io::Result<u64>> + Send;

    /// Writes `data`, which is not empty, at `offset`. Bytes between the end
    /// of the document and `offset` become zeros: they must never show what
    /// the storage held before (§8.1).
    fn write(&mut self, offset: u64, data: &[u8]) -> impl Future<Output = io::Result<()>> + Send;

    /// Cuts the document off at `length`, or extends it with zeros.
    fn set_length(&mut self, length: u64) -> impl Future<Output = io::Result<()>> + Send;
}

/// A length or position in memory.
fn in_memory(length: u64) -> io::Result<usize> {
    usize::try_from(length)
        .ok()
        .filter(|length| *length <= isize::MAX as usize)
        .ok_or_else(|| io::ErrorKind::OutOfMemory.into())
}

impl Store for Vec<u8> {
    async fn length(&mut self) -> io::Result<u64> {
        Ok(self.len() as u64)
    }

    async fn write(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let end = in_memory(offset.saturating_add(data.len() as u64))?;
        let start = end - data.len();
        if self.len() < start {
            self.resize(start, 0);
        }
        // Over what is there, then after it.
        let over = data.len().min(self.len() - start);
        self[start..start + over].copy_from_slice(&data[..over]);
        self.extend_from_slice(&data[over..]);
        Ok(())
    }

    async fn set_length(&mut self, length: u64) -> io::Result<()> {
        self.resize(in_memory(length)?, 0);
        Ok(())
    }
}

/// Data is handed to the operating system before
/// [`write`](Store::write) returns, but not synced.
impl Store for tokio::fs::File {
    async fn length(&mut self) -> io::Result<u64> {
        Ok(self.metadata().await?.len())
    }

    async fn write(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        // The file system fills what is skipped with zeros.
        self.seek(SeekFrom::Start(offset)).await?;
        self.write_all(data).await?;
        self.flush().await
    }

    async fn set_length(&mut self, length: u64) -> io::Result<()> {
        self.set_len(length).await
    }
}

/// Applies the rest of a patch to `store`, in place, as its data arrives,
/// and returns what the document is then: [`Resource::is_complete`] says
/// whether an upload in segments ended.
///
/// After an error, the store has the parts and the data that came before
/// it. If the error is an interruption
/// ([`PatchError::is_interruption`]), a server can leave it so for a client
/// that prefers `transaction=persist`. Otherwise apply the patch to a copy
/// of the document that replaces it only at the end, since clients expect
/// all or nothing (§3.1).
///
/// Nothing else may change the document meanwhile.
pub async fn apply<S: Store>(
    reader: &mut Reader,
    store: &mut S,
    limits: ApplyLimits,
) -> Result<Resource, PatchError> {
    let length = store.length().await.map_err(PatchError::Store)?;
    let mut resource = Resource::new(length, limits);
    while let Some(mut part) = reader.next_part().await? {
        if let Step::SetLength(length) = resource.part(part.target())? {
            let set = store.set_length(length).await;
            set.map_err(PatchError::Store)?;
        }
        while let Some(data) = part.data().await? {
            let offset = resource.position();
            resource.write(data.len() as u64)?;
            let written = store.write(offset, &data).await;
            written.map_err(PatchError::Store)?;
        }
    }
    Ok(resource)
}

/// A streamed patch in `format`, and the sender that feeds it. The sender
/// waits while `capacity` pieces are unread.
///
/// The request needs the `Content-Type` of the format
/// ([`Format::content_type`]). The data is not searched for the boundary of
/// [`Format::Multipart`], so take a
/// [`random_boundary`](crate::multipart::random_boundary).
///
/// ```
/// # async fn run() -> Result<(), whitetext::Error> {
/// use whitetext::byterange_patch::{self, ContentOffset, Format, Target};
/// use whitetext::HeaderMap;
///
/// let (mut sender, body) = byterange_patch::channel(Format::Message, 4);
/// tokio::spawn(async move {
///     // The end is not known yet.
///     let start = ContentOffset { offset: 600, complete: None };
///     let target = Target::Offset { start, length: None };
///     sender.part(&HeaderMap::new(), &target).await?;
///     sender.send_data("some").await?;
///     sender.send_data(" audio").await?;
///     sender.finish().await
/// });
/// assert_eq!(body.collect().await?, b"Content-Offset: 600\r\n\r\nsome audio");
/// # Ok(())
/// # }
/// # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(run()).unwrap();
/// ```
pub fn channel(format: Format, capacity: usize) -> (PatchSender, Body) {
    let (sender, body) = Body::channel(capacity);
    let sender = PatchSender {
        writer: Writer::new(format),
        sender,
        sending: false,
    };
    (sender, body)
}

/// Sends the parts of a streamed patch (see [`channel`]).
///
/// The methods fail with [`ErrorKind::ByterangePatch`], sending nothing,
/// for what a [`Writer`] refuses, and with [`ErrorKind::BodyIncomplete`]
/// when the body was dropped.
///
/// Call [`finish`](Self::finish) after the last part: a body whose sender is
/// dropped before ends with [`ErrorKind::BodyIncomplete`], and so does one
/// where the future of a method was dropped before it completed, since the
/// methods are not cancel safe.
#[derive(Debug)]
pub struct PatchSender {
    writer: Writer,
    sender: BodySender,
    /// Whether a piece is being sent, or was not.
    sending: bool,
}

impl PatchSender {
    /// Ends the part before, if any, and starts one, as [`Writer::part`]
    /// does.
    pub async fn part(&mut self, headers: &HeaderMap, target: &Target) -> Result<(), BodyError> {
        let mut out = Vec::new();
        self.writer
            .part(headers, target, &mut out)
            .map_err(ErrorKind::ByterangePatch)?;
        self.send(out).await
    }

    /// Sends a piece of the data of the current part.
    pub async fn send_data(&mut self, data: impl Into<Vec<u8>>) -> Result<(), BodyError> {
        let mut out = Vec::new();
        self.writer
            .data(&data.into(), &mut out)
            .map_err(ErrorKind::ByterangePatch)?;
        self.send(out).await
    }

    async fn send(&mut self, data: Vec<u8>) -> Result<(), BodyError> {
        if std::mem::replace(&mut self.sending, true) {
            return Err(ErrorKind::BodyIncomplete.into());
        }
        self.sender.send_data(data).await?;
        self.sending = false;
        Ok(())
    }

    /// Ends the last part and the body.
    pub async fn finish(mut self) -> Result<(), BodyError> {
        let mut end = Vec::new();
        self.writer
            .clone()
            .finish(&mut end)
            .map_err(ErrorKind::ByterangePatch)?;
        self.send(end).await?;
        self.sender.finish();
        Ok(())
    }

    /// Ends the body with an error, so that the patch is not taken for a
    /// complete one.
    pub async fn abort(self, error: BodyError) {
        self.sender.abort(error).await;
    }
}
