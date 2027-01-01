//! An upload in segments from the client (§6).

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use super::{Format, Target, WriteError, Writer};
use crate::etag::EntityTag;
use crate::patch::AcceptPatch;
use crate::{HeaderMap, HeaderName, HeaderValue, Method, RequestHead, ResponseHead, StatusCode};

/// An upload in segments (§6): the requests that make a new document of
/// known length, and how it goes on when one is interrupted.
///
/// The first `PATCH` makes the document (`If-None-Match: *`), and others
/// append to it. All prefer `transaction=persist`, so that a server can keep
/// what it got of an interrupted one; `HEAD` tells how much that is. A
/// server that does not make documents with byte range patches gets a `PUT`
/// of the whole document instead.
///
/// If the answer to the first request is lost, a document that `HEAD` finds
/// can be the one that it made, or another's that was there before. Only
/// with [`unique`](Self::unique) does the upload go on then, and with
/// [`resume`](Self::resume). Later on, the upload fails when what the server
/// confirmed is not there anymore, and uses the entity tags that it gives;
/// one that gives none cannot say that somebody else writes there too.
///
/// Send the [`request`](Self::request), pass on what comes back with
/// [`on_response`](Self::on_response) or
/// [`on_interruption`](Self::on_interruption), and start again, until
/// [`outcome`](Self::outcome) says that the upload ended. The caller limits
/// how often it goes on without progress ([`stalled`](Self::stalled)), and
/// waits meanwhile.
///
/// ```
/// use whitetext_core::byterange_patch::SegmentedUpload;
/// use whitetext_core::{Method, RequestHead, ResponseHead, StatusCode, Uri};
///
/// let document = b"0123456789";
/// let uri = Uri::from_bytes(b"http://example.com/document")?;
/// let head = RequestHead::from_uri(Method::PATCH, uri);
/// let mut upload = SegmentedUpload::new(10, 8).unique(true);
/// let first = upload.request(&head)?.unwrap();
/// assert_eq!(first.head.method, Method::PATCH);
/// assert_eq!(first.before, b"Content-Range: bytes 0-7/10\r\nContent-Length: 8\r\n\r\n");
/// assert_eq!(first.range, 0..8);
///
/// // The connection breaks. How far did it get?
/// upload.on_interruption();
/// assert_eq!(upload.request(&head)?.unwrap().head.method, Method::HEAD);
/// let mut response = ResponseHead::new(StatusCode::OK);
/// response.headers.insert("content-length".parse()?, 5u64.into());
/// upload.on_response(&response);
/// assert_eq!(upload.request(&head)?.unwrap().range, 5..10);
///
/// upload.on_response(&ResponseHead::new(StatusCode::NO_CONTENT));
/// assert_eq!(upload.outcome(), Some(Ok(())));
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct SegmentedUpload {
    total: u64,
    segment: u64,
    /// The formats that the server did not refuse, the best first.
    formats: Vec<Format>,
    step: Step,
    /// How much the server has, as far as the client knows.
    offset: u64,
    /// The most that it ever had.
    furthest: u64,
    /// Up to where data was sent, which the server cannot be beyond.
    sent: u64,
    /// Whether the document exists and is that of this upload.
    created: bool,
    /// Whether a request may have changed the document, or still may,
    /// without having said so.
    unclear: bool,
    /// Whether this upload sent any of the data.
    tried: bool,
    /// Whether nobody else makes a document at the URI.
    unique: bool,
    /// The length and entity tag that the last success gave.
    confirmed: Option<(u64, Option<EntityTag>)>,
    /// The entity tag of what the server has.
    tag: Option<EntityTag>,
    stalled: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// `PATCH` with the next segment.
    Segment,
    /// `PATCH` with the length, when all the data is there.
    End,
    /// `HEAD`.
    Look,
    /// `PUT`.
    Whole,
    Ended(Result<(), UploadFailure>),
}

/// Why an upload in segments cannot go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UploadFailure {
    /// The document is not what this upload made of it: it is longer than what
    /// was sent, its entity tag changed, or it has less than the server
    /// confirmed and the URI is not [`unique`](SegmentedUpload::unique).
    /// Servers that allocate the whole length at once also cause this, because
    /// `HEAD` does not tell then how much they got.
    Changed,
    /// There is a document, but the first request had no clear answer, so
    /// that it could be another one. See [`SegmentedUpload::unique`].
    Exists,
    /// The server answered with this status, which is not a success and does
    /// not let the upload go on: 412 (Precondition Failed), for example, if
    /// the document exists already.
    Refused(StatusCode),
    /// `HEAD` did not tell the length of the document.
    NoLength,
    /// The `PUT` of the whole document was interrupted.
    Interrupted,
}

impl fmt::Display for UploadFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Changed => "the document is not the one that was uploaded",
            Self::Exists => "there is a document that may not be of this upload",
            Self::Refused(status) => {
                return write!(f, "the server refused the upload: {status}");
            }
            Self::NoLength => "the server does not tell the length of the document",
            Self::Interrupted => "the upload was interrupted and cannot go on",
        })
    }
}

impl core::error::Error for UploadFailure {}

/// A request of an upload in segments. Its content is `before`, the bytes
/// `range` of the document, and `after`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadRequest {
    /// The request without its content, whose length is to be added.
    pub head: RequestHead,
    /// What the content starts with.
    pub before: Vec<u8>,
    /// Which bytes of the document follow.
    pub range: Range<u64>,
    /// What the content ends with.
    pub after: Vec<u8>,
}

impl UploadRequest {
    /// The length of the content.
    pub fn content_length(&self) -> u64 {
        let around = self.before.len() as u64 + self.after.len() as u64;
        around.saturating_add(self.range.end.saturating_sub(self.range.start))
    }
}

/// Fields about the document, which a patch carries in the part.
const OF_THE_DOCUMENT: [HeaderName; 3] = [
    HeaderName::CONTENT_TYPE,
    HeaderName::CONTENT_ENCODING,
    HeaderName::CONTENT_LANGUAGE,
];

/// Fields that the upload sets, or that would keep it from going on.
const REPLACED: [HeaderName; 9] = [
    HeaderName::CONTENT_LENGTH,
    HeaderName::CONTENT_RANGE,
    HeaderName::CONTENT_OFFSET,
    HeaderName::IF_MATCH,
    HeaderName::IF_NONE_MATCH,
    HeaderName::IF_MODIFIED_SINCE,
    HeaderName::IF_UNMODIFIED_SINCE,
    HeaderName::IF_RANGE,
    HeaderName::RANGE,
];

/// Whether a request can go on or be repeated after this answer.
fn is_temporary(status: StatusCode) -> bool {
    matches!(status.as_u16(), 408 | 425 | 429 | 500 | 502..=504)
}

impl SegmentedUpload {
    /// An upload of `total` bytes, of which a request carries at most
    /// `segment` (at least 1), in the format `message/byterange`.
    pub fn new(total: u64, segment: u64) -> Self {
        Self {
            total,
            segment: segment.max(1),
            formats: vec![Format::Message],
            step: if total == 0 { Step::End } else { Step::Segment },
            offset: 0,
            furthest: 0,
            sent: 0,
            created: false,
            unclear: false,
            tried: false,
            unique: false,
            confirmed: None,
            tag: None,
            stalled: 0,
        }
    }

    /// Goes on with an upload that an earlier [`SegmentedUpload`] began:
    /// starts with `HEAD`. A document that is there already, and not longer
    /// than `total`, is taken for the start of this one, and one of that
    /// length for all of it.
    pub fn resume(total: u64, segment: u64) -> Self {
        Self {
            step: Step::Look,
            sent: total,
            unclear: true,
            unique: true,
            ..Self::new(total, segment)
        }
    }

    /// Says whether nobody else makes a document at the URI, because a part
    /// of it is random, as §6 asks for. Then a document that is there after
    /// an interruption is taken for the one that the first request made;
    /// otherwise the upload fails with [`UploadFailure::Exists`], since what
    /// it appends could go to a document of somebody else. One that has less
    /// than the server confirmed is not another one then, either.
    pub fn unique(mut self, unique: bool) -> Self {
        self.unique = unique;
        self
    }

    /// Sets the formats that the client can use, the preferred one first:
    /// when the server answers 415 (Unsupported Media Type), the next one
    /// that its `Accept-Patch` has is tried. The data is not searched for
    /// the boundary of [`Format::Multipart`]. An empty list changes nothing.
    pub fn formats(mut self, formats: Vec<Format>) -> Self {
        if !formats.is_empty() {
            self.formats = formats;
        }
        self
    }

    /// The next request. `upload` is the head that it starts from, whose
    /// URI is that of the document; `Content-Type`, `Content-Encoding` and
    /// `Content-Language` are those of the document. The method and the
    /// preconditions are replaced.
    ///
    /// `None` after the upload ended.
    pub fn request(&self, upload: &RequestHead) -> Result<Option<UploadRequest>, WriteError> {
        let mut head = upload.clone();
        let headers = &mut head.headers;
        for name in REPLACED {
            headers.remove(name);
        }
        let mut request = UploadRequest {
            head: upload.clone(),
            before: Vec::new(),
            range: 0..0,
            after: Vec::new(),
        };
        match self.step {
            Step::Ended(_) => return Ok(None),
            Step::Whole => {
                head.method = Method::PUT;
                headers.insert(HeaderName::IF_NONE_MATCH, HeaderValue::from_static("*"));
                request.range = 0..self.total;
            }
            Step::Look => {
                head.method = Method::HEAD;
                for name in OF_THE_DOCUMENT {
                    headers.remove(name);
                }
                // The length has to be that of the document as it is now.
                let fresh = HeaderValue::from_static("no-cache, no-store");
                headers.insert(HeaderName::CACHE_CONTROL, fresh);
                let identity = HeaderValue::from_static("identity");
                headers.insert(HeaderName::ACCEPT_ENCODING, identity);
            }
            Step::Segment | Step::End => {
                head.method = Method::PATCH;
                let target = if self.step == Step::End {
                    Target::Length(self.total)
                } else {
                    request.range = self.offset..self.end();
                    Target::Range {
                        range: request.range.clone(),
                        complete: Some(self.total),
                    }
                };
                let mut part = HeaderMap::new();
                for name in OF_THE_DOCUMENT {
                    for value in headers.remove(&name) {
                        part.append(name.clone(), value);
                    }
                }
                let format = self.format();
                headers.insert(HeaderName::CONTENT_TYPE, format.content_type());
                // The first of two preferences counts (RFC 7240 §2).
                let others = headers.remove(HeaderName::PREFER);
                let persist = HeaderValue::from_static("transaction=persist");
                headers.append(HeaderName::PREFER, persist);
                for other in others {
                    headers.append(HeaderName::PREFER, other);
                }
                if !self.created {
                    headers.insert(HeaderName::IF_NONE_MATCH, HeaderValue::from_static("*"));
                } else if let Some(tag) = &self.tag {
                    headers.insert(HeaderName::IF_MATCH, tag.to_header_value());
                }
                let mut writer = Writer::new(format);
                writer.part(&part, &target, &mut request.before)?;
                writer.skip(request.range.end - request.range.start)?;
                writer.finish(&mut request.after)?;
            }
        }
        request.head = head;
        Ok(Some(request))
    }

    fn format(&self) -> Format {
        self.formats.first().cloned().unwrap_or(Format::Message)
    }

    /// The end of the next segment.
    fn end(&self) -> u64 {
        self.offset.saturating_add(self.segment).min(self.total)
    }

    /// Notes that the server has `offset` bytes, and what to do next.
    fn advance(&mut self, offset: u64, head: &ResponseHead) {
        self.offset = offset;
        self.sent = self.sent.max(offset);
        self.created = true;
        if offset > self.furthest {
            self.furthest = offset;
            self.stalled = 0;
        }
        self.tag = strong_tag(head);
        self.step = Step::Segment;
    }

    /// Asks the server what it has.
    fn look(&mut self) {
        self.stalled = self.stalled.saturating_add(1);
        self.unclear = true;
        self.step = Step::Look;
    }

    /// Takes the response to the last [`request`](Self::request). Interim
    /// ones (1xx) change nothing.
    pub fn on_response(&mut self, head: &ResponseHead) {
        if head.status.is_informational() {
            return;
        }
        match self.step {
            Step::Segment | Step::End => self.on_patched(head),
            Step::Look => self.on_length(head),
            Step::Whole if head.status.is_success() => self.step = Step::Ended(Ok(())),
            Step::Whole => self.refused(head.status),
            Step::Ended(_) => {}
        }
    }

    fn fail(&mut self, failure: UploadFailure) {
        self.step = Step::Ended(Err(failure));
    }

    fn refused(&mut self, status: StatusCode) {
        self.fail(UploadFailure::Refused(status));
    }

    fn on_patched(&mut self, head: &ResponseHead) {
        let status = head.status;
        let segment = self.step == Step::Segment;
        if segment {
            self.sent = self.sent.max(self.end());
            self.tried = true;
        }
        if status.is_success() {
            if segment && self.end() < self.total {
                self.advance(self.end(), head);
                self.unclear = false;
                self.confirmed = Some((self.offset, self.tag.clone()));
            } else {
                self.offset = self.total;
                self.step = Step::Ended(Ok(()));
            }
            return;
        }
        let first = !self.created;
        match status.as_u16() {
            _ if is_temporary(status) => self.look(),
            // Another request, one of this upload maybe, came before.
            409 => self.look(),
            // One of this upload that seemed lost, or somebody else.
            412 if self.unclear => self.look(),
            412 if !first => self.fail(UploadFailure::Changed),
            413 if segment && self.end() - self.offset > 1 => {
                self.segment = (self.end() - self.offset) / 2;
                // Some of it may have been stored.
                self.unclear = true;
            }
            415 if first => {
                let accepted = AcceptPatch::from_headers(&head.headers);
                self.formats.remove(0);
                self.formats.retain(|format| {
                    let essence = format.essence().as_bytes();
                    matches!(&accepted, Ok(Some(accepted)) if accepted.accepts(essence))
                });
                if self.formats.is_empty() {
                    self.step = Step::Whole;
                }
            }
            404 | 405 | 501 if first => self.step = Step::Whole,
            _ => self.refused(status),
        }
    }

    fn on_length(&mut self, head: &ResponseHead) {
        let status = head.status;
        if status == StatusCode::NOT_FOUND || status == StatusCode::GONE {
            self.offset = 0;
            self.created = false;
            self.confirmed = None;
            self.step = if self.total == 0 {
                Step::End
            } else {
                Step::Segment
            };
            return;
        }
        if is_temporary(status) {
            return self.look();
        }
        let mut lengths = head.headers.get_all(HeaderName::CONTENT_LENGTH);
        let length = match (lengths.next(), lengths.next()) {
            (Some(length), None) if status == StatusCode::OK => decimal(length.as_bytes()),
            _ => None,
        };
        let Some(length) = length else {
            return self.fail(UploadFailure::NoLength);
        };
        if !self.created && !self.unique {
            return self.fail(UploadFailure::Exists);
        }
        if length > self.sent || self.is_replaced(length, head) {
            return self.fail(UploadFailure::Changed);
        }
        if matches!(self.confirmed, Some((confirmed, _)) if length < confirmed) {
            // What is there from now on is uploaded again.
            self.confirmed = None;
        }
        if length == self.total && self.tried {
            // The answer was lost. The last segment is sent again, since a
            // server may give the document its length before the data.
            self.advance(self.offset, head);
        } else {
            self.advance(length, head);
        }
        if self.offset == self.total {
            self.step = Step::End;
        }
    }

    /// Whether a document of this `length` does not have what the server
    /// confirmed, so that somebody else made it. If it is only shorter, and
    /// there is nobody else, the server lost something, and gets it again.
    fn is_replaced(&self, length: u64, head: &ResponseHead) -> bool {
        let Some((confirmed, tag)) = &self.confirmed else {
            return false;
        };
        if length != *confirmed {
            return length < *confirmed && !self.unique;
        }
        matches!((tag, strong_tag(head)), (Some(tag), Some(now)) if *tag != now)
    }

    /// Notes that no final response came to the last
    /// [`request`](Self::request).
    pub fn on_interruption(&mut self) {
        match self.step {
            Step::Segment => {
                self.sent = self.sent.max(self.end());
                self.tried = true;
                self.look();
            }
            Step::End | Step::Look => self.look(),
            Step::Whole => self.fail(UploadFailure::Interrupted),
            Step::Ended(_) => {}
        }
    }

    /// Whether the upload ended, and how. `Ok` means that the server
    /// answered the last request with a success.
    pub fn outcome(&self) -> Option<Result<(), UploadFailure>> {
        match self.step {
            Step::Ended(outcome) => Some(outcome),
            _ => None,
        }
    }

    /// How many bytes of the document the server has, as far as is known.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// The most bytes of the document that a request carries: less than
    /// what [`new`](Self::new) was given after a 413 (Content Too Large).
    pub fn segment(&self) -> u64 {
        self.segment
    }

    /// How many requests failed since the server last got further. Give up
    /// when there are too many.
    pub fn stalled(&self) -> u32 {
        self.stalled
    }
}

/// The entity tag, unless it is weak, which never matches in `If-Match`.
fn strong_tag(head: &ResponseHead) -> Option<EntityTag> {
    let mut tags = head.headers.get_all(HeaderName::ETAG);
    let tag = match (tags.next(), tags.next()) {
        (Some(tag), None) => EntityTag::parse(tag.as_bytes()).ok()?,
        _ => return None,
    };
    (!tag.is_weak()).then_some(tag)
}

/// A `Content-Length` value.
fn decimal(value: &[u8]) -> Option<u64> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    core::str::from_utf8(value).ok()?.parse().ok()
}
