//! Uploads in segments with byte range patches
//! (draft-ietf-httpapi-patch-byterange-05 §6): `Client::upload_in_segments`.

use std::io::{self, SeekFrom};
use std::pin::pin;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt};
use whitetext_core::byterange_patch::{Format, SegmentedUpload, UploadFailure, UploadRequest};
use whitetext_core::{Request, RequestHead, Response};

use super::Client;
use super::retry::{is_interruption, retry_after};
use crate::body::{Body, BodySender};
use crate::error::{Error, ErrorKind};

/// How [`Client::upload_in_segments`] uploads.
#[derive(Clone, Debug)]
pub struct SegmentOptions {
    segment: u64,
    max_retries: u32,
    retry_delay: Duration,
    unique: bool,
    resume: bool,
}

impl Default for SegmentOptions {
    fn default() -> Self {
        Self {
            segment: 8 * 1024 * 1024,
            max_retries: 5,
            retry_delay: Duration::from_secs(1),
            unique: false,
            resume: false,
        }
    }
}

impl SegmentOptions {
    /// The defaults: a new document, in segments of 8 MiB, with five retries
    /// one second apart.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the most bytes of the document that a request carries, at least
    /// one. A segment is held in memory.
    pub fn segment(mut self, length: usize) -> Self {
        self.segment = length.max(1) as u64;
        self
    }

    /// Sets how many requests in a row may fail before the upload is given
    /// up. Requests that get the server further start the count again.
    pub fn max_retries(mut self, max: u32) -> Self {
        self.max_retries = max;
        self
    }

    /// Sets the wait after a failed request, multiplied by how many failed
    /// in a row. `Retry-After` in seconds wins, up to a minute.
    pub fn retry_delay(mut self, delay: Duration) -> Self {
        self.retry_delay = delay;
        self
    }

    /// Says that nobody else makes a document at the URI, because a part of
    /// it is random, as the draft asks for (§6). Without this, an upload
    /// whose first request is interrupted cannot tell the document that it
    /// finds then from one that was there before, and fails with
    /// [`UploadFailure::Exists`] rather than append to it. Off by default.
    pub fn unique(mut self, unique: bool) -> Self {
        self.unique = unique;
        self
    }

    /// Goes on with an upload of the same document that ended before, by an
    /// error or with the process. If there is something at the URI that is
    /// not longer than the document, it is taken for its start, or for the
    /// whole if it is as long. Do not use this with a server that gives the
    /// document its whole length at once.
    pub fn resume(mut self, resume: bool) -> Self {
        self.resume = resume;
        self
    }
}

/// Reads the next `length` bytes of the document into `out`.
async fn read<D: AsyncRead + Unpin>(
    document: &mut D,
    length: u64,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let read = document.take(length).read_to_end(out).await?;
    if read as u64 == length {
        Ok(())
    } else {
        // The document got shorter.
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

/// Sends the first `length` bytes of the document.
async fn feed<D: AsyncRead + Unpin>(
    document: &mut D,
    length: u64,
    mut body: BodySender,
) -> io::Result<()> {
    let mut left = length;
    while left > 0 {
        let mut data = Vec::new();
        let piece = left.min(64 * 1024);
        read(document, piece, &mut data).await?;
        left -= piece;
        if body.send_data(data).await.is_err() {
            // The request ended, which says why.
            return Ok(());
        }
    }
    body.finish();
    Ok(())
}

impl Client {
    /// Uploads `document`, such as a [`tokio::fs::File`] or a
    /// [`Cursor`](io::Cursor), from its start, as a new one at the URI of
    /// `head`, with one `PATCH` request per segment
    /// (draft-ietf-httpapi-patch-byterange-05 §6), and returns the answer to
    /// the last request. The method of `head` and its preconditions are
    /// replaced.
    ///
    /// After an interruption (no final response) and the answers 408, 409,
    /// 425, 429, 500, 502, 503 and 504, the client asks with `HEAD` how much
    /// the server has, and goes on from there, if the first request succeeded
    /// or the URI is [`unique`](SegmentOptions::unique); after a 413 (Content
    /// Too Large), it sends smaller segments. A server that does not take a
    /// byte range patch for a new document (404, 405, 415 or 501) gets a `PUT`
    /// of the whole one, once. It can be used for any server, therefore, but
    /// only one that keeps what it got of an interrupted request, as the
    /// client prefers with `transaction=persist`, makes the upload go on in
    /// the middle of a segment.
    ///
    /// Any other answer is returned as it is, so check whether the status is
    /// a success: 412 (Precondition Failed) says that there is a document
    /// already, which is not changed, and redirects are not followed. After
    /// more failures in a row than
    /// [`max_retries`](SegmentOptions::max_retries), the last answer or error
    /// is returned. The error is [`ErrorKind::SegmentedUpload`] when the
    /// client cannot tell how to go on, or somebody else changed the
    /// document, and [`ErrorKind::Io`] when the
    /// document cannot be read. What was uploaded stays on the server, also
    /// when the returned future is dropped:
    /// [`resume`](SegmentOptions::resume) goes on with it.
    ///
    /// Each request is sent with the client's authenticator, if any. It
    /// cannot answer a challenge to the `PUT` of a document that is longer
    /// than a segment.
    pub async fn upload_in_segments<D: AsyncRead + AsyncSeek + Unpin + Send>(
        &self,
        mut head: RequestHead,
        document: &mut D,
        options: &SegmentOptions,
    ) -> Result<Response<Body>, Error> {
        self.protect(&mut head)?;
        let total = document.seek(SeekFrom::End(0)).await?;
        let mut upload = if options.resume {
            SegmentedUpload::resume(total, options.segment)
        } else {
            SegmentedUpload::new(total, options.segment).unique(options.unique)
        };
        let mut formats = vec![Format::Message, Format::Binary];
        if let Ok(boundary) = crate::multipart::random_boundary() {
            formats.push(Format::Multipart(boundary));
        }
        upload = upload.formats(formats);
        let mut last = Err(Error::new(ErrorKind::SegmentedUpload(
            UploadFailure::NoLength,
        )));
        while let Some(request) = upload.request(&head).map_err(ErrorKind::ByterangePatch)? {
            let stalled = upload.stalled();
            let mut delay = None;
            document.seek(SeekFrom::Start(request.range.start)).await?;
            last = if request.range.end - request.range.start > options.segment {
                // Only the `PUT` has more.
                self.send_streamed(request, document).await?
            } else {
                let mut content = request.before;
                let length = request.range.end - request.range.start;
                read(document, length, &mut content).await?;
                content.extend(request.after);
                let request = Request::new(request.head, content.into());
                self.authenticated(request, None).await
            };
            match &last {
                Ok(response) => {
                    delay = retry_after(&response.head);
                    upload.on_response(&response.head);
                }
                Err(error) if is_interruption(error) => upload.on_interruption(),
                Err(_) => return last,
            }
            if upload.stalled() > stalled {
                if upload.stalled() > options.max_retries {
                    return last;
                }
                let retries = upload.stalled();
                let delay = delay.unwrap_or_else(|| options.retry_delay.saturating_mul(retries));
                tokio::time::sleep(delay).await;
            }
        }
        match upload.outcome() {
            // The answer or error says it.
            None | Some(Ok(()) | Err(UploadFailure::Refused(_) | UploadFailure::Interrupted)) => {
                last
            }
            Some(Err(failure)) => Err(ErrorKind::SegmentedUpload(failure).into()),
        }
    }

    /// Sends the document while it is read; the outer error is one of
    /// reading it.
    async fn send_streamed<D: AsyncRead + Unpin + Send>(
        &self,
        request: UploadRequest,
        document: &mut D,
    ) -> io::Result<Result<Response<Body>, Error>> {
        let length = request.content_length();
        let (sender, body) = Body::channel(2);
        let request = Request::new(request.head, body.with_length(length));
        let mut sent = pin!(self.authenticated(request, None));
        let mut feeding = pin!(feed(document, length, sender));
        tokio::select! {
            response = &mut sent => return Ok(response),
            fed = &mut feeding => fed?,
        }
        Ok(sent.await)
    }
}
