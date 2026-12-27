//! HTTP content codings (RFC 9110 §8.4.1): `gzip`, `deflate`, `br` and
//! `zstd`, each with the feature of its format (`gzip`, `deflate`,
//! `brotli`, `zstd`).
//!
//! The decoders, the encoders and the negotiation, without I/O, are those
//! of `whitetext-compression`. This module applies them to bodies, which
//! are decoded and encoded as they are read, without a task of their own:
//!
//! - [`decode_response`] and [`decode_body`]; the client does this on its
//!   own with `client::Builder::decompress`;
//! - [`encode_request`] and [`encode_body`]; on a server,
//!   `server::Compress` encodes responses and `server::Decompress` decodes
//!   requests.
//!
//! With the feature `compression-dictionary`, `client::Dictionaries` and
//! `server::Dictionaries` add the codings `dcz` and, with `brotli`, `dcb`
//! (RFC 9842), which compress with content that the client already has.
//!
//! ```
//! # #[cfg(feature = "gzip")]
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use whitetext::Body;
//! use whitetext::compression::{self, ContentCoding, DecodeOptions, EncodeOptions};
//!
//! let encoded = compression::encode_body(
//!     Body::from("hello"),
//!     ContentCoding::Gzip,
//!     &EncodeOptions::new(),
//! )?;
//! let options = DecodeOptions::new().max_output(Some(1 << 20));
//! let decoded = compression::decode_body(encoded, &["gzip"], &options)?;
//! assert_eq!(decoded.collect().await?, b"hello");
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::future::poll_fn;
use std::task::Poll;

use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Response};

use crate::body::{Body, Frame};
use crate::error::Error;

#[doc(inline)]
pub use whitetext_compression::*;

/// The most data that one frame of a decoded body has.
const DECODED: usize = 32 * 1024;

/// How much is encoded at a time.
const ENCODED: usize = 32 * 1024;

/// The longest content in memory that is encoded at once, so that the
/// length of the result is known.
const AT_ONCE: usize = 64 * 1024;

/// Decodes `body`, whose content is encoded in `codings`: names in the
/// order in which they were applied, as [`content_codings`] returns them.
/// Fails if the build does not have one of them.
///
/// The new body ends with [`ErrorKind::ContentCoding`] if the content is
/// not valid, is incomplete or exceeds the limit in `options`. Trailers are
/// kept, except `Content-Digest` and `Repr-Digest`, which are digests of
/// the encoded content.
///
/// [`ErrorKind::ContentCoding`]: crate::ErrorKind::ContentCoding
pub fn decode_body<S: AsRef<str>>(
    body: Body,
    codings: &[S],
    options: &DecodeOptions,
) -> Result<Body, UnsupportedCoding> {
    Ok(decode_with(body, Decoder::for_codings(codings, options)?))
}

/// `body`, decoded by `decoder`.
pub(crate) fn decode_with(body: Body, decoder: Decoder) -> Body {
    Body::coded(Coded::new(body, Codec::Decoder(decoder, vec![0; DECODED])))
}

/// Encodes `body` in `coding`. Fails if the build does not have it.
///
/// Content of up to 64 KiB that is in memory is encoded at once, and the
/// new body has a known length. Otherwise the new body encodes what it
/// reads, and whenever `body` has nothing more for now, it is flushed: the
/// recipient can decode all of the content so far. Content that comes in
/// many small pieces gets less small by that, or not at all. Trailers are kept,
/// except `Content-Digest` and `Repr-Digest`, which are digests of the
/// content as it was.
pub fn encode_body(
    body: Body,
    coding: ContentCoding,
    options: &EncodeOptions,
) -> Result<Body, UnsupportedCoding> {
    Ok(encode_with(body, Encoder::new(coding, options)?))
}

/// Encodes `body` in `coding` with `dictionary` (RFC 9842), which the
/// recipient must have, as [`encode_body`] does without. Fails if the build
/// does not have the coding.
#[cfg(feature = "compression-dictionary")]
pub fn encode_body_with_dictionary(
    body: Body,
    coding: dictionary::DictionaryCoding,
    dictionary: &dictionary::PreparedDictionary,
    options: &EncodeOptions,
) -> Result<Body, UnsupportedCoding> {
    let encoder = Encoder::with_dictionary(coding, dictionary, options)?;
    Ok(encode_with(body, encoder))
}

/// `body`, encoded by `encoder`.
fn encode_with(body: Body, mut encoder: Encoder) -> Body {
    if let Some(data) = body.full_data().filter(|data| data.len() <= AT_ONCE) {
        let mut encoded = Vec::with_capacity(data.len() / 2 + 64);
        encoder.encode(data, &mut encoded);
        encoder.finish(&mut encoded);
        let mut out = Body::full(encoded);
        out.inherit(&body);
        return out;
    }
    Body::coded(Coded::new(body, Codec::Encoder(encoder)))
}

/// Decodes the content of the `response` to a `method` request, and removes
/// the fields that are about the encoded content (`Content-Encoding`,
/// `Content-Length`, `Content-Digest`, `Repr-Digest`).
///
/// A response without a content coding, without content, with only a part of
/// it (206) or with a coding that the build does not have is returned as it
/// is, with its `Content-Encoding`.
pub fn decode_response(
    method: &Method,
    response: Response<Body>,
    options: &DecodeOptions,
) -> Response<Body> {
    let Response { mut head, mut body } = response;
    if negotiate::is_decodable(method, &head)
        && let Ok(decoder) = Decoder::for_codings(&content_codings(&head.headers), options)
    {
        body = decode_with(body, decoder);
        negotiate::decoded(&mut head.headers);
    }
    Response::new(head, body)
}

/// Encodes the content of `request` in `coding`, after those that its
/// `Content-Encoding` lists, and removes the fields that no longer hold
/// (`Content-Length`, `Content-Digest`, `Repr-Digest`). Fails if the build
/// does not have the coding. A request without content stays as it is.
///
/// A server that does not decode the coding answers with 415 (Unsupported
/// Media Type), perhaps with an `Accept-Encoding` that lists those it does
/// (RFC 9110 §12.5.3); send encoded content only to servers known to accept
/// it.
pub fn encode_request(
    request: Request<Body>,
    coding: ContentCoding,
    options: &EncodeOptions,
) -> Result<Request<Body>, UnsupportedCoding> {
    if request.body.is_empty() {
        return Ok(request);
    }
    let Request { mut head, body } = request;
    let body = encode_body(body, coding, options)?;
    head.headers.remove(HeaderName::CONTENT_LENGTH);
    remove_digests(&mut head.headers);
    head.headers
        .append(HeaderName::CONTENT_ENCODING, coding.to_header_value());
    Ok(Request::new(head, body))
}

/// Adds an `Accept-Encoding` with every coding to a request whose response
/// is to be decoded. `false` for one whose response is not.
#[cfg_attr(not(feature = "h1"), allow(dead_code))]
pub(crate) fn ask(head: &mut RequestHead) -> bool {
    if head.method == Method::CONNECT
        || head.headers.contains(HeaderName::ACCEPT_ENCODING)
        || head.headers.contains(HeaderName::RANGE)
    {
        return false;
    }
    let Some(value) = supported_codings() else {
        return false;
    };
    head.headers.insert(HeaderName::ACCEPT_ENCODING, value);
    true
}

/// The `Accept-Encoding` with every coding of the build, if it has any.
#[cfg_attr(not(feature = "h1"), allow(dead_code))]
pub(crate) fn supported_codings() -> Option<HeaderValue> {
    let codings: Vec<_> = ContentCoding::supported().collect();
    (!codings.is_empty()).then(|| negotiate::accept_encoding(&codings))
}

/// A body that fails with `error`, since `body` cannot be decoded.
#[cfg(all(feature = "h1", feature = "compression-dictionary"))]
pub(crate) fn failed(body: Body, error: DecodeError) -> Body {
    Body::coded(Coded::new(body, Codec::Failed(error)))
}

/// `body` as it is, whose content `keeper` keeps too.
#[cfg(all(feature = "h1", feature = "compression-dictionary"))]
pub(crate) fn keep(body: Body, keeper: crate::client::Keeper) -> Body {
    let length = body.length();
    let coded = Coded::new(body, Codec::Keeper(Some(Box::new(keeper))));
    Body::coded(coded).with_known_length(length)
}

fn remove_digests(headers: &mut HeaderMap) {
    for name in &negotiate::CODED_DIGESTS {
        headers.remove(name);
    }
}

/// What a [`Coded`] body does with the content.
enum Codec {
    /// Decodes it, into the buffer.
    Decoder(Decoder, Vec<u8>),
    Encoder(Encoder),
    /// Cannot be decoded, which the reader is told.
    #[cfg(all(feature = "h1", feature = "compression-dictionary"))]
    Failed(DecodeError),
    /// Passes it on, and to the keeper until that has no use for it.
    #[cfg(all(feature = "h1", feature = "compression-dictionary"))]
    Keeper(Option<Box<crate::client::Keeper>>),
    /// Nothing: the content ended.
    Ended,
}

/// A body whose content is decoded or encoded as it is read.
pub(crate) struct Coded {
    source: Body,
    codec: Codec,
    /// The data from the source; `input[taken..]` is still to be coded.
    input: Vec<u8>,
    taken: usize,
    /// Whether the decoder has more output without more input.
    more: bool,
    /// Whether the encoder may hold input back.
    unflushed: bool,
    /// Whether other tasks should run before more is encoded.
    worked: bool,
    /// The trailers, which come after the last data.
    trailers: Option<HeaderMap>,
}

impl fmt::Debug for Coded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Coded")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl Coded {
    fn new(source: Body, codec: Codec) -> Self {
        Self {
            source,
            codec,
            input: Vec::new(),
            taken: 0,
            more: false,
            unflushed: false,
            worked: false,
            trailers: None,
        }
    }

    pub(crate) fn source(&self) -> &Body {
        &self.source
    }

    /// The next frame. Dropping the future loses nothing: what it took from
    /// the source is in `self` before it waits again.
    pub(crate) async fn frame(&mut self) -> Option<Result<Frame, Error>> {
        loop {
            let coded = match &self.codec {
                Codec::Ended => return self.trailers.take().map(|t| Ok(Frame::Trailers(t))),
                Codec::Decoder(..) => self.decode().await,
                Codec::Encoder(_) => self.encode().await,
                #[cfg(all(feature = "h1", feature = "compression-dictionary"))]
                Codec::Failed(error) => Err(error.clone().into()),
                #[cfg(all(feature = "h1", feature = "compression-dictionary"))]
                Codec::Keeper(_) => self.keep().await,
            };
            match coded {
                Ok(data) if data.is_empty() => {}
                Ok(data) => return Some(Ok(Frame::Data(data))),
                Err(error) => {
                    // Without its source, a connection knows that the rest
                    // is not wanted.
                    self.codec = Codec::Ended;
                    self.source = Body::empty();
                    self.trailers = None;
                    return Some(Err(error));
                }
            }
        }
    }

    /// Takes the next data from the source into `input`; `false` at its
    /// end.
    async fn fill(&mut self) -> Result<bool, Error> {
        // Boxed, since the source may be a coded body too.
        let frame = Box::pin(self.source.frame()).await;
        self.take(frame)
    }

    fn take(&mut self, frame: Option<Result<Frame, Error>>) -> Result<bool, Error> {
        match frame {
            Some(Ok(Frame::Data(data))) => {
                self.input = data;
                self.taken = 0;
                Ok(true)
            }
            Some(Ok(Frame::Trailers(mut trailers))) => {
                if !self.keeps_content() {
                    remove_digests(&mut trailers);
                }
                self.trailers = Some(trailers);
                Ok(false)
            }
            Some(Err(error)) => Err(error),
            None => Ok(false),
        }
    }

    /// Whether the content stays as it is.
    fn keeps_content(&self) -> bool {
        #[cfg(all(feature = "h1", feature = "compression-dictionary"))]
        return matches!(self.codec, Codec::Keeper(_));
        #[cfg(not(all(feature = "h1", feature = "compression-dictionary")))]
        false
    }

    /// Decodes some of the content, perhaps none of it.
    async fn decode(&mut self) -> Result<Vec<u8>, Error> {
        tokio::task::coop::consume_budget().await;
        if self.taken == self.input.len() && !self.more && !self.fill().await? {
            if let Codec::Decoder(decoder, _) = std::mem::replace(&mut self.codec, Codec::Ended) {
                decoder.finish()?;
            }
            return Ok(Vec::new());
        }
        let Codec::Decoder(decoder, buffer) = &mut self.codec else {
            return Ok(Vec::new());
        };
        let progress = decoder.decode(&self.input[self.taken..], buffer)?;
        self.taken += progress.consumed;
        self.more = progress.status == Status::Continue;
        Ok(buffer[..progress.produced].to_vec())
    }

    /// Passes on the next data once the keeper has it. That takes its time
    /// like decoding does, and leaves off where it was if it is cancelled.
    #[cfg(all(feature = "h1", feature = "compression-dictionary"))]
    async fn keep(&mut self) -> Result<Vec<u8>, Error> {
        if self.input.is_empty() && !self.fill().await? {
            if let Codec::Keeper(Some(keeper)) = std::mem::replace(&mut self.codec, Codec::Ended) {
                keeper.finish();
            }
            return Ok(Vec::new());
        }
        while let Codec::Keeper(Some(keeper)) = &mut self.codec {
            match keeper.push(&self.input[self.taken..]) {
                Some((taken, more)) => {
                    self.taken += taken;
                    if !more {
                        break;
                    }
                }
                None => self.codec = Codec::Keeper(None),
            }
            tokio::task::coop::consume_budget().await;
        }
        self.taken = 0;
        Ok(std::mem::take(&mut self.input))
    }

    /// Encodes some of the content, perhaps without any output yet.
    async fn encode(&mut self) -> Result<Vec<u8>, Error> {
        if std::mem::take(&mut self.worked) {
            tokio::task::yield_now().await;
        }
        let mut encoded = Vec::new();
        if self.taken == self.input.len() {
            let more = match self.poll_source().await {
                Poll::Ready(frame) => self.take(frame)?,
                // Nothing for now: the recipient gets what there is.
                Poll::Pending if self.unflushed => {
                    self.unflushed = false;
                    if let Codec::Encoder(encoder) = &mut self.codec {
                        encoder.flush(&mut encoded);
                    }
                    return Ok(encoded);
                }
                Poll::Pending => self.fill().await?,
            };
            if !more {
                if let Codec::Encoder(encoder) = std::mem::replace(&mut self.codec, Codec::Ended) {
                    encoder.finish(&mut encoded);
                }
                return Ok(encoded);
            }
        }
        let rest = &self.input[self.taken..];
        let piece = &rest[..rest.len().min(ENCODED)];
        if let Codec::Encoder(encoder) = &mut self.codec
            && !piece.is_empty()
        {
            encoder.encode(piece, &mut encoded);
            self.taken += piece.len();
            self.unflushed = true;
            self.worked = true;
        }
        Ok(encoded)
    }

    /// What the source has at once.
    async fn poll_source(&mut self) -> Poll<Option<Result<Frame, Error>>> {
        let mut frame = Box::pin(self.source.frame());
        poll_fn(|cx| Poll::Ready(frame.as_mut().poll(cx))).await
    }
}
