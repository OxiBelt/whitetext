//! Encrypted content: the `aes128gcm` content coding (RFC 8188).
//!
//! [`Encryption`] encrypts the content of messages with a key that sender
//! and recipient share, and [`Decryption`] decrypts it, over the sans-I/O
//! [`ece`] module. The content stays encrypted wherever the message is
//! between the two: at gateways, in caches and in stores. How the parties
//! agree on keys is theirs to solve; the key ID in the content says which
//! one it was.
//!
//! The client decrypts responses by itself with
//! `client::Builder::decrypt`; on a server, `server::Decrypt` decrypts
//! requests and `server::Encrypt` encrypts responses.
//!
//! # What it protects
//!
//! - Only the content. The header section, `Content-Type` included, and
//!   about how long the content is ([`Encryption::padding`]) stay visible,
//!   and anybody on the way can change the fields (§4.6, §4.8).
//! - Everybody who has the key can make content that decrypts (§4.5).
//! - Content that is not encrypted at all is refused, since who is on the
//!   way can put it in the place of the encrypted one (§4.1), unless
//!   [`Decryption::accept_plain`] says otherwise.
//! - A decrypted body gives the data of each record once it is
//!   authenticated, but only its end tells that nothing is missing: a body
//!   that was cut off ends with an error, and what was read of it is not to
//!   be taken for the whole (§4.2).
//!
//! Compressing content and then encrypting it leaks what the length says
//! about it, as with TLS (the BREACH attack).
//!
//! ```
//! # #[cfg(feature = "rustcrypto")]
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use whitetext::encryption::{Decryption, Encryption, EncryptionKey};
//! use whitetext::security::crypto::rustcrypto::provider;
//! use whitetext::{Body, HeaderName, Method, Request, RequestHead, Uri};
//!
//! let key = EncryptionKey::new("k1", [7; 16])?;
//! let encryption = Encryption::new(provider(), key.clone());
//! let decryption = Decryption::new(provider(), [key]);
//!
//! let uri = Uri::from_bytes(b"https://example.com/box")?;
//! let request = Request::new(RequestHead::from_uri(Method::PUT, uri), Body::from("secret"));
//! let request = encryption.encrypt_request(request)?;
//! let coding = request.headers().get(HeaderName::CONTENT_ENCODING);
//! assert_eq!(coding.unwrap(), "aes128gcm");
//!
//! let request = decryption.decrypt_request(request)?;
//! assert_eq!(request.body.collect().await?, b"secret");
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::sync::Arc;

use whitetext_core::etag::EntityTag;
use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, ResponseHead, StatusCode, field,
};
use whitetext_security::crypto::CryptoProvider;
use whitetext_security::ece::{self, CONTENT_CODING, Decoder, Encoder, Header};
use zeroize::Zeroizing;

use crate::body::{Body, Frame};
use crate::error::{Error, ErrorKind};

/// The record size unless the caller says otherwise, that of the examples of
/// RFC 8188.
pub const DEFAULT_RECORD_SIZE: u32 = 4096;

/// The digests of the content as it is on the wire (RFC 9530), which do not
/// survive its encryption or decryption, and that of the content without
/// any coding.
const DIGESTS: [HeaderName; 3] = [
    HeaderName::from_static("content-digest"),
    HeaderName::from_static("repr-digest"),
    UNENCODED_DIGEST,
];

/// Whoever knows it can tell what short content was encrypted, so it is not
/// sent with that (draft-ietf-httpbis-unencoded-digest §7). It is right for
/// decrypted content.
const UNENCODED_DIGEST: HeaderName = HeaderName::from_static("unencoded-digest");

/// Why content could not be encrypted, or was refused.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptionError {
    /// The message has content that is not encrypted, or only a part of
    /// encrypted content.
    NotEncrypted,
    /// The content does not decrypt, or could not be encrypted.
    Coding(ece::Error),
}

impl fmt::Display for EncryptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotEncrypted => f.write_str("content is not encrypted"),
            Self::Coding(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for EncryptionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotEncrypted => None,
            Self::Coding(error) => Some(error),
        }
    }
}

impl From<ece::Error> for EncryptionError {
    fn from(error: ece::Error) -> Self {
        Self::Coding(error)
    }
}

/// Input keying material that sender and recipient share, and the ID by which
/// the recipient finds it. Cleared from memory when the last copy is dropped.
#[derive(Clone)]
pub struct EncryptionKey {
    id: Arc<[u8]>,
    material: Arc<Zeroizing<Vec<u8>>>,
}

impl EncryptionKey {
    /// The key `material` with the ID `id`, which anybody can read in the
    /// encrypted content. The material must be hard to guess, such as 16
    /// random bytes: nothing slows down who tries passwords.
    ///
    /// Fails with [`ece::Error::KeyIdTooLong`] for an ID of more than 255
    /// bytes.
    pub fn new(id: impl AsRef<[u8]>, material: impl AsRef<[u8]>) -> Result<Self, ece::Error> {
        let id = id.as_ref();
        if id.len() > ece::MAX_KEY_ID_LEN {
            return Err(ece::Error::KeyIdTooLong);
        }
        Ok(Self {
            id: id.into(),
            material: Arc::new(Zeroizing::new(material.as_ref().to_vec())),
        })
    }

    /// The key ID.
    pub fn id(&self) -> &[u8] {
        &self.id
    }
}

/// The ID only.
impl fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptionKey")
            .field("id", &String::from_utf8_lossy(&self.id))
            .finish_non_exhaustive()
    }
}

/// The material of a key that was found.
struct Material(EncryptionKey);

impl AsRef<[u8]> for Material {
    fn as_ref(&self) -> &[u8] {
        &self.0.material
    }
}

/// Encrypts content with one key.
#[derive(Clone, Debug)]
pub struct Encryption {
    provider: &'static CryptoProvider,
    key: EncryptionKey,
    record_size: u32,
    padding: usize,
}

impl Encryption {
    /// Encrypts with `key`, in records of [`DEFAULT_RECORD_SIZE`] without
    /// padding.
    pub fn new(provider: &'static CryptoProvider, key: EncryptionKey) -> Self {
        Self {
            provider,
            key,
            record_size: DEFAULT_RECORD_SIZE,
            padding: 0,
        }
    }

    /// The size of the records, at least 18 bytes. The recipient gets the
    /// data of a record when it has the whole record, and streamed content
    /// goes out when it fills one: content that comes bit by bit wants small
    /// records, and each has 17 bytes of overhead.
    pub fn record_size(mut self, size: u32) -> Result<Self, ece::Error> {
        self.record_size = size;
        self.encoder()?;
        Ok(self)
    }

    /// Adds `padding` bytes to each record, which leaves less room for data in
    /// it, to blur how long the content is. Fails with
    /// [`ece::Error::InvalidPadding`] if there is no room left.
    pub fn padding(mut self, padding: usize) -> Result<Self, ece::Error> {
        self.padding = padding;
        self.encoder()?;
        Ok(self)
    }

    /// Encrypts `body`, with a new salt. Content that is in memory is
    /// encrypted at once; streamed content as it is read, with an unknown
    /// length. Trailers are kept, except the digests of the content.
    pub fn encrypt_body(&self, body: Body) -> Result<Body, ece::Error> {
        let mut encoder = self.encoder()?;
        if let Some(data) = body.full_data() {
            let mut out = Vec::with_capacity(data.len() + data.len() / 64 + 512);
            encoder.push(data, &mut out)?;
            encoder.finish(&mut out)?;
            let mut encrypted = Body::full(out);
            encrypted.inherit(&body);
            return Ok(encrypted);
        }
        let codec = Codec::Encoder(Box::new(encoder));
        Ok(Body::crypted(Crypted::new(body, codec)))
    }

    /// Encrypts the content of `request`, after the codings that it has. A
    /// request without content, or with empty content, stays as it is.
    ///
    /// A server that does not decrypt it answers with 415 (Unsupported Media
    /// Type), or takes it for something else: send encrypted content only to
    /// servers known to accept it.
    pub fn encrypt_request(&self, request: Request<Body>) -> Result<Request<Body>, ece::Error> {
        if request.body.is_empty() {
            return Ok(request);
        }
        let Request { mut head, body } = request;
        let body = self.encrypt_body(body)?;
        encrypted(&mut head.headers);
        Ok(Request::new(head, body))
    }

    /// Encrypts the content of `response`, the answer to a `method` request,
    /// and makes its `ETag` a weak one, since the same content is encrypted
    /// differently each time. Empty content is encrypted too, so that the
    /// recipient knows that it is meant to be empty.
    ///
    /// Nothing is encrypted where there is no content: for `HEAD` and 304
    /// (Not Modified) only the fields change, 204 (No Content) and 205 (Reset
    /// Content) lose what content the service gave them, and 1xx and tunnels
    /// stay as they are. The digests of the content are removed,
    /// `Unencoded-Digest` above all, which would tell what it is.
    ///
    /// Fails with [`EncryptionError::NotEncrypted`] for a part of the content
    /// (206), which would have to be a part of the encrypted one.
    pub fn encrypt_response(
        &self,
        method: &Method,
        response: Response<Body>,
    ) -> Result<Response<Body>, EncryptionError> {
        let Response { mut head, mut body } = response;
        if is_partial(&head) {
            return Err(EncryptionError::NotEncrypted);
        }
        if head.status.is_informational() || is_tunnel(method, &head) {
            return Ok(Response::new(head, body));
        }
        if matches!(
            head.status,
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT
        ) {
            // They have no content, and what a service gives them all the
            // same must not go out as it is.
            remove_digests(&mut head.headers, true);
            head.headers.remove(HeaderName::CONTENT_LENGTH);
            let mut empty = Body::empty();
            empty.inherit(&body);
            return Ok(Response::new(head, empty));
        }
        weaken(&mut head.headers);
        if head.status == StatusCode::NOT_MODIFIED {
            remove_digests(&mut head.headers, true);
        } else {
            encrypted(&mut head.headers);
            if *method != Method::HEAD {
                body = self.encrypt_body(body)?;
            }
        }
        Ok(Response::new(head, body))
    }

    fn encoder(&self) -> Result<Encoder, ece::Error> {
        let mut encoder = Encoder::new(
            self.provider,
            &self.key.material,
            self.record_size,
            &self.key.id,
        )?;
        encoder.set_padding(self.padding)?;
        Ok(encoder)
    }
}

/// Finds the key for encrypted content by its header.
type Lookup = Arc<dyn Fn(&Header) -> Option<EncryptionKey> + Send + Sync>;

/// Decrypts content with the keys that the application has.
///
/// Content that is not encrypted is refused, unless
/// [`accept_plain`](Self::accept_plain) is on.
#[derive(Clone)]
pub struct Decryption {
    provider: &'static CryptoProvider,
    lookup: Lookup,
    max_record_size: u32,
    accept_plain: bool,
}

impl fmt::Debug for Decryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decryption")
            .field("max_record_size", &self.max_record_size)
            .field("accept_plain", &self.accept_plain)
            .finish_non_exhaustive()
    }
}

impl Decryption {
    /// Decrypts with `keys`, each found by its ID.
    pub fn new(
        provider: &'static CryptoProvider,
        keys: impl IntoIterator<Item = EncryptionKey>,
    ) -> Self {
        let keys: Vec<EncryptionKey> = keys.into_iter().collect();
        Self::with_lookup(provider, move |header| {
            keys.iter().find(|key| key.id() == header.key_id()).cloned()
        })
    }

    /// Decrypts with the keys that `lookup` returns for the header of the
    /// content, which anybody can have written. It should be quick, since it
    /// runs where the body is read.
    pub fn with_lookup(
        provider: &'static CryptoProvider,
        lookup: impl Fn(&Header) -> Option<EncryptionKey> + Send + Sync + 'static,
    ) -> Self {
        Self {
            provider,
            lookup: Arc::new(lookup),
            max_record_size: ece::DEFAULT_MAX_RECORD_SIZE,
            accept_plain: false,
        }
    }

    /// The largest record size (default 1 MiB): a whole record is held in
    /// memory before its data can be used. Larger ones are refused.
    pub fn max_record_size(mut self, size: u32) -> Self {
        self.max_record_size = size;
        self
    }

    /// Whether content that is not encrypted passes too (default no). It can
    /// come from anybody on the way (§4.1): only for applications that
    /// encrypt what they send to keep it secret, and trust what they receive
    /// for other reasons.
    pub fn accept_plain(mut self, accept: bool) -> Self {
        self.accept_plain = accept;
        self
    }

    /// Decrypts `body`. The new body ends with
    /// [`ErrorKind::Encryption`](crate::ErrorKind) if the content does not
    /// decrypt, is not complete, or is for a key that is not known. Trailers
    /// are kept, except the digests of the encrypted content.
    pub fn decrypt_body(&self, body: Body) -> Body {
        let lookup = Arc::clone(&self.lookup);
        let lookup: BoxedLookup = Box::new(move |header| lookup(header).map(Material));
        let decoder = Decoder::new(self.provider, lookup);
        let decoder = decoder.with_max_record_size(self.max_record_size);
        Body::crypted(Crypted::new(body, Codec::Decoder(Box::new(decoder))))
    }

    /// Decrypts the content of `request`, and leaves the codings under the
    /// encryption to others (`compression`). A request without content
    /// stays as it is, and who is on the way can make one out of any: if a
    /// method needs content, check that there is some.
    ///
    /// Fails with [`EncryptionError::NotEncrypted`] if there is content that
    /// is not encrypted, or is a part (`Content-Range`).
    pub fn decrypt_request(
        &self,
        request: Request<Body>,
    ) -> Result<Request<Body>, EncryptionError> {
        let Request { mut head, mut body } = request;
        if head.headers.contains(HeaderName::CONTENT_RANGE) || !decrypted(&mut head.headers) {
            let is_plain = is_plain(&head.headers);
            if !(body.is_empty() && is_plain || self.accept_plain && is_plain) {
                return Err(EncryptionError::NotEncrypted);
            }
        } else {
            body = self.decrypt_body(body);
        }
        Ok(Request::new(head, body))
    }

    /// Decrypts the content of `response`, the answer to a `method` request.
    ///
    /// Fails with [`EncryptionError::NotEncrypted`] if the content of a
    /// successful response is not encrypted, empty content included, or is a
    /// part (206). Responses without content (`HEAD`, 1xx, 204, 205, 304) stay
    /// as they are, and so does the content of others, such as error messages,
    /// if it is not encrypted: it can be from anybody. A 205 (Reset Content)
    /// counts as one with content unless its body is known to be empty.
    pub fn decrypt_response(
        &self,
        method: &Method,
        response: Response<Body>,
    ) -> Result<Response<Body>, EncryptionError> {
        let Response { mut head, mut body } = response;
        if *method == Method::HEAD
            || head.status.is_informational()
            || matches!(
                head.status,
                StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
            )
            || head.status == StatusCode::RESET_CONTENT && body.is_empty()
            || is_tunnel(method, &head)
        {
            return Ok(Response::new(head, body));
        }
        if is_partial(&head) || !decrypted(&mut head.headers) {
            let may_be_plain = self.accept_plain || !head.status.is_success();
            if !(may_be_plain && is_plain(&head.headers)) {
                return Err(EncryptionError::NotEncrypted);
            }
        } else {
            body = self.decrypt_body(body);
        }
        Ok(Response::new(head, body))
    }
}

/// Whether the response has only a part of the content.
fn is_partial(head: &ResponseHead) -> bool {
    head.status == StatusCode::PARTIAL_CONTENT || head.headers.contains(HeaderName::CONTENT_RANGE)
}

/// Whether what follows the response is no content but a tunnel.
fn is_tunnel(method: &Method, head: &ResponseHead) -> bool {
    *method == Method::CONNECT && head.status.is_success()
}

/// The codings of `Content-Encoding`, in the order they were applied.
fn codings(headers: &HeaderMap) -> Vec<Vec<u8>> {
    headers
        .get_all(HeaderName::CONTENT_ENCODING)
        .flat_map(|line| field::list(line.as_bytes()))
        .filter(|coding| !coding.eq_ignore_ascii_case(b"identity"))
        .map(<[u8]>::to_vec)
        .collect()
}

fn is_aes128gcm(coding: &[u8]) -> bool {
    coding.eq_ignore_ascii_case(CONTENT_CODING.as_bytes())
}

/// Whether nothing of the content is said to be encrypted.
fn is_plain(headers: &HeaderMap) -> bool {
    !codings(headers).iter().any(|coding| is_aes128gcm(coding))
}

/// Changes the fields of a message whose content gets encrypted.
fn encrypted(headers: &mut HeaderMap) {
    headers.append(
        HeaderName::CONTENT_ENCODING,
        HeaderValue::from_static(CONTENT_CODING),
    );
    headers.remove(HeaderName::CONTENT_LENGTH);
    headers.remove(HeaderName::ACCEPT_RANGES);
    remove_digests(headers, true);
}

/// Changes the fields of a message whose content gets decrypted: `false`, and
/// no change, if encryption is not its last coding.
fn decrypted(headers: &mut HeaderMap) -> bool {
    let mut codings = codings(headers);
    if !codings.pop().is_some_and(|last| is_aes128gcm(&last)) {
        return false;
    }
    headers.remove(HeaderName::CONTENT_ENCODING);
    if let Ok(value) = HeaderValue::from_bytes(&codings.join(&b", "[..]))
        && !codings.is_empty()
    {
        headers.insert(HeaderName::CONTENT_ENCODING, value);
    }
    headers.remove(HeaderName::CONTENT_LENGTH);
    remove_digests(headers, false);
    true
}

/// Removes the digests from the header or trailer section of a message that
/// gets encrypted, or decrypted.
fn remove_digests(headers: &mut HeaderMap, encrypted: bool) {
    for name in &DIGESTS {
        if encrypted || *name != UNENCODED_DIGEST {
            headers.remove(name);
        }
    }
}

/// Makes the `ETag` in `headers` a weak one.
fn weaken(headers: &mut HeaderMap) {
    let tag = headers.get(HeaderName::ETAG);
    let tag = tag.and_then(|tag| EntityTag::parse(tag.as_bytes()).ok());
    if let Some(tag) = tag
        && !tag.is_weak()
        && let Ok(weak) = EntityTag::weak(tag.tag())
    {
        headers.insert(HeaderName::ETAG, weak.to_header_value());
    }
}

type BoxedLookup = Box<dyn FnMut(&Header) -> Option<Material> + Send + Sync>;

/// What a [`Crypted`] body does with the content.
enum Codec {
    Encoder(Box<Encoder>),
    Decoder(Box<Decoder<BoxedLookup>>),
    /// Nothing: the content ended.
    Ended,
}

/// A body whose content is encrypted or decrypted as it is read.
pub(crate) struct Crypted {
    source: Body,
    codec: Codec,
    /// The trailers, which come after the last data.
    trailers: Option<HeaderMap>,
}

impl Crypted {
    fn new(source: Body, codec: Codec) -> Self {
        Self {
            source,
            codec,
            trailers: None,
        }
    }

    pub(crate) fn source(&self) -> &Body {
        &self.source
    }

    /// The next frame of the encrypted or decrypted body. Nothing is lost if
    /// the future is dropped: it only waits for the source.
    pub(crate) async fn frame(&mut self) -> Option<Result<Frame, Error>> {
        loop {
            if matches!(self.codec, Codec::Ended) {
                return self.trailers.take().map(|t| Ok(Frame::Trailers(t)));
            }
            // Boxed, since the source may be such a body too.
            let frame = Box::pin(self.source.frame()).await;
            let mut out = Vec::new();
            let result = match frame {
                Some(Ok(Frame::Data(data))) => match &mut self.codec {
                    Codec::Encoder(encoder) => encoder.push(&data, &mut out),
                    Codec::Decoder(decoder) => decoder.push(&data, &mut out),
                    Codec::Ended => Ok(()),
                },
                Some(Ok(Frame::Trailers(mut trailers))) => {
                    let encrypts = matches!(self.codec, Codec::Encoder(_));
                    remove_digests(&mut trailers, encrypts);
                    self.trailers = Some(trailers).filter(|trailers| !trailers.is_empty());
                    Ok(())
                }
                None => match std::mem::replace(&mut self.codec, Codec::Ended) {
                    Codec::Encoder(encoder) => encoder.finish(&mut out),
                    Codec::Decoder(decoder) => decoder.finish(&mut out),
                    Codec::Ended => Ok(()),
                },
                Some(Err(error)) => {
                    self.codec = Codec::Ended;
                    self.trailers = None;
                    return Some(Err(error));
                }
            };
            if let Err(error) = result {
                self.codec = Codec::Ended;
                self.trailers = None;
                return Some(Err(ErrorKind::Encryption(error.into()).into()));
            }
            if !out.is_empty() {
                return Some(Ok(Frame::Data(out)));
            }
        }
    }
}

#[cfg(all(test, feature = "rustcrypto"))]
mod tests;
