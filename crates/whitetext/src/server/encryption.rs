//! Encrypted content (RFC 8188) on the server.

use whitetext_core::{HeaderName, HeaderValue, Method, Request, RequestHead, Response};
use whitetext_core::{ResponseHead, StatusCode};
use whitetext_security::ece::CONTENT_CODING;

use super::Service;
use crate::body::Body;
use crate::encryption::{Decryption, Encryption};

/// Wraps a [`Service`] so that it gets the content of requests decrypted
/// (RFC 8188).
///
/// A request with content that is not encrypted, or with a part of encrypted
/// content (`Content-Range`), gets 415 (Unsupported Media Type) with
/// `Accept-Encoding: aes128gcm` (RFC 9110 §12.5.3), unless
/// [`Decryption::accept_plain`] is on. Content that does not decrypt, and
/// content that was cut off, ends the body with an error, so a service must
/// read it to its end before it acts on it. A request without content passes.
///
/// Encryption does not say who made a request, only that somebody with the
/// key made the content, perhaps for another request: authenticate requests
/// too (§4.7).
///
/// ```
/// # #[cfg(feature = "rustcrypto")]
/// # fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::encryption::{Decryption, EncryptionKey};
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::server::Decrypt;
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let key = EncryptionKey::new("k1", [7; 16])?;
/// let service = Decrypt::new(
///     Decryption::new(provider(), [key]),
///     |request: Request<Body>| async move {
///         let status = match request.body.collect_limited(1 << 20).await {
///             Ok(_secret) => StatusCode::NO_CONTENT,
///             Err(_) => StatusCode::BAD_REQUEST,
///         };
///         Response::new(ResponseHead::new(status), Body::empty())
///     },
/// );
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct Decrypt<S> {
    inner: S,
    decryption: Decryption,
}

impl<S> Decrypt<S> {
    /// Decrypts requests for `inner` with `decryption`.
    pub fn new(decryption: Decryption, inner: S) -> Self {
        Self { inner, decryption }
    }
}

impl<S: Service> Service for Decrypt<S> {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        if request.head.method == Method::CONNECT {
            return self.inner.call(request).await;
        }
        match self.decryption.decrypt_request(request) {
            Ok(request) => self.inner.call(request).await,
            Err(_) => {
                let mut head = ResponseHead::new(StatusCode::UNSUPPORTED_MEDIA_TYPE);
                head.headers.insert(
                    HeaderName::ACCEPT_ENCODING,
                    HeaderValue::from_static(CONTENT_CODING),
                );
                Response::new(head, Body::empty())
            }
        }
    }
}

/// Wraps a [`Service`] so that the content of its responses is encrypted (RFC
/// 8188), each with the key that `select` gives for the request.
///
/// `select` gets the head of the request and returns the [`Encryption`] for
/// its response, or `None` to leave the response as it is. If it gives one,
/// the response goes out encrypted whether or not `Accept-Encoding` names the
/// coding, error messages and empty content too, and what depends on the
/// request besides the URI should be in the `Vary` of the service. Who may
/// know the content is up to the key, not to who asks.
///
/// The service does not see `Range` in such requests, since the ranges would
/// be those of the encrypted content, which is another each time. A partial
/// response (206), which it should not make then, and one that cannot be
/// encrypted become a 500 (Internal Server Error) without content.
///
/// `Compress` goes under this wrapper, and `SignResponses` around it.
///
/// ```
/// # #[cfg(feature = "rustcrypto")]
/// # fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::encryption::{Encryption, EncryptionKey};
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::server::Encrypt;
/// use whitetext::{Body, Request, RequestHead, Response, ResponseHead, StatusCode};
///
/// let encryption = Encryption::new(provider(), EncryptionKey::new("k1", [7; 16])?);
/// let service = Encrypt::new(
///     move |_request: &RequestHead| Some(encryption.clone()),
///     |_request: Request<Body>| async move {
///         Response::new(ResponseHead::new(StatusCode::OK), Body::from("secret"))
///     },
/// );
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct Encrypt<F, S> {
    inner: S,
    select: F,
}

impl<F, S> Encrypt<F, S>
where
    F: Fn(&RequestHead) -> Option<Encryption> + Send + Sync + 'static,
{
    /// Encrypts the responses of `inner` as `select` says.
    pub fn new(select: F, inner: S) -> Self {
        Self { inner, select }
    }
}

impl<F, S> Service for Encrypt<F, S>
where
    F: Fn(&RequestHead) -> Option<Encryption> + Send + Sync + 'static,
    S: Service,
{
    async fn call(&self, mut request: Request<Body>) -> Response<Body> {
        let Some(encryption) = (self.select)(&request.head) else {
            return self.inner.call(request).await;
        };
        request.head.headers.remove(HeaderName::RANGE);
        request.head.headers.remove(HeaderName::IF_RANGE);
        let method = request.head.method.clone();
        let response = self.inner.call(request).await;
        encryption
            .encrypt_response(&method, response)
            .unwrap_or_else(|_| {
                let head = ResponseHead::new(StatusCode::INTERNAL_SERVER_ERROR);
                Response::new(head, Body::empty())
            })
    }
}
