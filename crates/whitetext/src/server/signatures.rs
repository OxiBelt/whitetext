//! Message signatures (RFC 9421) on what the server receives and sends.

use std::sync::{Mutex, PoisonError};

use whitetext_core::negotiation::add_vary;
use whitetext_core::{Method, Request, Response, ResponseHead, StatusCode};
use whitetext_security::crypto::{CryptoProvider, HashAlgorithm};
use whitetext_security::signatures::{ACCEPT_SIGNATURE, Verified};

use super::Service;
use super::auth::AuthenticatedService;
use super::nonces::Nonces;
use crate::body::Body;
use crate::clock;
use crate::message_signatures::{MessageSigner, MessageVerifier};

/// Wraps an [`AuthenticatedService`] so that only requests with a signature
/// that a [`MessageVerifier`] accepts reach it (RFC 9421), with what the
/// signature says: who signed (`keyid`) and what is covered.
///
/// Other requests get a 403 (Forbidden) without content, whose
/// `Accept-Signature` says what a signature has to cover (§5). It does not
/// say what was wrong. A 401 would need a challenge of an authentication
/// scheme (RFC 9110 §15.5.2), and signatures are none.
///
/// The content of a request is checked as the service reads it: the body
/// ends with an error if it is not what was signed. **A service must read
/// the body to its end before it acts on it**, and must not rely on fields
/// that the signature does not cover.
///
/// # Replays
///
/// A request that somebody recorded has a good signature. It is accepted
/// again until it is too old ([`MessageVerifier::max_age`]), unless
/// [`unique_nonces`](Self::unique_nonces) is on. Without it, use this for
/// requests that do no harm twice.
///
/// A client that gets 425 (Too Early) sends the same request again
/// (RFC 8470 §5.2), and its nonce with it. With unique nonces, a
/// [`RejectEarlyData`](super::RejectEarlyData) therefore goes around this
/// wrapper, not into it.
///
/// ```
/// # #[cfg(feature = "rustcrypto")]
/// # fn run(key: Box<dyn whitetext::security::crypto::VerifyingKey>) {
/// use whitetext::message_signatures::{MessageVerifier, VerifyKeys};
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::security::signatures::Verified;
/// use whitetext::server::RequireSignature;
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let keys = VerifyKeys::new().with_key("client-7", key);
/// let service = RequireSignature::new(
///     MessageVerifier::new(provider(), keys),
///     |request: Request<Body>, verified: Verified| async move {
///         let status = match request.body.collect_limited(1 << 20).await {
///             Ok(order) => {
///                 let from = verified.params().keyid();
///                 println!("{} bytes from {from:?}", order.len());
///                 StatusCode::OK
///             }
///             Err(_) => StatusCode::BAD_REQUEST,
///         };
///         Response::new(ResponseHead::new(status), Body::empty())
///     },
/// )
/// .unique_nonces(100_000);
/// # }
/// ```
#[derive(Debug)]
pub struct RequireSignature<S> {
    inner: S,
    verifier: MessageVerifier,
    nonces: Option<Mutex<Nonces>>,
}

impl<S> RequireSignature<S> {
    /// Lets the requests that `verifier` accepts reach `inner`.
    pub fn new(verifier: MessageVerifier, inner: S) -> Self {
        Self {
            inner,
            verifier,
            nonces: None,
        }
    }

    /// Accepts each signature once: it must have a `nonce`
    /// ([`MessageSigner::nonce`]), which must be new for its `keyid`.
    ///
    /// The server keeps up to `max` nonces, of about 150 bytes each and up
    /// to 1 KiB for each key that has some, for as long as their signatures
    /// could be accepted. `max` should be more than the requests that come
    /// in that time. If it is not enough, the key with the most nonces loses
    /// its oldest one, and its signatures that are not younger than that are
    /// refused. The nonces are those of this value: servers that share the
    /// load do not know each other's, and a server that restarts forgets
    /// them, so a signature is accepted once by each. Naming the server's
    /// authority in the signature (`@target-uri`, as by default) helps with
    /// servers of different names.
    ///
    /// The nonce is spent before the content is read.
    pub fn unique_nonces(mut self, max: usize) -> Self {
        self.nonces = Some(Mutex::new(Nonces::new(max)));
        self
    }

    /// Checks `request`, except for its content.
    fn accept(&self, request: &Request<Body>) -> Option<Verified> {
        let verified = self.verifier.check_request(request).ok()?;
        let Some(nonces) = &self.nonces else {
            return Some(verified);
        };
        let params = verified.params();
        let (nonce, created) = (params.nonce()?, params.created()?);
        let nonce = hash(self.verifier.provider(), nonce)?;
        let keyid = params.keyid().map_or(Vec::new(), |id| {
            // Not the same as no `keyid`.
            [b"=", id.as_bytes()].concat()
        });
        let age = i64::try_from(self.verifier.longest_age().as_secs()).unwrap_or(i64::MAX);
        let oldest = clock::now().unix_secs().saturating_sub(age);
        let mut nonces = nonces.lock().unwrap_or_else(PoisonError::into_inner);
        nonces
            .insert(&keyid, nonce, created, oldest)
            .then_some(verified)
    }
}

fn hash(provider: &CryptoProvider, nonce: &str) -> Option<[u8; 32]> {
    let sha256 = provider.hash(HashAlgorithm::Sha256).ok()?;
    sha256.hash(nonce.as_bytes()).as_bytes().try_into().ok()
}

impl<S: AuthenticatedService<Verified>> Service for RequireSignature<S> {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        if let Some(verified) = self.accept(&request) {
            let request = self.verifier.guard_request(request);
            return self.inner.call(request, verified).await;
        }
        let mut head = ResponseHead::new(StatusCode::FORBIDDEN);
        let has_content = request.body.length() != Some(0);
        if let Ok(value) = self.verifier.accept_signature_for_request(has_content) {
            head.headers.insert(ACCEPT_SIGNATURE, value);
        }
        Response::new(head, Body::empty())
    }
}

/// Wraps a [`Service`] so that its responses are signed (RFC 9421).
///
/// Each one gets the signature that its request asks for with
/// `Accept-Signature`, if [`MessageSigner`] agrees to it, or else the one
/// that the signer makes by itself, and `Accept-Signature` in `Vary` (§5).
/// Either covers all that the signer covers by itself, also if the request
/// asks for less ([`MessageSigner::sign_response`]).
/// Interim responses are not signed, nor those to `CONNECT` requests.
///
/// A response that cannot be signed is not sent: the client gets a 500
/// (Internal Server Error) without content in its place. This happens when a
/// service streams content without `Content-Digest`, unless
/// [`MessageSigner::cover_content`] is off, and if the response has a
/// signature with the same label.
///
/// This wrapper goes around those that change responses, such as
/// `Compress`.
///
/// ```
/// # #[cfg(feature = "rustcrypto")]
/// # fn run(key: Box<dyn whitetext::security::crypto::SigningKey>) {
/// use whitetext::message_signatures::MessageSigner;
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::server::SignResponses;
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let service = SignResponses::new(
///     MessageSigner::new(provider(), key).keyid("api"),
///     |_request: Request<Body>| async move {
///         Response::new(ResponseHead::new(StatusCode::OK), Body::from("hello"))
///     },
/// );
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct SignResponses<S> {
    inner: S,
    signer: MessageSigner,
}

impl<S> SignResponses<S> {
    /// Signs the responses of `inner` with `signer`.
    pub fn new(signer: MessageSigner, inner: S) -> Self {
        Self { inner, signer }
    }
}

impl<S: Service> Service for SignResponses<S> {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        if request.head.method == Method::CONNECT {
            return self.inner.call(request).await;
        }
        let asked = request.head.clone();
        let mut response = self.inner.call(request).await;
        add_vary(&mut response.head.headers, &ACCEPT_SIGNATURE);
        let Response { head, body } = &mut response;
        if self.signer.sign_response_head(&asked, head, body).is_ok() {
            return response;
        }
        let mut head = ResponseHead::new(StatusCode::INTERNAL_SERVER_ERROR);
        let body = Body::empty();
        // Without content, only the key can fail. The client that wants a
        // signature refuses the response without one.
        let _ = self.signer.sign_response_head(&asked, &mut head, &body);
        Response::new(head, body)
    }
}
