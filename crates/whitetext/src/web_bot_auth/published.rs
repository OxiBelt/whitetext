//! Publishing the keys of an agent.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use whitetext_core::conditional::{Outcome, Preconditions, Validators, not_modified};
use whitetext_core::etag::EntityTag;
use whitetext_core::{
    Authority, HeaderMap, HeaderName, HeaderValue, Method, RequestHead, Response, ResponseHead,
    StatusCode,
};
use whitetext_security::crypto::{CryptoError, CryptoProvider, HashAlgorithm, SigningKey};
use whitetext_security::digest_fields::CONTENT_DIGEST;
use whitetext_security::signatures::{SIGNATURE, SIGNATURE_INPUT};
use whitetext_security::web_bot_auth::{
    AgentUrl, DIRECTORY_MEDIA_TYPE, DirectoryProof, Error, InvalidAgent, KeyDirectory,
    sign_directory,
};

use crate::body::Body;
use crate::clock;

/// The keys of an agent, as its URL provides them.
///
/// The answers are for `GET` and `HEAD`, can be cached for a time, have an
/// `ETag` for conditional requests, and can be read by scripts of any origin
/// (Appendix C of the draft). If the agent signs them, others can pass the
/// keys on with a proof (Appendix B).
///
/// Clones share the keys, which [`replace`](Self::replace) changes while a
/// server runs. `server::PublishBotKeys` answers the requests for them. They
/// must be served over TLS, and to clients without a signature.
///
/// ```
/// # #[cfg(feature = "rustcrypto")]
/// # fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::security::crypto::{PrivateKeyFormat, SignatureAlgorithm};
/// use whitetext::security::jwk::Jwk;
/// use whitetext::security::web_bot_auth::{AgentUrl, KeyDirectory, WELL_KNOWN_PATH};
/// use whitetext::web_bot_auth::PublishedKeys;
/// use whitetext::{Method, PathAndQuery, RequestHead};
///
/// let key = provider()
///     .signature(SignatureAlgorithm::Ed25519)?
///     .signing_key(PrivateKeyFormat::Raw, &[7; 32])?;
/// let agent = AgentUrl::parse(&format!("https://bot.example{WELL_KNOWN_PATH}"))?;
/// let directory = KeyDirectory::new(provider(), [Jwk::from_key(&*key.verifying_key())?])?;
/// let keys = PublishedKeys::new(provider(), &agent, &directory)?.sign_with([key])?;
///
/// let path = PathAndQuery::from_bytes(WELL_KNOWN_PATH.as_bytes())?;
/// let response = keys.respond(&RequestHead::new(Method::GET, path)).unwrap();
/// assert!(response.headers().contains("signature"));
/// # Ok(())
/// # }
/// # #[cfg(feature = "rustcrypto")]
/// # run().unwrap();
/// ```
#[derive(Clone)]
pub struct PublishedKeys {
    provider: &'static CryptoProvider,
    path: String,
    /// The host whose well-known directory this is, if it is one.
    proves: Option<Authority>,
    max_age: Duration,
    lifetime: Duration,
    state: Arc<Mutex<State>>,
}

struct State {
    body: Vec<u8>,
    etag: EntityTag,
    keys: Vec<Box<dyn SigningKey>>,
    proof: Option<Signed>,
}

/// The proof, as long as it is good.
struct Signed {
    proof: DirectoryProof,
    created: i64,
    expires: i64,
}

impl fmt::Debug for PublishedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishedKeys")
            .field("path", &self.path)
            .field("max_age", &self.max_age)
            .finish_non_exhaustive()
    }
}

impl PublishedKeys {
    /// The keys of `directory` as those of `agent`, whose URL says for which
    /// path they are.
    pub fn new(
        provider: &'static CryptoProvider,
        agent: &AgentUrl,
        directory: &KeyDirectory,
    ) -> Result<Self, Error> {
        let uri = agent.uri();
        Ok(Self {
            provider,
            path: uri.path_and_query().path().to_owned(),
            proves: uri.authority().filter(|_| agent.is_well_known()).cloned(),
            max_age: Duration::from_secs(60 * 60),
            lifetime: Duration::from_secs(7 * 24 * 60 * 60),
            state: Arc::new(Mutex::new(State::new(provider, directory)?)),
        })
    }

    /// How long others may keep the keys (default 1 hour). A key that is
    /// removed is accepted for as long, and a new one should be published
    /// that much before its first use.
    pub fn max_age(mut self, age: Duration) -> Self {
        self.max_age = age;
        self
    }

    /// How long the proof that others pass on is good (default 7 days). It is
    /// made anew after half of that. It should be well beyond the time in
    /// which others publish their lists again: when it ends, they lose the
    /// keys.
    pub fn proof_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// Signs the answers with `keys`, which should be those of the directory:
    /// others can pass on only the ones with a signature.
    ///
    /// Fails if the URL is not the well-known one of its host
    /// ([`AgentUrl::well_known`]). Nothing in the signature names the path, so
    /// that others could pass the keys on as those of the host.
    pub fn sign_with(
        self,
        keys: impl IntoIterator<Item = Box<dyn SigningKey>>,
    ) -> Result<Self, Error> {
        let mut state = self.lock();
        state.keys = keys.into_iter().collect();
        state.proof = self.sign(&state, clock::now().unix_secs())?;
        drop(state);
        Ok(self)
    }

    /// Publishes `directory` from now on, whose answers are signed with
    /// `keys` ([`sign_with`](Self::sign_with)), of which there can be none.
    /// If that fails, nothing changes.
    ///
    /// To change a key, publish both keys, use the new one after
    /// [`max_age`](Self::max_age), and remove the old one when its last
    /// signature has expired (§5.5.2 of the draft).
    pub fn replace(
        &self,
        directory: &KeyDirectory,
        keys: impl IntoIterator<Item = Box<dyn SigningKey>>,
    ) -> Result<(), Error> {
        let mut state = State::new(self.provider, directory)?;
        state.keys = keys.into_iter().collect();
        state.proof = self.sign(&state, clock::now().unix_secs())?;
        *self.lock() = state;
        Ok(())
    }

    /// The answer to `request` if it is for the path of the keys, on
    /// whatever host.
    pub fn respond(&self, request: &RequestHead) -> Option<Response<Body>> {
        if request.path.as_ref()?.path() != self.path {
            return None;
        }
        let is_head = request.method == Method::HEAD;
        if !is_head && request.method != Method::GET {
            let mut head = ResponseHead::new(StatusCode::METHOD_NOT_ALLOWED);
            let allowed = HeaderValue::from_static("GET, HEAD");
            head.headers.insert(HeaderName::ALLOW, allowed);
            return Some(Response::new(head, Body::empty()));
        }
        let mut state = self.lock();
        self.renew(&mut state, clock::now().unix_secs());
        let mut ok = ResponseHead::new(StatusCode::OK);
        let headers = &mut ok.headers;
        headers.insert(HeaderName::ETAG, state.etag.to_header_value());
        let cache_control = format!("public, max-age={}", self.max_age.as_secs());
        if let Ok(value) = HeaderValue::from_bytes(cache_control.as_bytes()) {
            headers.insert(HeaderName::CACHE_CONTROL, value);
        }
        let preconditions = Preconditions::from_headers(&request.headers);
        let current = Validators::new().etag(&state.etag);
        let mut head = match preconditions.evaluate(&request.method, &current) {
            Outcome::Proceed => ok,
            Outcome::NotModified => not_modified(&ok),
            _ => {
                let failed = ResponseHead::new(StatusCode::PRECONDITION_FAILED);
                return Some(Response::new(failed, Body::empty()));
            }
        };
        // Also of a 304, so that whoever kept the keys has the new proof.
        state.add_proof(&mut head.headers);
        let any = HeaderValue::from_static("*");
        head.headers.insert(ALLOW_ORIGIN, any);
        if head.status != StatusCode::OK {
            return Some(Response::new(head, Body::empty()));
        }
        let media_type = HeaderValue::from_static(DIRECTORY_MEDIA_TYPE);
        head.headers.insert(HeaderName::CONTENT_TYPE, media_type);
        if is_head {
            let length = HeaderValue::from_u64(state.body.len() as u64);
            head.headers.insert(HeaderName::CONTENT_LENGTH, length);
            return Some(Response::new(head, Body::empty()));
        }
        Some(Response::new(head, Body::full(state.body.as_slice())))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sign(&self, state: &State, now: i64) -> Result<Option<Signed>, Error> {
        if state.keys.is_empty() {
            return Ok(None);
        }
        let authority = self.proves.as_ref().ok_or(InvalidAgent)?;
        let lifetime = i64::try_from(self.lifetime.as_secs()).unwrap_or(i64::MAX);
        // The greatest Integer of a Structured Field (RFC 9651 §3.3.1).
        let expires = now.saturating_add(lifetime).min(999_999_999_999_999);
        let keys = state.keys.iter().map(|key| &**key);
        let proof = sign_directory(authority, &state.body, keys, now, expires, self.provider)?;
        Ok(Some(Signed {
            proof,
            created: now,
            expires,
        }))
    }

    /// Makes the proof anew if it is half over, or if the clock went back
    /// behind it.
    fn renew(&self, state: &mut State, now: i64) {
        let half = state.proof.as_ref().map(|signed| {
            let half = signed.expires.saturating_sub(signed.created) / 2;
            signed.created..signed.created.saturating_add(half.max(1))
        });
        if half.is_some_and(|half| half.contains(&now)) {
            return;
        }
        match self.sign(state, now) {
            Ok(signed) => state.proof = signed,
            // The one from before is still good for a time.
            Err(_) => state.proof = state.proof.take().filter(|signed| now < signed.expires),
        }
    }
}

const ALLOW_ORIGIN: HeaderName = HeaderName::from_static("access-control-allow-origin");

impl State {
    fn new(provider: &CryptoProvider, directory: &KeyDirectory) -> Result<Self, Error> {
        let body = directory.to_json().into_bytes();
        let sha256 = provider.hash(HashAlgorithm::Sha256)?.hash(&body);
        let tag: String = sha256.as_bytes()[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(Self {
            body,
            etag: EntityTag::strong(tag).map_err(|_| CryptoError::Unsupported)?,
            keys: Vec::new(),
            proof: None,
        })
    }

    fn add_proof(&self, headers: &mut HeaderMap) {
        if let Some(Signed { proof, .. }) = &self.proof {
            headers.insert(CONTENT_DIGEST, proof.content_digest.clone());
            headers.insert(SIGNATURE_INPUT, proof.signature_input.clone());
            headers.insert(SIGNATURE, proof.signature.clone());
        }
    }
}
