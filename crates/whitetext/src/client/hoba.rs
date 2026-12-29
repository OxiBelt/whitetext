//! An authenticator for HOBA (RFC 7486).

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use whitetext_core::auth::Credentials;
use whitetext_core::media_type::MediaType;
use whitetext_core::{
    HeaderName, HeaderValue, Method, Request, RequestHead, Response, StatusCode, Uri,
};
use whitetext_security::crypto::{CryptoProvider, SigningKey};
use whitetext_security::hoba::{
    Algorithm, ClientResult, Error, HobaChallenge, MAX_FIELD_LEN, Registration, WELL_KNOWN_GETCHAL,
    WELL_KNOWN_LOGOUT, WELL_KNOWN_REGISTER, hashed_kid, parse_getchal_body, to_be_signed,
};

use super::Client;
use super::auth::{AuthError, AuthSession, Authenticator, Completed, Unauthorized};
use super::space::ProtectionSpace;
use crate::body::Body;
use crate::error::ErrorKind;

/// Answers HOBA challenges (RFC 7486) of one [`ProtectionSpace`] with
/// signatures of a key that the client has for that space only.
///
/// The server knows the public key by its identifier (`kid`), from a
/// registration before (§6.1). A key is an RSA key of 2048 bits or more, for
/// PKCS #1 v1.5 signatures with SHA-256. Use one per origin and realm, not
/// more: the key is what tells the client apart, and with one key everywhere
/// servers could tell each other who it is (§8.1).
///
/// The first challenge is answered whose request went to the origin of the
/// space and whose realm is the space's (any realm of the origin if the
/// space has none). A request answers one challenge: a `401` after that
/// goes to the caller. The body of a request answered again must be held in
/// memory. The signature is made in the task of the request, which takes an
/// RSA key a millisecond or a few.
///
/// The server gets the same identifier each time, and a signature is good
/// for the time that the challenge allows, so the authenticator answers only
/// for an `https` origin unless
/// [`allow_insecure_http`](Self::allow_insecure_http) says otherwise.
/// Nothing in HOBA says who the server is: that is what TLS is for.
///
/// ```no_run
/// # #[cfg(feature = "rustcrypto")]
/// # async fn run(pkcs8: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::client::{Client, HobaAuthenticator, ProtectionSpace};
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::security::crypto::{PrivateKeyFormat, SignatureAlgorithm};
///
/// let scheme = provider().signature(SignatureAlgorithm::RsaPkcs1v15Sha256)?;
/// let key = scheme.signing_key(PrivateKeyFormat::Pkcs8Der, pkcs8)?;
/// let space = ProtectionSpace::new("https://example.com")?;
/// let client = Client::builder()
///     .authenticator(HobaAuthenticator::new(provider(), space, key)?)
///     .build();
/// let response = client.get("https://example.com/notes").await?;
/// # Ok(())
/// # }
/// ```
pub struct HobaAuthenticator {
    provider: &'static CryptoProvider,
    space: ProtectionSpace,
    key: Arc<dyn SigningKey>,
    kid: String,
    allow_insecure_http: bool,
    preemptive: bool,
    /// Credentials that the server accepted and will for a while.
    kept: Mutex<Option<Kept>>,
}

/// Credentials for more than one request.
struct Kept {
    credentials: Credentials,
    until: Instant,
}

impl HobaAuthenticator {
    /// An authenticator that signs with `key` for `space`. The identifier
    /// of the key is [`hashed_kid`].
    ///
    /// Fails if the key is not one for HOBA, and if the provider lacks
    /// SHA-256.
    pub fn new(
        provider: &'static CryptoProvider,
        space: ProtectionSpace,
        key: impl Into<Arc<dyn SigningKey>>,
    ) -> Result<Self, Error> {
        let key = key.into();
        let kid = hashed_kid(provider, &*key.verifying_key())?;
        let algorithm = Algorithm::from_signature_algorithm(key.algorithm())
            .ok_or(Error::UnsupportedAlgorithm)?;
        to_be_signed("a", algorithm, &space.serialized(), None, &kid, "a")?;
        Ok(Self {
            provider,
            space,
            key,
            kid,
            allow_insecure_http: false,
            preemptive: false,
            kept: Mutex::new(None),
        })
    }

    /// The identifier that the server knows the key by, if it is another
    /// one. Fails if it is not in base64url.
    pub fn with_kid(mut self, kid: impl Into<String>) -> Result<Self, Error> {
        let kid = kid.into();
        to_be_signed("a", Algorithm::RsaSha256, "a://a:0", None, &kid, "a")?;
        self.kid = kid;
        Ok(self)
    }

    /// Whether the credentials may be used with an `http` origin (default
    /// `false`). Without TLS, who sees them can use them for the time that
    /// the challenge allows, and follow the user by the key.
    pub fn allow_insecure_http(mut self, allowed: bool) -> Self {
        self.allow_insecure_http = allowed;
        self
    }

    /// Whether to send credentials that the server accepted with the next
    /// requests to the space too, before it asks (default `false`), if its
    /// challenge allows more than one signature (`max-age`). They go for
    /// half of that time, and then a challenge is answered again.
    pub fn preemptive(mut self, preemptive: bool) -> Self {
        self.preemptive = preemptive;
        self
    }

    /// The protection space the key is for.
    pub fn space(&self) -> &ProtectionSpace {
        &self.space
    }

    /// The identifier of the key.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The credentials that answer `challenge` of the space, for a request
    /// that is sent with them at once, such as with a challenge of
    /// `/.well-known/hoba/getchal` (§6.4).
    pub fn answer(&self, challenge: &HobaChallenge) -> Result<Credentials, Error> {
        let origin = self.space.serialized();
        ClientResult::sign(self.provider, &*self.key, &self.kid, &origin, challenge)?
            .to_credentials()
    }

    fn kept(&self) -> std::sync::MutexGuard<'_, Option<Kept>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Authenticator for HobaAuthenticator {
    fn allows_insecure_http(&self) -> bool {
        self.allow_insecure_http
    }

    fn respond(&self, unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        HobaSession::new(self).respond(unauthorized)
    }

    fn session(&self, _request: &RequestHead) -> Option<Box<dyn AuthSession + '_>> {
        Some(Box::new(HobaSession::new(self)))
    }
}

/// The authentication of one request by a [`HobaAuthenticator`].
struct HobaSession<'a> {
    authenticator: &'a HobaAuthenticator,
    /// When the request was made.
    started: Instant,
    answered: bool,
    /// What went out before the server asked.
    kept: Option<Credentials>,
    /// The answer, if it is good for more than one request.
    answer: Option<Kept>,
}

impl<'a> HobaSession<'a> {
    fn new(authenticator: &'a HobaAuthenticator) -> Self {
        Self {
            authenticator,
            started: Instant::now(),
            answered: false,
            kept: None,
            answer: None,
        }
    }
}

impl AuthSession for HobaSession<'_> {
    fn initial(&mut self, request: &RequestHead) -> Option<Credentials> {
        let auth = self.authenticator;
        // The realm of the target is not known: a server that wants a key of
        // another one asks.
        let realm = auth.space.realm();
        if !auth.space.admits(request, realm, auth.allow_insecure_http) {
            return None;
        }
        let kept = auth.kept();
        let kept = kept.as_ref().filter(|kept| self.started < kept.until)?;
        self.kept = Some(kept.credentials.clone());
        self.kept.clone()
    }

    fn respond(&mut self, unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        if std::mem::replace(&mut self.answered, true) {
            return None;
        }
        let auth = self.authenticator;
        let challenge = unauthorized
            .challenges
            .iter()
            .filter_map(|challenge| HobaChallenge::parse(challenge).ok())
            .find(|challenge| {
                auth.space.admits(
                    unauthorized.request,
                    challenge.realm(),
                    auth.allow_insecure_http,
                )
            })?;
        let credentials = auth.answer(&challenge).ok()?;
        if auth.preemptive && challenge.max_age() > 0 {
            // Counted from before the server made the challenge.
            let time = Duration::from_secs(challenge.max_age().into()) / 2;
            self.answer = self.started.checked_add(time).map(|until| Kept {
                credentials: credentials.clone(),
                until,
            });
        }
        Some(credentials)
    }

    fn finish(&mut self, completed: &Completed<'_>) -> Result<(), AuthError> {
        let refused = completed.response.status == StatusCode::UNAUTHORIZED;
        let from_server = !completed.from_cache || completed.revalidated.is_some();
        if !from_server {
            return Ok(());
        }
        let mut kept = self.authenticator.kept();
        if self.answered {
            // `None` if the server refused what was kept, and gave nothing
            // to keep instead.
            *kept = self.answer.take().filter(|_| !refused);
        } else if refused && kept.as_ref().map(|kept| &kept.credentials) == self.kept.as_ref() {
            // The challenge could not be answered: the body is streamed.
            *kept = None;
        }
        Ok(())
    }
}

impl fmt::Debug for HobaAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HobaAuthenticator")
            .field("space", &self.space)
            .field("kid", &self.kid)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("preemptive", &self.preemptive)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Registers a key at `origin`, such as `https://example.com` (RFC 7486
    /// §6.1).
    ///
    /// Registrations can take more than this request, such as a page to fill
    /// in: the key is good once
    /// [`Hobareg::of_response`](whitetext_security::hoba::Hobareg::of_response)
    /// says so of a response.
    ///
    /// Fails with [`ErrorKind::InvalidUri`] if `origin` is no origin, and
    /// with [`ErrorKind::InsecureCredentials`] if the request would go out in
    /// cleartext to another host (§6), unless
    /// [`Builder::allow_insecure_credentials`](super::Builder::allow_insecure_credentials)
    /// allows it.
    ///
    /// ```no_run
    /// # async fn run(
    /// #     client: whitetext::client::Client,
    /// #     key: &dyn whitetext::security::crypto::SigningKey,
    /// # ) -> Result<(), Box<dyn std::error::Error>> {
    /// use whitetext::security::hoba::{Hobareg, Registration};
    ///
    /// let registration = Registration::new(&*key.verifying_key())?.with_device("laptop")?;
    /// let response = client
    ///     .hoba_register("https://example.com", &registration)
    ///     .await?;
    /// if Hobareg::of_response(response.status(), response.headers()) == Some(Hobareg::RegOk) {
    ///     // Requests can use a `HobaAuthenticator` with the key now.
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn hoba_register(
        &self,
        origin: &str,
        registration: &Registration,
    ) -> Result<Response<Body>, crate::Error> {
        let form = Body::from(registration.encode());
        self.hoba_post(origin, WELL_KNOWN_REGISTER, form).await
    }

    /// Asks `origin` for a challenge to sign before a request needs one (RFC
    /// 7486 §6.4), or `None` if it gives none.
    ///
    /// The server does not say how long it lasts, nor for which realm it is:
    /// the caller knows from an earlier challenge.
    /// [`HobaAuthenticator::answer`] signs it. Fails as
    /// [`hoba_register`](Self::hoba_register) does.
    pub async fn hoba_challenge(&self, origin: &str) -> Result<Option<String>, crate::Error> {
        let response = self
            .hoba_post(origin, WELL_KNOWN_GETCHAL, Body::empty())
            .await?;
        if !response.status().is_success() {
            return Ok(None);
        }
        // There may be whitespace too.
        let body = response.body.collect_limited(2 * MAX_FIELD_LEN).await?;
        Ok(parse_getchal_body(&body).ok())
    }

    /// Logs out at `origin` (RFC 7486 §6.3), with the authenticator of the
    /// client.
    ///
    /// Cookies of the session are for the server to take back, or for the
    /// caller to remove. Fails as [`hoba_register`](Self::hoba_register)
    /// does.
    pub async fn hoba_logout(&self, origin: &str) -> Result<Response<Body>, crate::Error> {
        self.hoba_post(origin, WELL_KNOWN_LOGOUT, Body::empty())
            .await
    }

    async fn hoba_post(
        &self,
        origin: &str,
        path: &str,
        body: Body,
    ) -> Result<Response<Body>, crate::Error> {
        let origin = ProtectionSpace::new(origin)?.serialized();
        let uri = Uri::from_bytes(format!("{origin}{path}").as_bytes());
        let uri = uri.map_err(|_| ErrorKind::InvalidUri)?;
        let mut head = RequestHead::from_uri(Method::POST, uri);
        if !body.is_empty() {
            head.headers.insert(
                HeaderName::CONTENT_TYPE,
                HeaderValue::from_static(MediaType::APPLICATION_FORM_URLENCODED),
            );
        }
        // Sensitive, so that a redirect does not take the request to where
        // it would go out in cleartext either.
        let mut accept = HeaderValue::from_static("*/*");
        accept.set_sensitive(true);
        head.headers.insert(HeaderName::ACCEPT, accept);
        // Over TLS, if the client knows that the host wants it.
        self.protect(&mut head)?;
        self.request(Request::new(head, body)).await
    }
}
