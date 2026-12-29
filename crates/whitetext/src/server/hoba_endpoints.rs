//! The well-known URIs of HOBA (RFC 7486 §6).

use std::fmt;
use std::sync::Arc;

use whitetext_core::media_type::MediaType;
use whitetext_core::{HeaderName, HeaderValue, Method, Request, RequestHead, Response};
use whitetext_core::{ResponseHead, StatusCode};
use whitetext_security::crypto::{CryptoProvider, VerifyingKey};
use whitetext_security::hoba::{
    Algorithm, KidType, MAX_REGISTRATION_LEN, Registration, WELL_KNOWN_GETCHAL, WELL_KNOWN_REGISTER,
};

use super::channel::Channel;
use super::{AuthenticatedService, HobaChallenges, Service};
use crate::body::Body;
use crate::error::ErrorKind;

/// The prefix of the URIs.
const PREFIX: &str = "/.well-known/hoba/";

/// A key that a client wants to register, from [`HobaEndpoints`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct HobaRegistration {
    /// The identifier that the client will use. If it is a
    /// [`KidType::HashedKey`], it was checked to be one of this key.
    /// Otherwise it is what the client likes.
    pub kid: String,
    /// What the identifier is.
    pub kid_type: KidType,
    /// The key, for the lookup of [`RequireHoba`](super::RequireHoba).
    pub key: Arc<dyn VerifyingKey>,
    /// The key as a DER `SubjectPublicKeyInfo`, to store it.
    pub public_key: Vec<u8>,
    /// What the client calls the device: text to show to the user, not more.
    pub device: Option<String>,
}

/// Wraps a [`Service`] with the well-known URIs of HOBA (RFC 7486 §6), for
/// clients of [`RequireHoba`](super::RequireHoba):
///
/// - `POST /.well-known/hoba/register` (§6.1) reads the form with the key,
///   checks it, and gives it with the rest of the request to `register`.
///   A form that is not one for an RSA key gets 400 (Bad Request), content
///   of another type 415 (Unsupported Media Type), and what is too long 413
///   (Content Too Large). Whether a key of less than 2048 bits is refused is
///   up to the provider; that of RustCrypto refuses it.
/// - `POST /.well-known/hoba/getchal` (§6.4) answers with a new challenge.
/// - `POST /.well-known/hoba/logout` (§6.3) goes to `inner` like other
///   requests: it needs the client's signature, so the `RequireHoba` service
///   in it ends the session of the application there. A server must not
///   resume the TLS sessions of a session that ended (§6.3), which nothing
///   here sees to: do not go by a resumed TLS session to tell who it is.
///
/// Requests to these URIs in cleartext get 403 (Forbidden), as §6 requires
/// TLS for them.
///
/// `register` answers as the application's way to register needs. It must
/// not let a key take the place of another one with the same identifier.
/// Nothing says who sent the form: any website can make a browser send one,
/// with the cookies of its user, so a key must not become one of an existing
/// account without more (§6.2). The response that completes the registration
/// has [`HOBAREG`](whitetext_security::hoba::HOBAREG) with `regok`.
///
/// ```
/// # #[cfg(feature = "rustcrypto")]
/// # fn run(secret: [u8; 32]) -> Result<(), whitetext::security::hoba::Error> {
/// use std::collections::HashMap;
/// use std::collections::hash_map::Entry;
/// use std::sync::{Arc, Mutex};
///
/// use whitetext::security::crypto::VerifyingKey;
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::security::hoba::{HOBAREG, Hobareg};
/// use whitetext::server::{HobaChallenges, HobaEndpoints, HobaRegistration, RequireHoba};
/// use whitetext::{Body, HeaderValue, Request, Response, ResponseHead, StatusCode};
///
/// let origin = "https://example.com:443";
/// let challenges = Arc::new(HobaChallenges::new(provider(), &secret, origin)?);
/// let keys: Arc<Mutex<HashMap<String, Arc<dyn VerifyingKey>>>> = Arc::default();
///
/// let known = keys.clone();
/// let service = RequireHoba::new(
///     challenges.clone(),
///     move |kid: &str| {
///         let key = known.lock().unwrap().get(kid)?.clone();
///         Some((kid.to_owned(), key))
///     },
///     |_request: Request<Body>, kid: String| async move {
///         let hello = Body::from(format!("hello, {kid}"));
///         Response::new(ResponseHead::new(StatusCode::OK), hello)
///     },
/// );
/// let register = move |_request: Request<Body>, registration: HobaRegistration| {
///     let status = match keys.lock().unwrap().entry(registration.kid) {
///         Entry::Vacant(entry) => {
///             entry.insert(registration.key);
///             StatusCode::CREATED
///         }
///         Entry::Occupied(_) => StatusCode::CONFLICT,
///     };
///     async move {
///         let mut head = ResponseHead::new(status);
///         if status == StatusCode::CREATED {
///             let done = HeaderValue::from_static(Hobareg::RegOk.as_str());
///             head.headers.insert(HOBAREG, done);
///         }
///         Response::new(head, Body::empty())
///     }
/// };
/// let service = HobaEndpoints::new(provider(), challenges, register, service);
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct HobaEndpoints<R, S> {
    inner: S,
    register: R,
    provider: &'static CryptoProvider,
    challenges: Arc<HobaChallenges>,
    channel: Channel,
}

impl<R, S> HobaEndpoints<R, S> {
    /// Adds the URIs to `inner`, with the challenges that its
    /// [`RequireHoba`](super::RequireHoba) has.
    pub fn new(
        provider: &'static CryptoProvider,
        challenges: impl Into<Arc<HobaChallenges>>,
        register: R,
        inner: S,
    ) -> Self {
        Self {
            inner,
            register,
            provider,
            challenges: challenges.into(),
            channel: Channel::default(),
        }
    }

    /// Takes the requests for which `secure` returns `true` as ones that
    /// came over TLS, besides those of this server's own TLS connections.
    ///
    /// For a server behind a reverse proxy that ends TLS and says so in a
    /// field that clients cannot write, or that only it can reach.
    pub fn secure_if<F>(mut self, secure: F) -> Self
    where
        F: Fn(&RequestHead) -> bool + Send + Sync + 'static,
    {
        self.channel.secure_if(secure);
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// A new challenge, as the content of the response.
    fn challenge(&self) -> Response<Body> {
        let Ok(issued) = self.challenges.issue() else {
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        };
        let mut head = ResponseHead::new(StatusCode::OK);
        for (name, value) in [
            (HeaderName::CONTENT_TYPE, "text/plain"),
            (HeaderName::CACHE_CONTROL, "no-store"),
        ] {
            head.headers.insert(name, HeaderValue::from_static(value));
        }
        let challenge = issued.challenge().challenge().to_owned();
        Response::new(head, Body::from(challenge))
    }

    /// The key in the form that `request` has, and the request without it.
    async fn read(
        &self,
        request: Request<Body>,
    ) -> Result<(Request<Body>, HobaRegistration), StatusCode> {
        let mut types = request.headers().get_all(HeaderName::CONTENT_TYPE);
        let is_form = types
            .next()
            .and_then(|value| MediaType::parse(value.as_bytes()).ok())
            .is_some_and(|media| media.essence() == MediaType::APPLICATION_FORM_URLENCODED);
        if !is_form || types.next().is_some() {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        drop(types);
        let (head, body) = request.into_parts();
        let form = body.collect_limited(MAX_REGISTRATION_LEN).await;
        let form = form.map_err(|error| match error.kind() {
            ErrorKind::BodyTooLarge => StatusCode::CONTENT_TOO_LARGE,
            _ => StatusCode::BAD_REQUEST,
        })?;
        let bad = |_| StatusCode::BAD_REQUEST;
        let registration = Registration::parse(&form).map_err(bad)?;
        let registration = HobaRegistration {
            kid: registration.checked_kid(self.provider).map_err(bad)?,
            kid_type: registration.kid_type(),
            key: registration
                .key(self.provider, Algorithm::RsaSha256)
                .map_err(bad)?
                .into(),
            public_key: registration.public_key().to_vec(),
            device: registration.device().map(str::to_owned),
        };
        Ok((Request::new(head, Body::empty()), registration))
    }
}

fn status(status: StatusCode) -> Response<Body> {
    Response::new(ResponseHead::new(status), Body::empty())
}

impl<R, S> Service for HobaEndpoints<R, S>
where
    R: AuthenticatedService<HobaRegistration>,
    S: Service,
{
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        let path = request.head.path.as_ref().map_or("", |path| path.path());
        if !path.starts_with(PREFIX) {
            return self.inner.call(request).await;
        }
        if !self.channel.is_secure(&request) {
            return status(StatusCode::FORBIDDEN);
        }
        let register = path == WELL_KNOWN_REGISTER;
        if !register && path != WELL_KNOWN_GETCHAL {
            return self.inner.call(request).await;
        }
        if request.head.method != Method::POST {
            let mut response = status(StatusCode::METHOD_NOT_ALLOWED);
            let post = HeaderValue::from_static("POST");
            response.headers_mut().insert(HeaderName::ALLOW, post);
            return response;
        }
        if !register {
            return self.challenge();
        }
        match self.read(request).await {
            Ok((request, registration)) => self.register.call(request, registration).await,
            Err(refused) => status(refused),
        }
    }
}

impl<R, S: fmt::Debug> fmt::Debug for HobaEndpoints<R, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HobaEndpoints")
            .field("inner", &self.inner)
            .field("challenges", &self.challenges)
            .finish_non_exhaustive()
    }
}
