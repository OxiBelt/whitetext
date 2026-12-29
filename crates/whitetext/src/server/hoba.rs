//! A service that requires HOBA authentication (RFC 7486).

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use whitetext_core::auth::Challenge;
use whitetext_core::origin::Origin;
use whitetext_core::uri::Reference;
use whitetext_core::{Request, RequestHead, Response, ResponseHead, StatusCode};
use whitetext_security::crypto::{CryptoError, CryptoProvider, HashAlgorithm, VerifyingKey};
use whitetext_security::hoba::{
    Algorithm, ChallengeKey, ClientResult, Error, HobaChallenge, IssuedChallenge, to_be_signed,
};

use super::Service;
use super::auth::{self, AuthenticatedService};
use super::nonces::Nonces;
use crate::body::Body;

/// How long a challenge for one signature lasts by default.
const DEFAULT_LIFETIME: Duration = Duration::from_secs(60);

/// How many used challenges a server remembers by default.
const DEFAULT_MAX_USED: usize = 65_536;

/// The HOBA challenges of a server (RFC 7486), which it makes for
/// [`RequireHoba`] and knows again when a client signs one.
///
/// By default a challenge takes one signature, within a minute. The server
/// keeps only the challenges that were used, until they expire. If there are
/// too many ([`max_used`](Self::max_used)), it refuses the oldest ones that
/// nobody used yet: their clients get a new one.
///
/// Servers that share the secret and the settings accept the challenges of
/// each other, but each only knows which ones it has seen used itself. So
/// does a server that starts again with the same secret: a signature from
/// before is accepted once more until its challenge expires. A new secret at
/// each start avoids that.
pub struct HobaChallenges {
    provider: &'static CryptoProvider,
    key: ChallengeKey,
    origin: String,
    realm: Option<Vec<u8>>,
    max_age: u32,
    lifetime: Duration,
    used: Mutex<Nonces>,
}

impl HobaChallenges {
    /// Challenges for `origin`, as clients see it, with the port:
    /// `https://example.com:443`. The signature covers the origin, so that
    /// one made for another server is of no use here.
    ///
    /// `secret` is at least 32 random octets, which make challenges that
    /// others cannot. With a new one at each start, which is best for a
    /// server of its own, clients that were about to answer get a new
    /// challenge.
    ///
    /// Fails if the origin or the secret is not that, and if the provider
    /// lacks SHA-256.
    pub fn new(
        provider: &'static CryptoProvider,
        secret: &[u8],
        origin: impl Into<String>,
    ) -> Result<Self, Error> {
        let origin = origin.into();
        to_be_signed("a", Algorithm::RsaSha256, &origin, None, "a", "a")?;
        Ok(Self {
            provider,
            key: ChallengeKey::new(provider, secret)?,
            origin,
            realm: None,
            max_age: 0,
            lifetime: DEFAULT_LIFETIME,
            used: Mutex::new(Nonces::new(DEFAULT_MAX_USED)),
        })
    }

    /// Names the protection space (default: none). A client has another key
    /// for another realm. Fails if a header field cannot hold it.
    pub fn realm(mut self, realm: impl Into<Vec<u8>>) -> Result<Self, Error> {
        let realm = realm.into();
        HobaChallenge::with_challenge("a", 0)?.with_realm(&realm)?;
        self.realm = Some(realm);
        Ok(self)
    }

    /// For how many seconds signatures of a challenge are accepted, any
    /// number of them (default 0: one signature only).
    ///
    /// This saves clients a round trip for each request, but whoever sees a
    /// signature can send it again until then, like a bearer token. There is
    /// no reason for more than a few minutes (§8).
    pub fn max_age(mut self, seconds: u32) -> Self {
        self.max_age = seconds;
        self
    }

    /// How long a client has to answer a challenge that takes one signature
    /// (default: a minute).
    pub fn lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// How many used challenges are remembered (default 65,536, at least
    /// one), of about 150 octets each.
    pub fn max_used(mut self, max: usize) -> Self {
        self.used = Mutex::new(Nonces::new(max));
        self
    }

    /// Whether the request went to the host and port of the origin.
    fn is_for(&self, head: &RequestHead) -> bool {
        let Ok(own) = Origin::parse(self.origin.as_bytes()) else {
            return false;
        };
        let (Some(scheme), Some(authority)) = (own.scheme(), &head.authority) else {
            return false;
        };
        let asked = format!("{}://{}", scheme.as_str(), authority.as_str());
        Reference::parse(asked.as_bytes()).is_ok_and(|asked| own.contains(&asked))
    }

    /// A new challenge.
    pub(super) fn issue(&self) -> Result<IssuedChallenge, Error> {
        self.key.issue(now(), self.max_age, self.realm.as_deref())
    }

    /// Whether `result` is a signature with `key` of a challenge of this
    /// server that can still be used, which it then was.
    fn verify(&self, result: &ClientResult, key: &dyn VerifyingKey) -> Result<(), Error> {
        let now = now();
        let realm = self.realm.as_deref();
        let issued = self
            .key
            .restore(result.challenge(), now, self.max_age, realm)?;
        let issued_at = issued.issued_at();
        let lifetime = self.lifetime.as_secs();
        if issued
            .verify(result, key, &self.origin, now, lifetime)?
            .is_some()
        {
            return Ok(());
        }
        let hash = self.provider.hash(HashAlgorithm::Sha256)?;
        let hash = hash.hash(result.challenge().as_bytes());
        let hash: [u8; 32] = hash
            .as_bytes()
            .try_into()
            .map_err(|_| Error::Crypto(CryptoError::Unsupported))?;
        let seconds = |time: u64| i64::try_from(time).unwrap_or(i64::MAX);
        // All keys together: a challenge takes one signature of any.
        let oldest = seconds(now.saturating_sub(lifetime));
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        if used.insert(b"", hash, seconds(issued_at), oldest) {
            Ok(())
        } else {
            Err(Error::ChallengeMismatch)
        }
    }
}

impl fmt::Debug for HobaChallenges {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let realm = self.realm.as_ref();
        f.debug_struct("HobaChallenges")
            .field("origin", &self.origin)
            .field("realm", &realm.map(|r| r.escape_ascii().to_string()))
            .field("max_age", &self.max_age)
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

/// Seconds since 1970, which servers that share a secret agree on.
fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |now| now.as_secs())
}

/// Wraps an [`AuthenticatedService`] so that it gets only the requests of
/// clients that signed a challenge with a key that the server knows (HOBA,
/// RFC 7486).
///
/// `lookup` finds the key with an identifier (`kid`) and whose it is. The
/// service gets the latter with the request. It is called in the task of the
/// request, before the signature is checked, for whatever identifier a
/// client sends.
///
/// A request without credentials, with those of another scheme, with a
/// challenge that is not this server's, expired or used, or with a key that
/// is not known or did not sign it gets 401 (Unauthorized) with a new
/// challenge; malformed credentials get 400 (Bad Request).
///
/// A request whose host and port are not those of the origin that the
/// signature covers gets 401 with a new challenge too (§3), unless
/// [`any_host`](Self::any_host) is on: a server of several origins needs one
/// wrapper for each. The scheme is not compared, since a proxy in front may
/// have taken the TLS off.
///
/// A client that gets 425 (Too Early) sends the same request again
/// (RFC 8470 §5.2), with the same signature, whose challenge is used then:
/// a [`RejectEarlyData`](super::RejectEarlyData) goes around this wrapper,
/// not into it.
///
/// Use it over TLS: the identifier of a key is the same each time, and the
/// signature covers neither the method and target nor the content (§8.1).
/// Keys are registered before (§6.1), as the application sees fit.
///
/// ```
/// # #[cfg(feature = "rustcrypto")]
/// # fn run(
/// #     key: std::sync::Arc<dyn whitetext::security::crypto::VerifyingKey>,
/// #     secret: [u8; 32],
/// # ) -> Result<(), whitetext::security::hoba::Error> {
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::server::{HobaChallenges, RequireHoba};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let challenges = HobaChallenges::new(provider(), &secret, "https://example.com:443")?;
/// let service = RequireHoba::new(
///     challenges,
///     // A database, or a map that the registration writes to.
///     move |kid: &str| (kid == "a2V5").then(|| ("ada".to_owned(), key.clone())),
///     |_request: Request<Body>, user: String| async move {
///         let hello = Body::from(format!("hello, {user}"));
///         Response::new(ResponseHead::new(StatusCode::OK), hello)
///     },
/// );
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct RequireHoba<S, F> {
    inner: S,
    lookup: F,
    challenges: Arc<HobaChallenges>,
    any_host: bool,
}

impl<S, F> RequireHoba<S, F> {
    /// Lets requests signed with the keys that `lookup` finds through to
    /// `inner`.
    pub fn new(challenges: impl Into<Arc<HobaChallenges>>, lookup: F, inner: S) -> Self {
        Self {
            inner,
            lookup,
            challenges: challenges.into(),
            any_host: false,
        }
    }

    /// Whether requests to any host are accepted with a signature for the
    /// origin of the challenges (default no). This is for a proxy in front
    /// that changes `Host`, which then has to see to it that only requests
    /// to that origin come here.
    pub fn any_host(mut self, any: bool) -> Self {
        self.any_host = any;
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Asks for a signature of a new challenge.
    fn challenge(&self) -> Response<Body> {
        let challenge = self.challenges.issue();
        let challenge: Result<Challenge, _> = challenge.and_then(|c| c.to_challenge());
        match challenge {
            Ok(challenge) => auth::challenge(StatusCode::UNAUTHORIZED, &[challenge]),
            // The random source failed.
            Err(_) => status(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
}

fn status(status: StatusCode) -> Response<Body> {
    Response::new(ResponseHead::new(status), Body::empty())
}

impl<S, F, I> Service for RequireHoba<S, F>
where
    S: AuthenticatedService<I>,
    F: Fn(&str) -> Option<(I, Arc<dyn VerifyingKey>)> + Send + Sync + 'static,
    I: Send + 'static,
{
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        let credentials = match auth::authorization(request.headers()) {
            Ok(Some(credentials)) => credentials,
            Ok(None) => return self.challenge(),
            Err(()) => return status(StatusCode::BAD_REQUEST),
        };
        let result = match ClientResult::from_credentials(&credentials) {
            Ok(result) => result,
            Err(Error::NotHoba) => return self.challenge(),
            Err(_) => return status(StatusCode::BAD_REQUEST),
        };
        if !self.any_host && !self.challenges.is_for(&request.head) {
            return self.challenge();
        }
        let Some((identity, key)) = (self.lookup)(result.kid()) else {
            return self.challenge();
        };
        match self.challenges.verify(&result, &*key) {
            Ok(()) => self.inner.call(request, identity).await,
            // A key that HOBA cannot use, or what the provider lacks.
            Err(Error::UnsupportedAlgorithm | Error::Crypto(_)) => {
                status(StatusCode::INTERNAL_SERVER_ERROR)
            }
            Err(_) => self.challenge(),
        }
    }
}

impl<S: fmt::Debug, F> fmt::Debug for RequireHoba<S, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequireHoba")
            .field("inner", &self.inner)
            .field("challenges", &self.challenges)
            .finish_non_exhaustive()
    }
}
