//! Verifying the requests of agents.

use std::collections::HashMap;
use std::fmt;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use whitetext_core::sf::Key;
use whitetext_core::{Authority, HeaderMap, HeaderValue, Request, Scheme};
use whitetext_security::crypto::CryptoProvider;
use whitetext_security::digest_fields::{CONTENT_DIGEST, DigestHasher, IntegrityField};
use whitetext_security::jwk::Jwk;
use whitetext_security::signatures::{self, Algorithm, ComponentId, Config, Verified};
use whitetext_security::web_bot_auth::{AgentUrl, BotPolicy, Claim, Error, accept_signature, read};

#[cfg(all(feature = "h1", feature = "tls"))]
use super::Directories;
use crate::body::Body;
use crate::clock;
use crate::integrity::Integrity;
use crate::message_signatures::{MessageSignatureError, Target, random_nonce};

/// Verifies the signatures of agents in requests, with the keys that the
/// agents publish and those that it is given.
///
/// It accepts signatures as [`BotPolicy`] does, by default those of requests
/// that came over TLS. `server::VerifyBots` has it verify all requests of a
/// service. **Say which hosts are those of this server** with
/// [`authorities`](Self::authorities), unless it refuses requests for others
/// anyway: any other server that the agent visits can pass on what it got.
///
/// ```
/// # #[cfg(feature = "rustcrypto")]
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::security::jwk::Jwk;
/// use whitetext::web_bot_auth::BotVerifier;
/// use whitetext::{Authority, Body, Method, Request, RequestHead, Uri};
///
/// # let jwk = r#"{"kty":"OKP","crv":"Ed25519",
/// #     "x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}"#;
/// let verifier = BotVerifier::new(provider())
///     .authorities([Authority::from_bytes(b"example.com")?])
///     // Next to this, `directories` has the keys of others fetched.
///     .known_key(Jwk::parse(jwk.as_bytes())?)?;
/// # let uri = Uri::from_bytes(b"https://example.com/news")?;
/// # let request = Request::new(RequestHead::from_uri(Method::GET, uri), Body::empty());
/// let (request, bots) = verifier.verify_request(request).await;
/// match bots.verified().next() {
///     Some(bot) => println!("{} asks for {:?}", bot.identity(), request.head.path),
///     None => println!("not known to be from any agent"),
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct BotVerifier {
    provider: &'static CryptoProvider,
    policy: BotPolicy,
    target: Target,
    label: Key,
    max_signatures: usize,
    known: HashMap<String, Jwk>,
    #[cfg(all(feature = "h1", feature = "tls"))]
    directories: Option<Directories>,
}

impl BotVerifier {
    /// Verifies signatures with `provider`, but knows no keys yet.
    #[allow(clippy::expect_used)]
    pub fn new(provider: &'static CryptoProvider) -> Self {
        Self {
            provider,
            policy: BotPolicy::new(0),
            target: Target::default(),
            label: Key::new("bot").expect("a valid key"),
            max_signatures: 4,
            known: HashMap::new(),
            #[cfg(all(feature = "h1", feature = "tls"))]
            directories: None,
        }
    }

    /// Gets the keys of agents from `directories`.
    #[cfg(all(feature = "h1", feature = "tls"))]
    pub fn directories(mut self, directories: Directories) -> Self {
        self.directories = Some(directories);
        self
    }

    /// Also accepts signatures by `key`, which the caller has from the agent
    /// itself, where the agent names no URL or the URL does not provide the
    /// key. They are then of the key ([`BotIdentity::Key`]), whatever URL
    /// the request has (§6.10 of the draft).
    pub fn known_key(mut self, key: Jwk) -> Result<Self, Error> {
        self.known.insert(key.thumbprint(self.provider)?, key);
        Ok(self)
    }

    /// Accepts signatures of requests for `authorities` only
    /// ([`BotPolicy::with_authorities`]).
    pub fn authorities(mut self, authorities: impl IntoIterator<Item = Authority>) -> Self {
        let authorities: Vec<Authority> = authorities.into_iter().collect();
        self.policy = self.policy.with_authorities(&authorities);
        self
    }

    /// Requires signatures to cover `components` too. The draft only asks for
    /// the host: such a signature is good for any request to it until it
    /// expires. Every request must have a component that is required.
    pub fn required(mut self, components: impl IntoIterator<Item = ComponentId>) -> Self {
        self.policy = components
            .into_iter()
            .fold(self.policy, BotPolicy::with_required);
        self
    }

    /// Refuses signatures from longer ago than `age`, also if they have not
    /// expired (default 24 hours).
    pub fn max_age(mut self, age: Duration) -> Self {
        self.policy = self.policy.with_max_age(age.as_secs());
        self
    }

    /// How far ahead the clocks of agents may be (default 1 minute).
    pub fn max_skew(mut self, skew: Duration) -> Self {
        self.policy = self.policy.with_max_skew(skew.as_secs());
        self
    }

    /// Accepts signatures of `algorithms` only (default: all with a public
    /// key).
    pub fn algorithms(mut self, algorithms: &[Algorithm]) -> Self {
        self.policy = self.policy.with_algorithms(algorithms);
        self
    }

    /// Whether to accept `Signature-Agent` in the form of earlier drafts
    /// (default no, [`BotPolicy::with_legacy_agent`]).
    pub fn legacy_agent(mut self, accept: bool) -> Self {
        self.policy = self.policy.with_legacy_agent(accept);
        self
    }

    /// Whether to accept signatures of requests that did not come over TLS
    /// (default no, [`BotPolicy::with_cleartext`]). A server behind a gateway
    /// that did take them over TLS says so with [`scheme`](Self::scheme)
    /// instead.
    pub fn cleartext(mut self, accept: bool) -> Self {
        self.policy = self.policy.with_cleartext(accept);
        self
    }

    /// Whether to accept the example keys of RFCs (default no,
    /// [`BotPolicy::with_test_keys`]).
    pub fn test_keys(mut self, accept: bool) -> Self {
        self.policy = self.policy.with_test_keys(accept);
        self
    }

    /// How many signatures of a request to verify at most (default 4). Each
    /// can have a directory fetched. Others stay unverified.
    pub fn max_signatures(mut self, max: usize) -> Self {
        self.max_signatures = max;
        self
    }

    /// The scheme of the requests as the client sees it, on a server that a
    /// gateway forwards them to.
    pub fn scheme(mut self, scheme: Scheme) -> Self {
        self.target.scheme = Some(scheme);
        self
    }

    /// The authority of the requests as the client sees it, whatever they
    /// say: a signature for another one is then invalid.
    pub fn authority(mut self, authority: Authority) -> Self {
        self.target.authority = Some(authority);
        self
    }

    /// The label under which to ask for signatures (default `bot`).
    pub fn label(mut self, label: Key) -> Self {
        self.label = label;
        self
    }

    /// The types of Structured Fields and the bounds of the sans-I/O layer.
    pub fn config(mut self, config: Config) -> Self {
        self.policy = self.policy.with_config(config);
        self
    }

    /// The `Accept-Signature` with which a response asks for a signature that
    /// the verifier accepts (§5.3), with a new random nonce if `with_nonce`.
    pub fn accept_signature(&self, with_nonce: bool) -> Result<HeaderValue, MessageSignatureError> {
        let nonce = match with_nonce {
            true => Some(random_nonce(self.provider)?),
            false => None,
        };
        let components = self.policy.required().iter().cloned();
        let field = accept_signature(self.label.clone(), components, nonce.as_deref())?;
        Ok(field)
    }

    /// Verifies the signatures of agents in `request`, which may take as long
    /// as fetching a directory does.
    ///
    /// If a verified signature covers the content
    /// ([`VerifiedBot::covers_content`]), the body of the returned request
    /// ends with an error if the content is not what was signed.
    pub async fn verify_request(&self, request: Request<Body>) -> (Request<Body>, Bots) {
        let policy = self.policy.clone().with_now(clock::now().unix_secs());
        let claims = match read(&self.target.context(&request.head), &policy) {
            Ok(claims) => claims,
            Err(error) => {
                let bots = Bots {
                    checks: Vec::new(),
                    malformed: Some(error),
                };
                return (request, bots);
            }
        };
        let mut left = self.max_signatures;
        let mut keys: Vec<KeyFuture<'_>> = Vec::with_capacity(claims.len());
        for (_, claim) in &claims {
            // What is invalid needs no key.
            let Ok(claim) = claim else { continue };
            keys.push(match left {
                0 => Box::pin(async { Err(KeyUnavailable::TooMany) }),
                _ => Box::pin(self.find_key(claim)),
            });
            left = left.saturating_sub(1);
        }
        let mut keys = all(keys).await.into_iter();
        let has_content = request.body.length() != Some(0);
        let mut checks = Vec::with_capacity(claims.len());
        for (label, claim) in claims {
            let (claim, outcome) = match claim {
                Err(error) => (None, BotOutcome::Invalid(error)),
                Ok(claim) => {
                    let outcome = match keys.next().unwrap_or(Err(KeyUnavailable::TooMany)) {
                        Ok((identity, key)) => {
                            let context = self.target.context(&request.head);
                            claim
                                .verify(&context, &key, self.provider, &policy)
                                .and_then(|verified| {
                                    self.verified(
                                        identity,
                                        verified,
                                        &request.head.headers,
                                        has_content,
                                    )
                                })
                                .map_or_else(BotOutcome::Invalid, BotOutcome::Verified)
                        }
                        Err(why) => BotOutcome::Unverified(why),
                    };
                    (Some(claim), outcome)
                }
            };
            checks.push(BotCheck {
                label,
                claim,
                outcome,
            });
        }
        let bots = Bots {
            checks,
            malformed: None,
        };
        let request = match has_content && bots.verified().any(VerifiedBot::covers_content) {
            true => Integrity::new(self.provider)
                .require(IntegrityField::Content)
                .verify_request(request),
            false => request,
        };
        (request, bots)
    }

    /// The key of `claim` and whose it is.
    async fn find_key(&self, claim: &Claim) -> Result<(BotIdentity, Jwk), KeyUnavailable> {
        let keyid = claim.keyid();
        let why = match claim.agent() {
            None => KeyUnavailable::NoAgent,
            Some(agent) => match self.fetch_key(agent, keyid).await {
                Ok(key) => return Ok((BotIdentity::Agent(agent.clone()), key)),
                Err(why) => why,
            },
        };
        match self.known.get(keyid) {
            Some(key) => Ok((BotIdentity::Key(keyid.to_owned()), key.clone())),
            None => Err(why),
        }
    }

    #[cfg(all(feature = "h1", feature = "tls"))]
    async fn fetch_key(&self, agent: &AgentUrl, keyid: &str) -> Result<Jwk, KeyUnavailable> {
        match &self.directories {
            Some(directories) => directories.key(agent, keyid).await,
            None => Err(KeyUnavailable::NotAllowed),
        }
    }

    #[cfg(not(all(feature = "h1", feature = "tls")))]
    async fn fetch_key(&self, _: &AgentUrl, _: &str) -> Result<Jwk, KeyUnavailable> {
        Err(KeyUnavailable::NotAllowed)
    }

    /// The agent with the `verified` signature. Fails if the signature covers
    /// content that the message does not have: a service might never read to
    /// the end of nothing, and not notice that the content was cut off.
    fn verified(
        &self,
        identity: BotIdentity,
        verified: Verified,
        headers: &HeaderMap,
        has_content: bool,
    ) -> Result<VerifiedBot, Error> {
        // In the header section, since the trailers are not signed.
        let covered = verified
            .params()
            .components()
            .contains(&ComponentId::header(&CONTENT_DIGEST));
        let digest = IntegrityField::Content
            .from_headers(headers)
            .and_then(Result::ok)
            .filter(|_| covered)
            // Not if it has no digest that can be checked.
            .and_then(|field| {
                let hasher = DigestHasher::for_field(self.provider, &field).ok()?;
                Some((field, hasher))
            });
        let covers_content = digest.is_some();
        if let Some((field, hasher)) = digest
            && !has_content
            && field.verify(&hasher.finish()).is_err()
        {
            return Err(signatures::Error::BadSignature.into());
        }
        Ok(VerifiedBot {
            identity,
            signature: verified,
            covers_content,
        })
    }

    #[cfg(feature = "h1")]
    pub(crate) fn provider(&self) -> &'static CryptoProvider {
        self.provider
    }

    /// How long after its creation a signature passes, in seconds.
    #[cfg(feature = "h1")]
    pub(crate) fn longest_age(&self) -> u64 {
        self.policy.max_age()
    }
}

type KeyFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(BotIdentity, Jwk), KeyUnavailable>> + Send + 'a>>;

/// What each of `futures` gives, which run at the same time.
async fn all(mut futures: Vec<KeyFuture<'_>>) -> Vec<Result<(BotIdentity, Jwk), KeyUnavailable>> {
    let mut results: Vec<_> = futures.iter().map(|_| None).collect();
    poll_fn(|cx| {
        let mut pending = false;
        for (future, result) in futures.iter_mut().zip(&mut results) {
            if result.is_none() {
                match future.as_mut().poll(cx) {
                    Poll::Ready(key) => *result = Some(key),
                    Poll::Pending => pending = true,
                }
            }
        }
        match pending {
            true => Poll::Pending,
            false => Poll::Ready(()),
        }
    })
    .await;
    results.into_iter().flatten().collect()
}

/// Why there is no key to verify the signature of an agent with, or why it is
/// not known whether the agent has it. That proves nothing about the request
/// (Appendix C.1 of the draft).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUnavailable {
    /// The signature names no agent, and its key is not a known one.
    NoAgent,
    /// The agent is not one whose directory may be fetched
    /// (`DirectoriesBuilder::allow_agents`), or none may be.
    NotAllowed,
    /// The directory of the agent does not have the key, or no longer.
    NoKey,
    /// The directory could not be fetched, now or a short time ago.
    Failed,
    /// There are too many fetches, in all or from the host.
    Busy,
    /// The request has more signatures than are verified
    /// ([`BotVerifier::max_signatures`]).
    TooMany,
}

impl fmt::Display for KeyUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoAgent => "the key is unknown and the signature names no agent",
            Self::NotAllowed => "the directory of the agent may not be fetched",
            Self::NoKey => "the agent does not provide the key",
            Self::Failed => "the directory of the agent could not be fetched",
            Self::Busy => "too many key directories are being fetched",
            Self::TooMany => "the request has too many signatures",
        })
    }
}

impl std::error::Error for KeyUnavailable {}

/// Who made a verified signature.
#[derive(Clone, Debug)]
pub enum BotIdentity {
    /// The agent at a URL that provides the key. Compare agents by
    /// [`AgentUrl::identity`].
    Agent(AgentUrl),
    /// Whoever has a known key ([`BotVerifier::known_key`]), by the
    /// thumbprint of the key.
    Key(String),
}

/// Shows the [identity](AgentUrl::identity) of the URL, or the thumbprint.
impl fmt::Display for BotIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Agent(agent) => agent.identity(),
            Self::Key(keyid) => keyid,
        })
    }
}

/// An agent whose signature a request has.
#[derive(Clone, Debug)]
pub struct VerifiedBot {
    identity: BotIdentity,
    signature: Verified,
    covers_content: bool,
}

impl VerifiedBot {
    /// Who the agent is.
    pub fn identity(&self) -> &BotIdentity {
        &self.identity
    }

    /// The URL of the agent, if that provides the key.
    pub fn agent(&self) -> Option<&AgentUrl> {
        match &self.identity {
            BotIdentity::Agent(agent) => Some(agent),
            BotIdentity::Key(_) => None,
        }
    }

    /// The signature: what it covers, its parameters and its algorithm.
    pub fn signature(&self) -> &Verified {
        &self.signature
    }

    /// Whether the signature covers the content, with a digest that is
    /// checked as the body is read. **A service must read the body to its end
    /// before it acts on it.**
    pub fn covers_content(&self) -> bool {
        self.covers_content
    }
}

/// What came of a signature (Appendix C.1 of the draft).
#[non_exhaustive]
#[derive(Clone, Debug)]
pub enum BotOutcome {
    /// It is from this agent.
    Verified(VerifiedBot),
    /// It is not valid.
    Invalid(Error),
    /// Whether it is valid is not known, since the key is not. That can be
    /// for no fault of the agent, and is no reason to trust the request.
    Unverified(KeyUnavailable),
    /// It is valid, but this is not the first request with its nonce, and
    /// `server::VerifyBots::unique_nonces` is on.
    Repeated(VerifiedBot),
}

/// A signature of an agent that a request has, and what came of it.
#[derive(Clone, Debug)]
pub struct BotCheck {
    label: Key,
    claim: Option<Claim>,
    outcome: BotOutcome,
}

impl BotCheck {
    /// The label of the signature.
    pub fn label(&self) -> &Key {
        &self.label
    }

    /// What the signature says of itself, true or not: only the outcome tells
    /// who the agent is. `None` if it is invalid whatever its key is.
    pub fn claim(&self) -> Option<&Claim> {
        self.claim.as_ref()
    }

    /// What came of it.
    pub fn outcome(&self) -> &BotOutcome {
        &self.outcome
    }

    #[cfg(feature = "h1")]
    pub(crate) fn outcome_mut(&mut self) -> &mut BotOutcome {
        &mut self.outcome
    }
}

/// The signatures of agents in a request.
///
/// Each stands for itself (§5.2.2 of the draft): a request can be from
/// several agents, such as a crawler and the platform that it runs on, and
/// have signatures that are not valid besides. That a request is from an
/// agent says neither that the agent means well nor what it may do.
#[derive(Clone, Debug, Default)]
pub struct Bots {
    checks: Vec<BotCheck>,
    malformed: Option<Error>,
}

impl Bots {
    /// The agents that the request is from.
    pub fn verified(&self) -> impl Iterator<Item = &VerifiedBot> {
        self.checks.iter().filter_map(|check| match &check.outcome {
            BotOutcome::Verified(bot) => Some(bot),
            _ => None,
        })
    }

    /// All signatures of agents, in the order of the request.
    pub fn checks(&self) -> &[BotCheck] {
        &self.checks
    }

    /// Why the signatures could not be read, if a field is malformed.
    pub fn malformed(&self) -> Option<&Error> {
        self.malformed.as_ref()
    }

    /// Whether the request has no signature of an agent, valid or not.
    pub fn is_unsigned(&self) -> bool {
        self.checks.is_empty() && self.malformed.is_none()
    }

    #[cfg(feature = "h1")]
    pub(crate) fn checks_mut(&mut self) -> &mut [BotCheck] {
        &mut self.checks
    }
}
