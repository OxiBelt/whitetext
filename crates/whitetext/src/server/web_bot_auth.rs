//! Web Bot Auth in the server: which agent a request is from, and the keys
//! of an agent (draft-ietf-webbotauth-httpsig-protocol-01).

use std::sync::{Mutex, PoisonError};

use whitetext_core::negotiation::add_vary;
use whitetext_core::{Request, Response, ResponseHead, StatusCode};
use whitetext_security::crypto::HashAlgorithm;
use whitetext_security::signatures::{ACCEPT_SIGNATURE, SIGNATURE, SIGNATURE_INPUT};
use whitetext_security::web_bot_auth::{Error, SIGNATURE_AGENT};

use super::Service;
use super::auth::AuthenticatedService;
use super::nonces::OpenNonces;
use crate::body::Body;
use crate::clock;
use crate::web_bot_auth::{BotOutcome, BotVerifier, Bots, PublishedKeys, VerifiedBot};

/// Wraps an [`AuthenticatedService`] and tells it with each request which
/// agents have signed it ([`Bots`]).
///
/// By default every request reaches the service, also with no signature or a
/// bad one, and the service decides. Browsers sign nothing. When it answers
/// with 403 (Forbidden) or 429 (Too Many Requests) to a request without a
/// verified signature, `Accept-Signature` is added to ask for one (§5.3 of
/// the draft), unless the answer has that already. A service whose answers
/// depend on the agent must keep shared caches from giving them to others,
/// with `Cache-Control` or `Vary`.
///
/// With [`require`](Self::require), only requests with a verified signature
/// reach the service, whoever it is from: anyone can have a URL with keys.
///
/// The content of a request is checked as the service reads it if a verified
/// signature covers it ([`VerifiedBot::covers_content`]).
///
/// # Replays
///
/// Whoever gets hold of a request can send it again until its signature
/// expires, and if the signature covers the host only, any other request to
/// that. [`unique_nonces`](Self::unique_nonces) accepts each signature once.
/// A client that gets 425 (Too Early) sends the same request again, so that
/// a [`RejectEarlyData`](super::RejectEarlyData) goes around this wrapper,
/// not into it.
///
/// ```no_run
/// # #[cfg(all(feature = "rustcrypto", feature = "tls"))]
/// # async fn run(
/// #     server: whitetext::tls::browntls::ServerConfig,
/// #     client: whitetext::tls::browntls::ClientConfig,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::server::{Server, VerifyBots};
/// use whitetext::web_bot_auth::{BotVerifier, Bots, Directories};
/// use whitetext::{Authority, Body, Request, Response, ResponseHead, StatusCode};
///
/// let verifier = BotVerifier::new(provider())
///     .authorities([Authority::from_bytes(b"example.com")?])
///     .directories(Directories::builder(provider(), client).build());
/// let service = VerifyBots::new(verifier, |_request: Request<Body>, bots: Bots| async move {
///     let agent = bots.verified().find_map(|bot| bot.agent());
///     let (status, text) = match agent.map(|agent| agent.identity()) {
///         Some("https://bad.example/keys") => (StatusCode::FORBIDDEN, "no".to_owned()),
///         Some(agent) => (StatusCode::OK, format!("hello {agent}")),
///         None => (StatusCode::OK, "hello".to_owned()),
///     };
///     Response::new(ResponseHead::new(status), Body::from(text))
/// });
/// let server = Server::builder().tls(server).bind("[::]:443").await?;
/// server.serve(service).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct VerifyBots<S> {
    inner: S,
    verifier: BotVerifier,
    required: bool,
    always_ask: bool,
    nonces: Option<Mutex<OpenNonces>>,
}

impl<S> VerifyBots<S> {
    /// Tells `inner` about the signatures that `verifier` finds.
    pub fn new(verifier: BotVerifier, inner: S) -> Self {
        Self {
            inner,
            verifier,
            required: false,
            always_ask: false,
            nonces: None,
        }
    }

    /// Refuses requests without a verified signature:
    ///
    /// - with 429 (Too Many Requests) if one was only used before
    ///   ([`unique_nonces`](Self::unique_nonces));
    /// - with 400 (Bad Request) if a field of the signatures is malformed;
    /// - with 403 (Forbidden) otherwise.
    ///
    /// The answers have no content and do not say what was wrong, but 403 and
    /// 429 ask for a signature. All have the fields of signatures in `Vary`,
    /// since they depend on them, and so do those of the service.
    pub fn require(mut self) -> Self {
        self.required = true;
        self
    }

    /// Adds `Accept-Signature` to every answer to a request without a
    /// verified signature, whatever its status is. That says that a signed
    /// request would be treated in another way (§5.3). All answers then have
    /// the fields of signatures in `Vary`.
    pub fn always_ask(mut self) -> Self {
        self.always_ask = true;
        self
    }

    /// Accepts each signature once: it must have a `nonce`, which must be new
    /// for its key. Without one it is invalid ([`BotOutcome::Invalid`]), and
    /// if it is not new, [`BotOutcome::Repeated`]. `Accept-Signature` then
    /// asks for a random nonce.
    ///
    /// The server keeps up to `max` nonces, of about 150 bytes each and up to
    /// 1 KiB for each host of agents that has some, for as long as their
    /// signatures could be accepted ([`BotVerifier::max_age`], a day by
    /// default). `max` should be more than the signed requests that come in
    /// that time. If it is not enough, a host with more than a sixteenth of
    /// them loses its oldest one, or else the oldest of all gives way, and
    /// signatures of the host that are not younger than that count as
    /// repeated. A known key counts as a host of its own.
    ///
    /// Anyone can have any number of keys and hosts, and send signatures from
    /// them until there is no room. Requests of others are then still
    /// accepted if they are new, unless half of `max` signatures come in the
    /// time between the signing of a request and its arrival. Agents whose
    /// clocks are fast can be refused before that.
    ///
    /// The nonces are those of this value: servers that share the load do not
    /// know each other's, and a server that restarts forgets them, so a
    /// signature is accepted once by each.
    pub fn unique_nonces(mut self, max: usize) -> Self {
        self.nonces = Some(Mutex::new(OpenNonces::new(max)));
        self
    }

    /// Takes note of the nonces of the signatures that are verified.
    fn spend(&self, bots: &mut Bots) {
        let Some(nonces) = &self.nonces else { return };
        for check in bots.checks_mut() {
            let outcome = check.outcome_mut();
            let BotOutcome::Verified(bot) = outcome else {
                continue;
            };
            let Some(nonce) = bot.signature().params().nonce() else {
                *outcome = BotOutcome::Invalid(Error::MissingParameter("nonce"));
                continue;
            };
            if !self.is_new(nonces, bot, nonce) {
                *outcome = BotOutcome::Repeated(bot.clone());
            }
        }
    }

    fn is_new(&self, nonces: &Mutex<OpenNonces>, bot: &VerifiedBot, nonce: &str) -> bool {
        let params = bot.signature().params();
        let (Some(keyid), Some(created)) = (params.keyid(), params.created()) else {
            return false;
        };
        // An agent can have any number of keys, and a host any number of
        // agents, so that they share what is kept of them.
        let owner = match bot.agent() {
            Some(agent) => agent.host().to_owned(),
            // No host has a colon first.
            None => format!(":{keyid}"),
        };
        let sha256 = self.verifier.provider().hash(HashAlgorithm::Sha256);
        // The thumbprint has the same length for all keys.
        let nonce = sha256.map(|sha256| sha256.hash([keyid, nonce].concat().as_bytes()));
        let Some(nonce) = nonce.ok().and_then(|hash| hash.as_bytes().try_into().ok()) else {
            return false;
        };
        let age = i64::try_from(self.verifier.longest_age()).unwrap_or(i64::MAX);
        let now = clock::now().unix_secs();
        let mut nonces = nonces.lock().unwrap_or_else(PoisonError::into_inner);
        nonces.insert(owner.as_bytes(), nonce, created, now, age)
    }
}

/// The status for a request without a verified signature.
fn refusal(bots: &Bots) -> StatusCode {
    let is_repeated =
        |check: &crate::web_bot_auth::BotCheck| matches!(check.outcome(), BotOutcome::Repeated(_));
    if bots.checks().iter().any(is_repeated) {
        StatusCode::TOO_MANY_REQUESTS
    } else if bots.malformed().is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::FORBIDDEN
    }
}

impl<S: AuthenticatedService<Bots>> Service for VerifyBots<S> {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        let (request, mut bots) = self.verifier.verify_request(request).await;
        self.spend(&mut bots);
        let is_verified = bots.verified().next().is_some();
        let mut response = if self.required && !is_verified {
            Response::new(ResponseHead::new(refusal(&bots)), Body::empty())
        } else {
            self.inner.call(request, bots).await
        };
        let status = response.status();
        let asks = self.always_ask
            || status == StatusCode::FORBIDDEN
            || status == StatusCode::TOO_MANY_REQUESTS;
        let headers = &mut response.head.headers;
        if asks
            && !is_verified
            && !headers.contains(ACCEPT_SIGNATURE)
            && let Ok(value) = self.verifier.accept_signature(self.nonces.is_some())
        {
            headers.insert(ACCEPT_SIGNATURE, value);
        }
        // The field depends on the signature, and so does what a cache may
        // give to others.
        if self.required || self.always_ask {
            for name in [SIGNATURE_AGENT, SIGNATURE_INPUT, SIGNATURE] {
                add_vary(headers, &name);
            }
        }
        response
    }
}

/// Wraps a [`Service`] so that requests for the keys of an agent get them
/// ([`PublishedKeys`]), and every other request reaches the service.
///
/// Whoever gets the keys has no signature to show for it: this goes around
/// [`VerifyBots`] and whatever else refuses requests. It answers for any
/// host, so that a server with several of them should call
/// [`PublishedKeys::respond`] by itself.
///
/// ```
/// use whitetext::server::PublishBotKeys;
/// use whitetext::web_bot_auth::PublishedKeys;
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// # fn run(keys: PublishedKeys) {
/// let site = |_request: Request<Body>| async {
///     Response::new(ResponseHead::new(StatusCode::OK), Body::from("home"))
/// };
/// // A clone of `keys` can change them later.
/// let service = PublishBotKeys::new(keys.clone(), site);
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct PublishBotKeys<S> {
    keys: PublishedKeys,
    inner: S,
}

impl<S> PublishBotKeys<S> {
    /// Answers requests for `keys`, and lets `inner` answer others.
    pub fn new(keys: PublishedKeys, inner: S) -> Self {
        Self { keys, inner }
    }
}

impl<S: Service> Service for PublishBotKeys<S> {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        match self.keys.respond(&request.head) {
            Some(response) => response,
            None => self.inner.call(request).await,
        }
    }
}
