//! A service that takes credentials over secure channels only (RFC 10095
//! §2.4).

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;
use whitetext_core::credential_protection::{Credential, Detector, RateLimit, forbidden};
use whitetext_core::{HeaderName, HeaderValue, Request, RequestHead, Response, Version};

use super::Service;
use super::channel::Channel;
use crate::body::Body;

/// What a client that sent credentials in cleartext reads.
const MESSAGE: &str = "Credentials were sent over an insecure channel. Use https.\n";

/// How many exposed credentials [`ProtectCredentials`] reports at once, and
/// in each [`DEFAULT_EXPOSED_PERIOD`], unless told otherwise.
pub const DEFAULT_MAX_EXPOSED: u32 = 10;
/// See [`DEFAULT_MAX_EXPOSED`].
pub const DEFAULT_EXPOSED_PERIOD: Duration = Duration::from_secs(60);

type OnExposed =
    dyn Fn(Credential<'static>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync;

/// Wraps a [`Service`] so that it takes credentials over secure channels
/// only, as an HTTP API should (RFC 10095 §2.4).
///
/// A request in cleartext that has credentials, as its [`Detector`] says,
/// does not reach the service. It gets 403 (Forbidden) with a line of text
/// that says why, always the same, so that the answer tells nobody whether
/// the credentials are valid; over HTTP/1.1 the connection closes. All
/// other requests reach the service. To send those of browsers in cleartext
/// on to `https`, wrap a `StrictTransport` (feature `hsts`):
/// `ProtectCredentials::new(StrictTransport::new(service, policy))`.
/// The other way around, the redirect would hide from the client that it
/// exposed its credentials.
///
/// Who was on the way of such a request has the credentials now. The server
/// SHOULD revoke them (§2.4.1), with [`on_exposed`](Self::on_exposed).
///
/// ```no_run
/// # async fn revoke(_token: &[u8]) {}
/// # async fn run() -> std::io::Result<()> {
/// use whitetext::credential_protection::Detector;
/// use whitetext::server::{ProtectCredentials, Server};
/// use whitetext::{Body, HeaderName, Request, Response, ResponseHead, StatusCode};
///
/// let service = ProtectCredentials::new(|_request: Request<Body>| async {
///     Response::new(ResponseHead::new(StatusCode::OK), Body::from("items"))
/// })
/// .detector(Detector::new().with_field(HeaderName::from_static("x-api-key")))
/// .on_exposed(|credential| async move {
///     // It may be a guess, or the signature of a secret and not the secret.
///     if !credential.is_derived() {
///         revoke(credential.data()).await;
///     }
/// });
/// Server::bind("0.0.0.0:80").await?.serve(service).await
/// # }
/// ```
#[derive(Clone)]
pub struct ProtectCredentials<S> {
    inner: S,
    detector: Detector,
    channel: Channel,
    on_exposed: Option<Arc<OnExposed>>,
    limiter: Arc<Limiter>,
}

/// The rate of reports, shared by the clones of a service.
struct Limiter {
    limit: Mutex<RateLimit>,
    start: Instant,
    unreported: AtomicU64,
}

impl Limiter {
    fn new(max: u32, per: Duration) -> Arc<Self> {
        Arc::new(Self {
            limit: Mutex::new(RateLimit::new(max, per)),
            start: Instant::now(),
            unreported: AtomicU64::new(0),
        })
    }

    fn take(&self) -> bool {
        let mut limit = self.limit.lock().unwrap_or_else(PoisonError::into_inner);
        let allowed = limit.take(self.start.elapsed());
        if !allowed {
            self.unreported.fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }
}

impl<S> ProtectCredentials<S> {
    /// Wraps `inner`, with the credentials that [`Detector::new`] knows.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            detector: Detector::new(),
            channel: Channel::default(),
            on_exposed: None,
            limiter: Limiter::new(DEFAULT_MAX_EXPOSED, DEFAULT_EXPOSED_PERIOD),
        }
    }

    /// What of a request is a credential. Name every place where the
    /// service takes one: it is not protected elsewhere.
    pub fn detector(mut self, detector: Detector) -> Self {
        self.detector = detector;
        self
    }

    /// Takes the requests for which `secure` returns `true` as ones that
    /// came over a secure channel, besides those of this server's own TLS
    /// connections.
    ///
    /// For a server behind a reverse proxy that ends TLS and says so in a
    /// field, such as `Forwarded: proto=https`. Any client can write that
    /// field, so this is safe only if every request passes the proxy, and
    /// the proxy replaces the field.
    pub fn secure_if<F>(mut self, secure: F) -> Self
    where
        F: Fn(&RequestHead) -> bool + Send + Sync + 'static,
    {
        self.channel.secure_if(secure);
        self
    }

    /// Calls `on_exposed` with each credential that came in cleartext, to
    /// revoke it, or to tell its owner first (§2.4.1, §4).
    ///
    /// Nobody checked the credential: look it up, and do nothing if it is
    /// not valid. The future runs in a task of its own, so that the answer
    /// does not take longer for a valid one.
    ///
    /// An attacker can send guesses, to have valid credentials revoked. So
    /// no more than [`max_exposed`](Self::max_exposed) are reported; a
    /// secret that can be guessed at that rate, such as a weak password,
    /// should not be revoked by this alone.
    pub fn on_exposed<F, Fut>(mut self, on_exposed: F) -> Self
    where
        F: Fn(Credential<'static>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.on_exposed = Some(Arc::new(move |credential| Box::pin(on_exposed(credential))));
        self
    }

    /// Reports at most `max` credentials at once, and `max` for every `per`
    /// that passes (10 per minute by default), for all clients together and
    /// all clones of this service. The others are not reported, only
    /// counted ([`unreported`](Self::unreported)): their requests are
    /// refused all the same.
    pub fn max_exposed(mut self, max: u32, per: Duration) -> Self {
        self.limiter = Limiter::new(max, per);
        self
    }

    /// How many exposed credentials were not reported for the limit. If it
    /// grows, somebody guesses credentials, or a client keeps on sending
    /// its own in cleartext, and some may need to be revoked by other means.
    pub fn unreported(&self) -> u64 {
        self.limiter.unreported.load(Ordering::Relaxed)
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }

    fn report(&self, head: &RequestHead) {
        let Some(on_exposed) = &self.on_exposed else {
            return;
        };
        for credential in self.detector.credentials(head) {
            if self.limiter.take() {
                let credential = credential.into_owned();
                let on_exposed = Arc::clone(on_exposed);
                tokio::spawn(async move { on_exposed(credential).await });
            }
        }
    }
}

impl<S: fmt::Debug> fmt::Debug for ProtectCredentials<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtectCredentials")
            .field("inner", &self.inner)
            .field("detector", &self.detector)
            .field("unreported", &self.unreported())
            .finish_non_exhaustive()
    }
}

impl<S: Service> Service for ProtectCredentials<S> {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let head = &request.head;
        let answer = if self.channel.is_secure(&request) || !self.detector.detects(head) {
            Ok(self.inner.call(request))
        } else {
            self.report(head);
            Err(refusal(head.version))
        };
        async move {
            match answer {
                Ok(answer) => answer.await,
                Err(refusal) => refusal,
            }
        }
    }
}

/// The one answer to requests that exposed credentials.
fn refusal(version: Version) -> Response<Body> {
    let mut head = forbidden();
    let text = HeaderValue::from_static("text/plain; charset=utf-8");
    head.headers.insert(HeaderName::CONTENT_TYPE, text);
    if matches!(version, Version::Http10 | Version::Http11) {
        // Whoever guesses credentials has to connect again (§4).
        let close = HeaderValue::from_static("close");
        head.headers.insert(HeaderName::CONNECTION, close);
    }
    Response::new(head, Body::from(MESSAGE))
}
