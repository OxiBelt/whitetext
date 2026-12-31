//! A service that acts once on each idempotency key
//! (draft-ietf-httpapi-idempotency-key-header-09).

use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;
use whitetext_core::idempotency::{
    Begin, Documentation, IdempotencyKey, Ledger, Limits, Refusal, Ticket,
};
use whitetext_core::problem_details::{self, ProblemDetails};
use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode,
};
use whitetext_security::crypto::{CryptoError, CryptoProvider, HashAlgorithm, HashFunction};

use super::{AuthenticatedService, Service};
use crate::body::{Body, Frame};
use crate::error::Error;

/// The largest request content that [`Idempotent`] takes with a key, unless
/// told otherwise: 1 MiB.
pub const DEFAULT_MAX_KEYED_REQUEST: usize = 1 << 20;
/// The largest response content that [`Idempotent`] keeps, unless told
/// otherwise: 1 MiB.
pub const DEFAULT_MAX_KEPT_RESPONSE: usize = 1 << 20;
/// How long [`Idempotent`] lets a service process a request with a key,
/// unless told otherwise: 10 minutes.
pub const DEFAULT_MAX_PROCESSING: Duration = Duration::from_secs(600);
/// The longest key that is accepted unless
/// [`accept_if`](IdempotencyKeys::accept_if) says otherwise.
const MAX_KEY: usize = 255;

type Digest = [u8; 32];
/// With no response where there is one that could not be kept.
type Entries = Ledger<Digest, Digest, Option<Digest>, Option<Arc<Kept>>>;

/// Whether a request may have an idempotency key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyUse {
    /// A key means nothing here: the request goes to the service as it is.
    Ignored,
    /// A request with a key is processed once, one without as usual.
    Optional,
    /// A request without a key is refused with 400 (Bad Request).
    Required,
}

/// The idempotency keys of a server and what it does with them, for
/// [`Idempotent`]. Clones share the keys.
///
/// The keys are in memory: they are lost when the server stops, and another
/// server does not know them. Servers that share their clients need a
/// common store, which this is not; they can build one on
/// [`idempotency`](whitetext_core::idempotency).
#[derive(Clone)]
pub struct IdempotencyKeys {
    sha256: &'static dyn HashFunction,
    ledger: Arc<Mutex<Entries>>,
    start: Instant,
    settings: Settings,
}

#[derive(Clone)]
struct Settings {
    documentation: Option<Documentation>,
    key_use: Arc<dyn Fn(&RequestHead) -> KeyUse + Send + Sync>,
    accept: Arc<dyn Fn(&IdempotencyKey) -> bool + Send + Sync>,
    fingerprint: Option<Arc<Fingerprint>>,
    keep: Arc<dyn Fn(&ResponseHead) -> bool + Send + Sync>,
    max_request: usize,
    max_response: usize,
    max_processing: Duration,
}

type Fingerprint = dyn Fn(&RequestHead, &[u8], &mut dyn FnMut(&[u8])) + Send + Sync;

/// Why a request is not processed.
enum Known {
    /// It was, with this response if that was kept.
    Processed(Option<Arc<Kept>>),
    Refused(Refusal),
    /// There is no room: for its client, or for any.
    Full(bool, Option<Duration>),
}

/// A response that is kept to be sent again.
struct Kept {
    head: ResponseHead,
    content: Arc<Vec<u8>>,
    trailers: HeaderMap,
}

impl IdempotencyKeys {
    /// No keys yet. `provider` computes the fingerprints; this fails if it
    /// lacks SHA-256.
    pub fn new(provider: &CryptoProvider) -> Result<Self, CryptoError> {
        Ok(Self {
            sha256: provider.hash(HashAlgorithm::Sha256)?,
            ledger: Arc::new(Mutex::new(Ledger::new(Limits::default()))),
            start: Instant::now(),
            settings: Settings {
                documentation: None,
                key_use: Arc::new(default_use),
                accept: Arc::new(|key| (1..=MAX_KEY).contains(&key.as_str().len())),
                fingerprint: Some(Arc::new(whole_payload)),
                keep: Arc::new(had_effect),
                max_request: DEFAULT_MAX_KEYED_REQUEST,
                max_response: DEFAULT_MAX_KEPT_RESPONSE,
                max_processing: DEFAULT_MAX_PROCESSING,
            },
        })
    }

    /// How many keys and responses are kept, and for how long. Set it before
    /// the keys are used: it starts over without any.
    ///
    /// A new key for which there is no room is refused with 429 (Too Many
    /// Requests) when its client used up its own share, and otherwise with
    /// 503 (Service Unavailable). That includes the share of the requests
    /// that are being processed ([`Limits::max_client_in_progress`]): each of
    /// them can hold [`max_request`](Self::max_request) and
    /// [`max_response`](Self::max_response) bytes, also when its client is
    /// gone, so with the default settings they hold up to 128 MiB for one
    /// client and 2 GiB for all.
    pub fn limits(mut self, limits: Limits) -> Self {
        self.ledger = Arc::new(Mutex::new(Ledger::new(limits)));
        self
    }

    /// Where the use of keys is documented: the error responses link there,
    /// as they should (§2.7). It should tell how long keys are kept (§2.3)
    /// and what is a key (§5).
    pub fn documentation(mut self, documentation: Documentation) -> Self {
        self.settings.documentation = Some(documentation);
        self
    }

    /// Which requests may have a key, or must. By default, `POST` and
    /// `PATCH` requests may; the methods that are idempotent on their own
    /// need none.
    pub fn key_use<F>(mut self, key_use: F) -> Self
    where
        F: Fn(&RequestHead) -> KeyUse + Send + Sync + 'static,
    {
        self.settings.key_use = Arc::new(key_use);
        self
    }

    /// Refuses `POST` and `PATCH` requests without a key.
    pub fn required(self) -> Self {
        self.key_use(|head| match default_use(head) {
            KeyUse::Optional => KeyUse::Required,
            other => other,
        })
    }

    /// Which keys have the format that the server published (§5); others get
    /// 400 (Bad Request). By default, any of 1 to 255 characters.
    ///
    /// [`IdempotencyKey::is_uuid`] is a good choice when each client makes
    /// its own.
    pub fn accept_if<F>(mut self, accept: F) -> Self
    where
        F: Fn(&IdempotencyKey) -> bool + Send + Sync + 'static,
    {
        self.settings.accept = Arc::new(accept);
        self
    }

    /// What of a request must be the same when its key comes again (§2.4),
    /// given its head and content; anything else with the key gets 422
    /// (Unprocessable Content). By default, that is the method,
    /// `Content-Type`, `Content-Encoding` and the whole content, but not
    /// its trailers.
    ///
    /// Leave out what a client changes when it tries again, such as a time
    /// of sending. Only a hash of the result is kept.
    pub fn fingerprint<F, T>(mut self, fingerprint: F) -> Self
    where
        F: Fn(&RequestHead, &[u8]) -> T + Send + Sync + 'static,
        T: AsRef<[u8]>,
    {
        self.settings.fingerprint = Some(Arc::new(move |head, content, add| {
            add(fingerprint(head, content).as_ref());
        }));
        self
    }

    /// Takes any request with a known key for the same one, without looking
    /// at it (§2.4).
    pub fn without_fingerprint(mut self) -> Self {
        self.settings.fingerprint = None;
        self
    }

    /// Which responses, by their head, stand for a request that was
    /// processed: they are kept and sent again. After any other response the
    /// key is free, and the request is processed anew when it comes again.
    ///
    /// By default, those are all but client errors (4xx) and 503 (Service
    /// Unavailable), with which a service says that it did not do what was
    /// asked. Other server errors are kept, since the request may have had an
    /// effect before it failed. A 101 (Switching Protocols) response cannot
    /// be sent again: a retry then gets a 500 (Internal Server Error) that
    /// says that the request was processed.
    pub fn keep_if<F>(mut self, keep: F) -> Self
    where
        F: Fn(&ResponseHead) -> bool + Send + Sync + 'static,
    {
        self.settings.keep = Arc::new(keep);
        self
    }

    /// The largest content of a request with a key, which is held in memory
    /// ([`DEFAULT_MAX_KEYED_REQUEST`] by default). A larger one gets 413
    /// (Content Too Large). The content is read before the key is looked up,
    /// since it is part of the fingerprint.
    pub fn max_request(mut self, bytes: usize) -> Self {
        self.settings.max_request = bytes;
        self
    }

    /// The largest content of a response that is kept
    /// ([`DEFAULT_MAX_KEPT_RESPONSE`] by default). The client gets a larger
    /// one, too, but when it asks again it gets a 500 (Internal Server
    /// Error) that says that the request was processed.
    pub fn max_response(mut self, bytes: usize) -> Self {
        self.settings.max_response = bytes;
        self
    }

    /// How long the service may take for a request with a key, until its
    /// response is complete ([`DEFAULT_MAX_PROCESSING`] by default). After
    /// that it is stopped as if the client had gone, at whatever it waits
    /// for, and the request counts as processed: the client gets a 500
    /// (Internal Server Error), and so do its retries. A response that turns
    /// out to be larger than [`max_response`](Self::max_response) is sent
    /// from then on as one without a key, without this limit and for as
    /// long as the client reads it.
    ///
    /// Without a limit (`Duration::MAX`), a service that waits forever
    /// blocks its key and one place among the requests that are being
    /// processed ([`Limits::max_in_progress`]) for good.
    pub fn max_processing(mut self, time: Duration) -> Self {
        self.settings.max_processing = time;
        self
    }

    /// No panic leaves the ledger half changed.
    fn ledger(&self) -> MutexGuard<'_, Entries> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    fn refuse(&self, refusal: Refusal) -> Response<Body> {
        let documentation = self.settings.documentation.as_ref();
        let content = refusal.problem(documentation).to_json();
        Response::new(refusal.head(documentation), Body::from(content))
    }

    /// SHA-256 over what `write` adds, each piece with its length so that no
    /// two lists of pieces look the same.
    fn digest(&self, write: impl FnOnce(&mut dyn FnMut(&[u8]))) -> Digest {
        let mut hash = self.sha256.start();
        write(&mut |piece| {
            hash.update(&(piece.len() as u64).to_be_bytes());
            hash.update(piece);
        });
        let mut digest = [0; 32];
        let output = hash.finish();
        for (to, from) in digest.iter_mut().zip(output.as_bytes()) {
            *to = *from;
        }
        digest
    }

    /// Answers `request` of `client`, with `run` unless it did already.
    async fn answer<R, Fut>(&self, client: &[u8], request: Request<Body>, run: R) -> Response<Body>
    where
        R: FnOnce(Request<Body>) -> Fut + Send + 'static,
        Fut: Future<Output = Response<Body>> + Send,
    {
        let key_use = (self.settings.key_use)(&request.head);
        if key_use == KeyUse::Ignored {
            return run(request).await;
        }
        let key = match IdempotencyKey::from_headers(request.headers()) {
            Ok(Some(key)) if (self.settings.accept)(&key) => key,
            Ok(None) if key_use == KeyUse::Optional => return run(request).await,
            Ok(None) => return self.refuse(Refusal::Missing),
            Ok(Some(_)) | Err(_) => return self.refuse(Refusal::Invalid),
        };
        // The whole request, before anything is done about it: the service
        // is not to stop half way when the client goes away.
        let (head, body) = request.into_parts();
        let (content, trailers, body) = match read(body, self.settings.max_request).await {
            Ok(Read::Whole(content, trailers, body)) => (content, trailers, body),
            Ok(Read::Larger(..)) => return problem(StatusCode::CONTENT_TOO_LARGE, None),
            Err(_) => return problem(StatusCode::BAD_REQUEST, None),
        };
        let client = self.digest(|add| add(client));
        let key = self.digest(|add| {
            add(&authority(&head));
            add(head.path.as_ref().map_or("", |p| p.as_str()).as_bytes());
            add(key.as_str().as_bytes());
        });
        let fingerprint = self
            .settings
            .fingerprint
            .as_ref()
            .map(|fingerprint| self.digest(|add| fingerprint(&head, &content, add)));

        // Nothing but the ledger is used while it is locked.
        let begun = {
            let now = self.now();
            let mut ledger = self.ledger();
            match ledger.begin(client, key, fingerprint, now) {
                Begin::First(ticket) => Ok(ticket),
                Begin::Completed(kept) => Err(Known::Processed(kept.cloned().flatten())),
                Begin::InProgress => Err(Known::Refused(Refusal::InProgress)),
                Begin::Reused => Err(Known::Refused(Refusal::Reused)),
                Begin::Full {
                    client,
                    retry_after,
                } => Err(Known::Full(client, retry_after)),
            }
        };
        let ticket = match begun {
            Ok(ticket) => ticket,
            Err(Known::Processed(Some(kept))) => return kept.response(),
            Err(Known::Processed(None)) => return not_kept(),
            Err(Known::Refused(refusal)) => return self.refuse(refusal),
            Err(Known::Full(true, after)) => return problem(StatusCode::TOO_MANY_REQUESTS, after),
            Err(Known::Full(false, after)) => {
                return problem(StatusCode::SERVICE_UNAVAILABLE, after);
            }
        };
        let pending = Pending {
            keys: self.clone(),
            ticket: Some(ticket),
        };
        let mut whole = Body::with_trailers(content, trailers);
        whole.inherit(&body);
        let request = Request::new(head, whole);
        // In a task of its own, which goes on when the connection is gone:
        // that is when the client will ask again.
        let max_processing = self.settings.max_processing;
        let task = tokio::spawn(tokio::time::timeout(max_processing, async move {
            let response = run(request).await;
            pending.finish(response).await
        }));
        match task.await {
            Ok(Ok(response)) => response,
            // It took too long or panicked, or the runtime shuts down.
            Ok(Err(_)) | Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, None),
        }
    }
}

impl fmt::Debug for IdempotencyKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdempotencyKeys")
            .field("documentation", &self.settings.documentation)
            .field("max_request", &self.settings.max_request)
            .field("max_response", &self.settings.max_response)
            .finish_non_exhaustive()
    }
}

/// `POST` and `PATCH` are the methods that the draft is about.
fn default_use(head: &RequestHead) -> KeyUse {
    match head.method {
        Method::POST | Method::PATCH => KeyUse::Optional,
        _ => KeyUse::Ignored,
    }
}

fn had_effect(head: &ResponseHead) -> bool {
    !head.status.is_client_error() && head.status != StatusCode::SERVICE_UNAVAILABLE
}

/// The default fingerprint.
fn whole_payload(head: &RequestHead, content: &[u8], add: &mut dyn FnMut(&[u8])) {
    add(head.method.as_str().as_bytes());
    for name in [HeaderName::CONTENT_TYPE, HeaderName::CONTENT_ENCODING] {
        let lines: Vec<&[u8]> = head
            .headers
            .get_all(name)
            .map(HeaderValue::as_bytes)
            .collect();
        add(&lines.join(&b", "[..]));
    }
    add(content);
}

/// The authority that the request is for: that of its target if it has one,
/// or its `Host` (RFC 9112 §3.2.2).
fn authority(head: &RequestHead) -> Vec<u8> {
    match &head.authority {
        Some(authority) => authority.as_str().as_bytes(),
        None => head
            .headers
            .get(HeaderName::HOST)
            .map_or(&b""[..], HeaderValue::as_bytes),
    }
    .to_ascii_lowercase()
}

/// `status` with its problem details.
fn problem(status: StatusCode, retry_after: Option<Duration>) -> Response<Body> {
    problem_response(&ProblemDetails::for_status(status), status, retry_after)
}

fn problem_response(
    problem: &ProblemDetails,
    status: StatusCode,
    retry_after: Option<Duration>,
) -> Response<Body> {
    let mut head = ResponseHead::new(status);
    head.headers.insert(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static(problem_details::MEDIA_TYPE),
    );
    if let Some(after) = retry_after {
        let seconds = after.as_secs().saturating_add(1);
        head.headers
            .insert(HeaderName::RETRY_AFTER, HeaderValue::from_u64(seconds));
    }
    Response::new(head, Body::from(problem.to_json()))
}

/// The answer to a retry when the response to the first request is lost.
fn not_kept() -> Response<Body> {
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    let problem = ProblemDetails::for_status(status).with_detail(
        "The first request with this Idempotency-Key was processed, but its response is not available.",
    );
    problem_response(&problem, status, None)
}

/// A body that was read.
enum Read {
    /// With its trailers, and what is left of the body: its notes.
    Whole(Vec<u8>, HeaderMap, Body),
    /// The start of one that is larger than the limit, and the rest.
    Larger(Vec<u8>, Body),
}

/// Reads `body` up to `limit` bytes.
async fn read(mut body: Body, limit: usize) -> Result<Read, (Vec<u8>, Error)> {
    if body.length().is_some_and(|length| length > limit as u64) {
        return Ok(Read::Larger(Vec::new(), body));
    }
    let mut content = Vec::new();
    let mut trailers = HeaderMap::new();
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(Frame::Data(data)) => {
                if content.is_empty() {
                    content = data;
                } else {
                    content.extend_from_slice(&data);
                }
                if content.len() > limit {
                    return Ok(Read::Larger(content, body));
                }
            }
            Ok(Frame::Trailers(fields)) => trailers = fields,
            Err(error) => return Err((content, error)),
        }
    }
    Ok(Read::Whole(content, trailers, body))
}

/// A body of `start` and what follows it.
fn rejoined(start: Vec<u8>, rest: Result<Body, Error>) -> Body {
    let rest = match rest {
        Ok(rest) if start.is_empty() => return rest,
        rest => rest,
    };
    let (mut sender, body) = Body::channel(1);
    tokio::spawn(async move {
        if !start.is_empty() && sender.send_data(start).await.is_err() {
            return;
        }
        let mut rest = match rest {
            Ok(rest) => rest,
            Err(error) => return sender.abort(error).await,
        };
        loop {
            // The rest may never come: it is not waited for without a reader.
            let frame = tokio::select! {
                frame = rest.frame() => frame,
                () = sender.channel_sender().closed() => return,
            };
            let Some(frame) = frame else { break };
            let sent = match frame {
                Ok(Frame::Data(data)) => sender.send_data(data).await,
                Ok(Frame::Trailers(fields)) => {
                    let _ = sender.send_trailers(fields).await;
                    return;
                }
                Err(error) => return sender.abort(error).await,
            };
            if sent.is_err() {
                return;
            }
        }
        sender.finish();
    });
    body
}

impl Kept {
    fn new(head: &ResponseHead, mut content: Vec<u8>, trailers: HeaderMap) -> Self {
        // It counts for its length only.
        content.shrink_to_fit();
        let mut head = head.clone();
        // What was about the connection (RFC 9110 §7.6.1).
        let listed: Vec<HeaderName> = head
            .headers
            .get_all(HeaderName::CONNECTION)
            .flat_map(|value| value.as_bytes().split(|&b| b == b','))
            .filter_map(|name| HeaderName::from_bytes(name.trim_ascii()).ok())
            .collect();
        const CONNECTION: [HeaderName; 5] = [
            HeaderName::CONNECTION,
            HeaderName::KEEP_ALIVE,
            HeaderName::PROXY_CONNECTION,
            HeaderName::TRANSFER_ENCODING,
            HeaderName::UPGRADE,
        ];
        for name in CONNECTION.iter().chain(&listed) {
            head.headers.remove(name);
        }
        Self {
            head,
            content: Arc::new(content),
            trailers,
        }
    }

    /// About how much memory it takes.
    fn size(&self) -> usize {
        let fields = self.head.headers.iter().chain(self.trailers.iter());
        fields
            .map(|(name, value)| name.as_str().len() + value.as_bytes().len())
            .fold(self.content.len(), usize::saturating_add)
    }

    fn body(&self) -> Body {
        if self.trailers.is_empty() {
            Body::shared(Arc::clone(&self.content))
        } else {
            Body::with_trailers(self.content.to_vec(), self.trailers.clone())
        }
    }

    fn response(&self) -> Response<Body> {
        Response::new(self.head.clone(), self.body())
    }
}

/// A request that is being processed. Dropped before it is finished, when
/// the service panics or takes too long, it counts as processed: who knows
/// how far it came.
struct Pending {
    keys: IdempotencyKeys,
    ticket: Option<Ticket<Digest, Digest>>,
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.complete(None);
    }
}

impl Pending {
    fn complete(&mut self, kept: Option<Arc<Kept>>) {
        let Some(ticket) = self.ticket.take() else {
            return;
        };
        let now = self.keys.now();
        let size = kept.as_ref().map_or(0, |kept| kept.size());
        self.keys.ledger().complete(ticket, kept, size, now);
    }

    /// Keeps `response`, if it is one to keep, and returns it.
    async fn finish(mut self, response: Response<Body>) -> Response<Body> {
        // A protocol switch had an effect, but cannot be sent again.
        if response.status().is_informational() {
            self.complete(None);
            return response;
        }
        if !(self.keys.settings.keep)(&response.head) {
            if let Some(ticket) = self.ticket.take() {
                self.keys.ledger().abandon(ticket);
            }
            return response;
        }
        let (head, body) = response.into_parts();
        let body = match read(body, self.keys.settings.max_response).await {
            Ok(Read::Whole(content, trailers, rest)) => {
                let kept = Arc::new(Kept::new(&head, content, trailers));
                let mut body = kept.body();
                body.inherit(&rest);
                self.complete(Some(kept));
                body
            }
            Ok(Read::Larger(start, rest)) => {
                self.complete(None);
                rejoined(start, Ok(rest))
            }
            Err((start, error)) => {
                self.complete(None);
                rejoined(start, Err(error))
            }
        };
        Response::new(head, body)
    }
}

/// Wraps a service so that it processes a request with an `Idempotency-Key`
/// once (draft-ietf-httpapi-idempotency-key-header-09).
///
/// When a client gets no answer to a `POST` or `PATCH`, it sends the request
/// again with the same key. If the service processed the first one, the
/// client gets the response to that, and the service does not see the
/// request. While the first one is being processed, the client gets 409
/// (Conflict), and if the key comes with another request, 422 (Unprocessable
/// Content). [`IdempotencyKeys`] has the details and the settings.
///
/// `client` tells whose request it is: every client has its own keys. Without
/// that, a client that guesses the key of another one gets the response to its
/// request (§5). Take what the server verified, such as the user of an
/// authentication wrapper ([`authenticated`](Self::authenticated)). If there
/// is nothing to tell clients apart, return the same for all, accept only keys
/// that are hard to guess, such as UUIDs, and set limits for that
/// ([`Limits::shared`]): all requests then count for one client. What changes
/// between two tries, such as the client's port, does not identify it.
///
/// A key belongs to one resource, that is to the authority, path and query
/// of the target.
///
/// The service gets the request once its content arrived, and runs in a task
/// of its own that goes on when the client closes the connection, for as long
/// as [`IdempotencyKeys::max_processing`] lets it. The response goes out once
/// it is complete. So this is not for responses that
/// stream while the work is done; give their requests [`KeyUse::Ignored`].
///
/// Put this wrapper inside those that authenticate requests, decrypt their
/// content or refuse them for other reasons, and inside `Compress` and
/// `SignResponses`, whose signature would be as old as the first response
/// otherwise. `RequireSignature` around it must ask for a signature that
/// covers `idempotency-key`: otherwise, whoever sees a signed request can
/// send it with another key. Unique nonces only keep them from doing so once
/// the request arrived.
///
/// ```
/// # #[cfg(feature = "rustcrypto")]
/// # fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::idempotency::{Documentation, IdempotencyKey, Limits};
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::server::{Idempotent, IdempotencyKeys};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let keys = IdempotencyKeys::new(provider())?
///     .documentation(Documentation::new("https://api.example.com/docs/idempotency")?)
///     .accept_if(IdempotencyKey::is_uuid)
///     .limits(Limits::default().shared())
///     .required();
/// let service = Idempotent::new(
///     keys,
///     // Nothing tells the clients of this service apart.
///     |_request: &Request<Body>| "",
///     |_request: Request<Body>| async {
///         // Creates an order, once for each key.
///         Response::new(ResponseHead::new(StatusCode::CREATED), Body::from("order 1"))
///     },
/// );
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Idempotent<N, S> {
    keys: IdempotencyKeys,
    client: N,
    inner: Arc<S>,
}

impl<N, S> Idempotent<N, S> {
    /// Wraps the [`Service`] `inner`. `client` identifies the client of a
    /// request.
    pub fn new<C>(keys: IdempotencyKeys, client: N, inner: S) -> Self
    where
        N: Fn(&Request<Body>) -> C + Send + Sync + 'static,
        C: AsRef<[u8]>,
        S: Service,
    {
        Self {
            keys,
            client,
            inner: Arc::new(inner),
        }
    }

    /// Wraps the [`AuthenticatedService`] `inner`, inside a wrapper that
    /// authenticates requests. `client` names the client of an identity `I`.
    ///
    /// ```
    /// # #[cfg(all(feature = "rustcrypto", feature = "basic"))]
    /// # fn run() -> Result<(), Box<dyn std::error::Error>> {
    /// use whitetext::security::crypto::rustcrypto::provider;
    /// use whitetext::server::{BasicLogin, Idempotent, IdempotencyKeys, RequireBasic};
    /// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
    ///
    /// let orders = Idempotent::authenticated(
    ///     IdempotencyKeys::new(provider())?,
    ///     |user: &String| user.clone(),
    ///     |_request: Request<Body>, _user: String| async {
    ///         Response::new(ResponseHead::new(StatusCode::CREATED), Body::empty())
    ///     },
    /// );
    /// let service = RequireBasic::new(
    ///     "orders",
    ///     |login: BasicLogin| async move {
    ///         let known = login.user_id() == "ann" && login.password_matches("secret");
    ///         known.then(|| login.user_id().to_owned())
    ///     },
    ///     orders,
    /// );
    /// # Ok(())
    /// # }
    /// ```
    pub fn authenticated<I, C>(keys: IdempotencyKeys, client: N, inner: S) -> Self
    where
        N: Fn(&I) -> C + Send + Sync + 'static,
        C: AsRef<[u8]>,
        S: AuthenticatedService<I>,
    {
        Self {
            keys,
            client,
            inner: Arc::new(inner),
        }
    }
}

impl<N, S: fmt::Debug> fmt::Debug for Idempotent<N, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Idempotent")
            .field("keys", &self.keys)
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<N, S, C> Service for Idempotent<N, S>
where
    N: Fn(&Request<Body>) -> C + Send + Sync + 'static,
    C: AsRef<[u8]>,
    S: Service,
{
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        let client = (self.client)(&request).as_ref().to_vec();
        let inner = Arc::clone(&self.inner);
        let run = move |request| async move { inner.call(request).await };
        self.keys.answer(&client, request, run).await
    }
}

impl<N, S, I, C> AuthenticatedService<I> for Idempotent<N, S>
where
    N: Fn(&I) -> C + Send + Sync + 'static,
    C: AsRef<[u8]>,
    S: AuthenticatedService<I>,
    I: Send + 'static,
{
    async fn call(&self, request: Request<Body>, identity: I) -> Response<Body> {
        let client = (self.client)(&identity).as_ref().to_vec();
        let inner = Arc::clone(&self.inner);
        let run = move |request| async move { inner.call(request, identity).await };
        self.keys.answer(&client, request, run).await
    }
}
