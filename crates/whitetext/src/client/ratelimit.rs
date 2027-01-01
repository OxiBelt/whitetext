//! The quotas of servers in the client
//! (draft-ietf-httpapi-ratelimit-headers-12): requests that wait until they
//! are within the limits that servers reported.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::{Instant, timeout_at};
use whitetext_core::ratelimit::{Admission, Permit, QuotaTracker};
use whitetext_core::{Method, RequestHead, ResponseHead};

use super::pool::Key;
use super::{Builder, Client};
use crate::error::{Error, ErrorKind};

/// How long a request waits for quota by default.
const DEFAULT_MAX_WAIT: Duration = Duration::from_secs(30);

type Scope = dyn Fn(&RequestHead) -> String + Send + Sync;

/// The quotas of servers that [`Client`]s keep to
/// ([`Builder::rate_limits`]): a [`QuotaTracker`] behind a mutex, on
/// Tokio's clock.
///
/// Clones share what is known, so several clients can keep to the same
/// quotas.
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use std::time::Duration;
/// use whitetext::ErrorKind;
/// use whitetext::client::{Client, RateLimits};
///
/// let limits = RateLimits::new().max_wait(Duration::from_secs(5));
/// let client = Client::builder().rate_limits(limits).build();
/// for i in 0..100 {
///     // Waits when the server said that the quota is used up.
///     match client.get(&format!("https://api.example/items/{i}")).await {
///         Ok(response) => println!("{}", response.status()),
///         Err(error) => match error.kind() {
///             ErrorKind::RateLimited(wait) => {
///                 println!("no quota for {} s", wait.as_secs());
///                 break;
///             }
///             _ => return Err(error.into()),
///         },
///     }
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct RateLimits {
    shared: Arc<Shared>,
    max_wait: Duration,
    scope: Option<Arc<Scope>>,
}

struct Shared {
    tracker: Mutex<QuotaTracker>,
    /// Wakes the requests that wait when another one ended.
    ended: Notify,
    started: Instant,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimits {
    /// Knows no quotas, with the default limits of [`QuotaTracker`].
    pub fn new() -> Self {
        Self::from_tracker(QuotaTracker::new())
    }

    /// Starts with `tracker`: its limits, and the partition dimensions that
    /// it knows, such as the user ([`QuotaTracker::set_dimension`]). Its
    /// times are durations since this call.
    pub fn from_tracker(tracker: QuotaTracker) -> Self {
        Self {
            shared: Arc::new(Shared {
                tracker: Mutex::new(tracker),
                ended: Notify::new(),
                started: Instant::now(),
            }),
            max_wait: DEFAULT_MAX_WAIT,
            scope: None,
        }
    }

    /// How long a request may wait for quota (default 30 s; 0 to never
    /// wait). One that would have to wait longer fails with
    /// [`ErrorKind::RateLimited`], at once if that is known.
    pub fn max_wait(mut self, max: Duration) -> Self {
        self.max_wait = max;
        self
    }

    /// Keeps the limits of requests apart for which `scope` returns
    /// different texts, besides those of different origins: for a client
    /// that acts for several users, or an origin whose policies are not for
    /// all of its resources, neither of which the client can know.
    pub fn scope<F>(mut self, scope: F) -> Self
    where
        F: Fn(&RequestHead) -> String + Send + Sync + 'static,
    {
        self.scope = Some(Arc::new(scope));
        self
    }

    /// The tracker itself, locked until the guard is dropped. The scope of a
    /// request is its origin, such as `https://api.example`, followed by a
    /// space and what [`scope`](Self::scope) returns, if that is set.
    ///
    /// Requests that wait already do not notice a change before their window
    /// ends or another request does: use [`forget`](Self::forget) and
    /// [`clear`](Self::clear) to let them go.
    pub fn lock(&self) -> MutexGuard<'_, QuotaTracker> {
        self.shared.lock()
    }

    /// Forgets the limits of `scope` (see [`lock`](Self::lock)), and lets
    /// its requests go.
    pub fn forget(&self, scope: &str) {
        self.lock().remove(scope);
        self.shared.ended.notify_waiters();
    }

    /// Forgets all limits, and lets all requests go.
    pub fn clear(&self) {
        self.lock().clear();
        self.shared.ended.notify_waiters();
    }

    /// The time on the clock of the tracker.
    pub fn now(&self) -> Duration {
        self.shared.started.elapsed()
    }

    /// Waits until a request to `origin` is within its limits.
    async fn admit(&self, origin: String, head: &RequestHead) -> Result<Admitted, Error> {
        let scope = match &self.scope {
            Some(scope) => format!("{origin} {}", scope(head)),
            None => origin,
        };
        let deadline = self.now().saturating_add(self.max_wait);
        loop {
            // Before the limits are read, so that no change is missed.
            let mut ended = std::pin::pin!(self.shared.ended.notified());
            ended.as_mut().enable();
            let now = self.now();
            let admission = self.lock().admit(&scope, &head.method, now);
            let (until, pending) = match admission {
                Admission::Send(permit) => {
                    return Ok(Admitted {
                        shared: Arc::clone(&self.shared),
                        permit: Some(permit),
                        sent: false,
                    });
                }
                Admission::Wait { until, pending } => (until, pending),
            };
            if now >= deadline || (until > deadline && !pending) {
                let wait = until.saturating_sub(now);
                return Err(ErrorKind::RateLimited(wait).into());
            }
            // Both are within `max_wait` of now or the tracker's longest
            // window; what a clock cannot represent is as good as never.
            let wake = self.shared.started.checked_add(until.min(deadline));
            match wake {
                Some(wake) => drop(timeout_at(wake, ended).await),
                None => ended.await,
            }
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, QuotaTracker> {
        // A panic while it was locked leaves nothing worse than a limit
        // that is wrong until its window ends.
        self.tracker.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for RateLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut f = f.debug_struct("RateLimits");
        // Formatting must not wait for (or deadlock on) a held lock.
        match self.shared.tracker.try_lock() {
            Ok(tracker) => f.field("tracker", &*tracker),
            Err(_) => f.field("tracker", &format_args!("<locked>")),
        };
        f.field("max_wait", &self.max_wait).finish_non_exhaustive()
    }
}

/// A request that counts against the limits until it ends.
pub(super) struct Admitted {
    shared: Arc<Shared>,
    permit: Option<Permit>,
    /// Whether the server may have got it.
    sent: bool,
}

impl Admitted {
    /// The request is about to be sent.
    pub(super) fn sending(&mut self) {
        self.sent = true;
    }

    /// The request got a response, or failed.
    pub(super) fn end(mut self, response: Result<&ResponseHead, &Error>) {
        match response {
            Ok(response) => {
                if let Some(permit) = self.permit.take() {
                    let now = self.shared.started.elapsed();
                    let date = crate::clock::now();
                    self.shared.lock().complete(permit, response, now, date);
                    self.shared.ended.notify_waiters();
                }
            }
            Err(error) => self.sent = !is_unprocessed(error),
        }
    }
}

/// Whether a request that failed with `error` was not processed: there was
/// no connection, or the server refused it as such. An earlier attempt on a
/// connection that turned out to be stale does not count then.
fn is_unprocessed(error: &Error) -> bool {
    match error.kind() {
        ErrorKind::Io(io) => io.kind() == std::io::ErrorKind::ConnectionRefused,
        #[cfg(feature = "h2")]
        ErrorKind::Http2Stream(_) => super::h2::is_refused(error),
        _ => false,
    }
}

impl Drop for Admitted {
    /// The request failed or was given up.
    fn drop(&mut self) {
        if let Some(permit) = self.permit.take() {
            let mut tracker = self.shared.lock();
            if self.sent {
                tracker.cancel(permit);
            } else {
                tracker.release(permit);
            }
            drop(tracker);
            self.shared.ended.notify_waiters();
        }
    }
}

impl Builder {
    /// Keeps requests to the quotas that servers report in `RateLimit` and
    /// `Retry-After` (draft-ietf-httpapi-ratelimit-headers-12). Off by
    /// default.
    ///
    /// A request that would exceed what its origin said is left waits until
    /// the effective window ends, or another response says that there is
    /// more, for up to [`RateLimits::max_wait`]. [`QuotaTracker`] has the
    /// rules: a limit is for every request to the origin, unless
    /// `RateLimit-Partition` tells otherwise or [`RateLimits::scope`] does,
    /// and none counts for longer than ten minutes by default. When a window
    /// ends, one request goes ahead to find out what is left. Requests do not
    /// queue: a new one can go before others that wait.
    ///
    /// Each hop of a redirect and each attempt after a challenge counts;
    /// requests that the cache answers do not, nor do `CONNECT` requests,
    /// tunnels and WebSocket handshakes. One that fails counts unless the
    /// server refused the connection, or the request as unprocessed. A request
    /// within the limits can still get a 429 (Too Many Requests) response,
    /// which is returned: the client does not send it again. Only a response that
    /// asks for another signature of the client as an agent
    /// (`Builder::web_bot_auth`) is answered with a second request. That one
    /// keeps to the limits too, and if it would wait for too long, the error
    /// takes the place of the response.
    pub fn rate_limits(mut self, limits: RateLimits) -> Self {
        self.config.rate_limits = Some(limits);
        self
    }
}

impl Client {
    /// Waits until the request `head` for `key` is within the limits of its
    /// server, if the client keeps to them.
    pub(super) async fn await_quota(
        &self,
        key: &Key,
        head: &RequestHead,
    ) -> Result<Option<Admitted>, Error> {
        match &self.inner.config.rate_limits {
            Some(limits) if head.method != Method::CONNECT => {
                limits.admit(key.origin(), head).await.map(Some)
            }
            _ => Ok(None),
        }
    }
}
