//! When a client sends a request again with its key (§2.7).

use alloc::vec::Vec;
use core::time::Duration;

use crate::date::{HttpDate, RetryAfter};
use crate::{HeaderName, ResponseHead, StatusCode};

/// How often a client sends a request with an idempotency key again, and
/// after which answers.
///
/// Only for resources that are known to honor the key: others process the
/// request every time (§2.5.1). What they document about errors goes before
/// these defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RetryPolicy {
    /// How many times the request is sent again: 4 by default.
    pub max_retries: u32,
    /// The wait before the first retry, which doubles for each one after
    /// that: half a second by default.
    pub delay: Duration,
    /// The longest wait: 30 seconds by default. A response whose
    /// `Retry-After` asks for a longer one is taken as final.
    pub max_delay: Duration,
    /// How long each try may take until the response starts: without limit
    /// by default.
    pub timeout: Option<Duration>,
    /// The status codes after which the request is sent again. By default,
    /// these are 408 (Request Timeout), 409 (Conflict), with which a resource
    /// says that it is still processing the request (§2.7), 429 (Too Many
    /// Requests), 502 (Bad Gateway), 503 (Service Unavailable) and 504
    /// (Gateway Timeout).
    ///
    /// 500 (Internal Server Error) is not one, since a resource may keep it
    /// as the response to the key, and neither are 400 and 422, which say
    /// that the request must be corrected.
    pub statuses: Vec<StatusCode>,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 4,
            delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(30),
            timeout: None,
            statuses: [
                StatusCode::REQUEST_TIMEOUT,
                StatusCode::CONFLICT,
                StatusCode::TOO_MANY_REQUESTS,
                StatusCode::BAD_GATEWAY,
                StatusCode::SERVICE_UNAVAILABLE,
                StatusCode::GATEWAY_TIMEOUT,
            ]
            .into(),
        }
    }
}

/// The retries of one request.
///
/// ```
/// use core::time::Duration;
/// use whitetext_core::idempotency::{Retries, RetryPolicy};
/// use whitetext_core::{ResponseHead, StatusCode};
///
/// let mut retries = Retries::new(RetryPolicy::default());
/// // No response came: wait, then send the same request with the same key.
/// assert_eq!(retries.after_failure(), Some(Duration::from_millis(500)));
/// let busy = ResponseHead::new(StatusCode::CONFLICT);
/// assert_eq!(retries.after_response(&busy, None), Some(Duration::from_secs(1)));
/// let created = ResponseHead::new(StatusCode::CREATED);
/// assert_eq!(retries.after_response(&created, None), None);
/// ```
#[derive(Clone, Debug)]
pub struct Retries {
    policy: RetryPolicy,
    done: u32,
}

impl Retries {
    /// None yet.
    pub fn new(policy: RetryPolicy) -> Self {
        Self { policy, done: 0 }
    }

    /// How the request is sent again.
    pub fn policy(&self) -> &RetryPolicy {
        &self.policy
    }

    /// How long to wait before the request is sent again when no response
    /// arrived, or `None` to give up.
    pub fn after_failure(&mut self) -> Option<Duration> {
        self.next(None)
    }

    /// How long to wait before the request is sent again after `response`,
    /// or `None` if that is the final one. `now` is for a `Retry-After` that
    /// is a date; without it such a date is ignored.
    pub fn after_response(
        &mut self,
        response: &ResponseHead,
        now: Option<HttpDate>,
    ) -> Option<Duration> {
        if !self.policy.statuses.contains(&response.status) {
            return None;
        }
        self.next(retry_after(response, now))
    }

    /// The next wait, at least `least`.
    fn next(&mut self, least: Option<Duration>) -> Option<Duration> {
        let least = least.unwrap_or_default();
        if self.done >= self.policy.max_retries || least > self.policy.max_delay {
            return None;
        }
        let doubled = 1u32.checked_shl(self.done).unwrap_or(u32::MAX);
        self.done += 1;
        let delay = self.policy.delay.saturating_mul(doubled);
        Some(delay.min(self.policy.max_delay).max(least))
    }
}

/// The wait that `Retry-After` asks for (RFC 9110 §10.2.3).
fn retry_after(response: &ResponseHead, now: Option<HttpDate>) -> Option<Duration> {
    let mut lines = response.headers.get_all(HeaderName::RETRY_AFTER);
    let (Some(value), None) = (lines.next(), lines.next()) else {
        return None;
    };
    let parsed = match now {
        Some(now) => RetryAfter::parse_at(value.as_bytes(), now),
        None => RetryAfter::parse(value.as_bytes()),
    };
    let seconds = match parsed.ok()? {
        RetryAfter::Delay(seconds) => seconds,
        RetryAfter::Date(date) => {
            let seconds = date.unix_secs().saturating_sub(now?.unix_secs());
            u64::try_from(seconds).unwrap_or(0)
        }
    };
    Some(Duration::from_secs(seconds))
}
