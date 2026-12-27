//! A bound on how many credentials are revoked (RFC 10095 §4).

use core::time::Duration;

/// A token bucket: how often a server acts on credentials that came over an
/// insecure channel.
///
/// An attacker can send guessed credentials in cleartext to have the valid
/// ones among them revoked; a server MUST guard against that (§4). A bucket
/// lets a burst through and then a steady rate, whatever number of guesses
/// arrives.
///
/// ```
/// use core::time::Duration;
/// use whitetext_core::credential_protection::RateLimit;
///
/// let seconds = Duration::from_secs;
/// // Two at once, and one more every 30 seconds.
/// let mut limit = RateLimit::new(2, seconds(60));
/// assert!(limit.take(seconds(0)));
/// assert!(limit.take(seconds(0)));
/// assert!(!limit.take(seconds(29)));
/// assert!(limit.take(seconds(30)));
/// assert!(!limit.take(seconds(31)));
/// ```
#[derive(Clone, Debug)]
pub struct RateLimit {
    /// How long it takes to earn one action; `None` if none are allowed.
    interval: Option<Duration>,
    /// How much unspent time counts at most: a full burst.
    burst: Duration,
    /// The time up to which the actions so far have spent.
    spent: Duration,
}

impl RateLimit {
    /// At most `max` actions at once, and `max` more for every `per` that
    /// passes. A `max` of 0 allows none, and a `per` of zero any number.
    pub fn new(max: u32, per: Duration) -> Self {
        // Not free just because it is shorter than a nanosecond.
        let shortest = per.min(Duration::from_nanos(1));
        let interval = per.checked_div(max).map(|time| time.max(shortest));
        Self {
            interval,
            burst: interval.unwrap_or_default().saturating_mul(max),
            spent: Duration::ZERO,
        }
    }

    /// Whether one more action is allowed at `now`, and counts it if so.
    ///
    /// `now` is on a monotonic clock: the time since any fixed moment, such
    /// as the start of the server. A clock that goes back earns nothing
    /// until it is where it was.
    pub fn take(&mut self, now: Duration) -> bool {
        let Some(interval) = self.interval else {
            return false;
        };
        let ahead = self.spent.saturating_sub(now);
        let allowed = ahead.saturating_add(interval) <= self.burst;
        if allowed {
            self.spent = self.spent.max(now).saturating_add(interval);
        }
        allowed
    }
}
