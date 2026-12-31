//! The quota of a server's policy, by partition (§5, §6).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use core::fmt;
use core::time::Duration;

use super::{QuotaPolicy, QuotaUnit, ServiceLimit};

/// How many partitions a [`Limiter`] keeps by default.
pub const DEFAULT_MAX_PARTITIONS: usize = 65_536;

/// The longest window that a [`Limiter`] takes, in seconds.
const MAX_WINDOW: u64 = u32::MAX as u64;

const NANOS: u128 = 1_000_000_000;

/// The quota of one policy, for each partition that uses it.
///
/// The quota is not restored at the end of a window but bit by bit, as in a
/// token bucket: a partition has at most the quota `q` of the policy, and
/// regains `q` units in each window `w`. So a client that was idle can use
/// `q` units at once, and one that never pauses gets `q` units in each
/// window; no stretch as long as a window ever has more than `2q`. No two
/// clients wait for the same moment, which the draft warns of (§9.5).
///
/// What it reports keeps what is available and the effective window in the
/// proportion of the policy, never above its rate (§5): `a=50` of 100 units
/// in 60 seconds comes with `w=30`. Without units left the effective window
/// ends when there is one again.
///
/// Times are durations since a moment that the caller chooses, and must
/// come from a clock that does not go back.
///
/// ```
/// use core::time::Duration;
/// use whitetext_core::ratelimit::{Limiter, QuotaPolicy};
///
/// let policy = QuotaPolicy::new("burst", 2)?.with_window(10);
/// let mut limiter = Limiter::new(policy)?;
/// let now = Duration::ZERO;
/// assert!(limiter.take(b"alice", 1, now).allowed());
/// assert!(limiter.take(b"alice", 1, now).allowed());
/// let refused = limiter.take(b"alice", 1, now);
/// assert_eq!((refused.allowed(), refused.retry_after()), (false, 5));
/// assert!(limiter.take(b"bob", 1, now).allowed());
/// assert!(limiter.take(b"alice", 1, Duration::from_secs(5)).allowed());
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
///
/// It keeps [`DEFAULT_MAX_PARTITIONS`] partitions, or
/// [`with_max_partitions`](Self::with_max_partitions). Beyond that, the
/// partition whose quota is restored first is forgotten, which gives it the
/// rest of its quota early. The keys are kept as they are: bound the length
/// of keys that clients choose.
#[derive(Clone)]
pub struct Limiter {
    policy: QuotaPolicy,
    /// The window of the policy in nanoseconds.
    window: u128,
    /// When the quota of each partition is whole again, in nanoseconds
    /// times the quota of the policy, so that a unit is a whole number. A
    /// partition with its whole quota is not here.
    whole_at: BTreeMap<Arc<[u8]>, u128>,
    /// The same, by time.
    order: BTreeSet<(u128, Arc<[u8]>)>,
    max_partitions: usize,
}

impl Limiter {
    /// The quota of `policy`, whole for every partition. The policy must
    /// have a quota and a window of at most 2^32 - 1 seconds, and count
    /// something that is used up: concurrent requests are not.
    pub fn new(policy: QuotaPolicy) -> Result<Self, InvalidPolicy> {
        if *policy.unit() == QuotaUnit::ConcurrentRequests {
            return Err(InvalidPolicy::Concurrency);
        }
        if policy.quota() == 0 {
            return Err(InvalidPolicy::NoQuota);
        }
        let window = policy.window().ok_or(InvalidPolicy::NoWindow)?;
        if window > MAX_WINDOW {
            return Err(InvalidPolicy::LongWindow);
        }
        Ok(Self {
            policy,
            window: u128::from(window) * NANOS,
            whole_at: BTreeMap::new(),
            order: BTreeSet::new(),
            max_partitions: DEFAULT_MAX_PARTITIONS,
        })
    }

    /// Keeps at most `max` partitions, at least one.
    pub fn with_max_partitions(mut self, max: usize) -> Self {
        self.max_partitions = max.max(1);
        while self.whole_at.len() > self.max_partitions {
            self.forget_first();
        }
        self
    }

    /// The policy.
    pub fn policy(&self) -> &QuotaPolicy {
        &self.policy
    }

    /// How many partitions have used some of their quota, as far as they
    /// are remembered.
    pub fn len(&self) -> usize {
        self.whole_at.len()
    }

    /// Whether no partition is remembered.
    pub fn is_empty(&self) -> bool {
        self.whole_at.is_empty()
    }

    /// Whether a request that costs `cost` units is within the quota of
    /// `partition` at `now`, without using any. Check every policy that a
    /// request is subject to before the first [`take`](Self::take), so that
    /// a refused request uses no quota.
    pub fn check(&self, partition: &[u8], cost: u64, now: Duration) -> Usage {
        self.usage(partition, cost, nanos(now)).0
    }

    /// Uses `cost` units of the quota of `partition` at `now`, or none if
    /// there are fewer.
    pub fn take(&mut self, partition: &[u8], cost: u64, now: Duration) -> Usage {
        let now = nanos(now);
        let (usage, whole_at) = self.usage(partition, cost, now);
        if !usage.allowed || cost == 0 {
            return usage;
        }
        // Makes room faster than new partitions take it.
        for _ in 0..2 {
            match self.order.first() {
                Some((at, _)) if *at <= now * self.quota() => self.forget_first(),
                _ => break,
            }
        }
        let key = match self.whole_at.remove_entry(partition) {
            Some((key, before)) => {
                self.order.remove(&(before, key.clone()));
                key
            }
            None => {
                if self.whole_at.len() >= self.max_partitions {
                    self.forget_first();
                }
                Arc::from(partition)
            }
        };
        self.whole_at.insert(key.clone(), whole_at);
        self.order.insert((whole_at, key));
        usage
    }

    fn quota(&self) -> u128 {
        u128::from(self.policy.quota())
    }

    /// The usage, and when the quota is whole again if it is allowed.
    ///
    /// Nothing here overflows: the quota is below 2^50, the window below
    /// 2^62 nanoseconds and `now` below 2^64.
    fn usage(&self, partition: &[u8], cost: u64, now: u128) -> (Usage, u128) {
        let quota = self.quota();
        // Times and quotas in nanoseconds times the quota: a unit is worth
        // `window`, and a nanosecond restores `quota`.
        let now = now * quota;
        let whole = quota * self.window;
        let whole_at = self.whole_at.get(partition).copied().unwrap_or(0);
        let used = whole_at.saturating_sub(now).min(whole);
        let needed = used + u128::from(cost.min(self.policy.quota() + 1)) * self.window;
        let allowed = needed <= whole;
        let after = if allowed { needed } else { used };
        // At most the quota.
        let available = u64::try_from((whole - after) / self.window).unwrap_or(u64::MAX);
        let seconds = |span: u128| seconds(span, quota);
        let window = if available > 0 {
            seconds(u128::from(available) * self.window)
        } else {
            seconds(after + self.window - whole)
        };
        let retry_after = if allowed {
            0
        } else if cost > self.policy.quota() {
            // Never enough: a window, as if.
            seconds(whole)
        } else {
            seconds(needed - whole).max(window)
        };
        let usage = Usage {
            allowed,
            available,
            window,
            retry_after,
            cost,
        };
        (usage, now + after)
    }

    fn forget_first(&mut self) {
        if let Some((_, key)) = self.order.pop_first() {
            self.whole_at.remove(&key);
        }
    }
}

/// `now` in nanoseconds; more than 584 years are as many.
fn nanos(now: Duration) -> u128 {
    now.as_nanos().min(u128::from(u64::MAX))
}

/// A span in nanoseconds times `quota` as seconds, rounded up.
fn seconds(span: u128, quota: u128) -> u64 {
    u64::try_from(span.div_ceil(quota * NANOS)).unwrap_or(u64::MAX)
}

impl fmt::Debug for Limiter {
    /// The policy and how many partitions there are: keys may identify
    /// users.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Limiter")
            .field("policy", &self.policy)
            .field("partitions", &self.whole_at.len())
            .field("max_partitions", &self.max_partitions)
            .finish()
    }
}

/// What a [`Limiter`] says about a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    allowed: bool,
    available: u64,
    window: u64,
    retry_after: u64,
    cost: u64,
}

impl Usage {
    /// Whether the request is within the quota.
    pub fn allowed(&self) -> bool {
        self.allowed
    }

    /// The units that are left, after the request if it is allowed.
    pub fn available(&self) -> u64 {
        self.available
    }

    /// The effective window in seconds.
    pub fn window(&self) -> u64 {
        self.window
    }

    /// For a refused request, the seconds until it is allowed if nothing
    /// else uses the quota, not less than the effective window (§5);
    /// otherwise 0. A request that costs more than the whole quota is never
    /// allowed; its value is a window.
    pub fn retry_after(&self) -> u64 {
        self.retry_after
    }

    /// The member of the `RateLimit` field for `policy`, without a
    /// partition key.
    pub fn to_limit(&self, policy: &QuotaPolicy) -> ServiceLimit {
        let limit = ServiceLimit::of(policy.name().clone(), self.available);
        limit.with_window(self.window).with_cost(self.cost)
    }
}

/// A policy that a [`Limiter`] cannot enforce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidPolicy {
    /// The quota is 0.
    NoQuota,
    /// There is no window.
    NoWindow,
    /// The window is longer than 2^32 - 1 seconds.
    LongWindow,
    /// The unit is [`QuotaUnit::ConcurrentRequests`].
    Concurrency,
}

impl fmt::Display for InvalidPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoQuota => "quota policy without a quota",
            Self::NoWindow => "quota policy without a window",
            Self::LongWindow => "quota policy with too long a window",
            Self::Concurrency => "quota policy for concurrent requests",
        })
    }
}

impl core::error::Error for InvalidPolicy {}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(quota: u64, window: u64) -> Limiter {
        let policy = QuotaPolicy::new("p", quota).unwrap().with_window(window);
        Limiter::new(policy).unwrap()
    }

    fn at(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    #[test]
    fn restores_the_quota_bit_by_bit() {
        let mut limiter = limiter(100, 60);
        let whole = limiter.check(b"", 0, at(0));
        assert_eq!((whole.available(), whole.window()), (100, 60));
        for left in (0..100).rev() {
            let usage = limiter.take(b"", 1, at(0));
            assert!(usage.allowed());
            assert_eq!(usage.available(), left);
            // The rate of the policy, rounded up.
            let window = if left == 0 {
                1
            } else {
                (left * 60).div_ceil(100)
            };
            assert_eq!(usage.window(), window);
        }
        // One unit each 600 ms.
        assert!(!limiter.take(b"", 1, at(599)).allowed());
        assert_eq!(limiter.check(b"", 1, at(599)).retry_after(), 1);
        assert!(limiter.take(b"", 1, at(600)).allowed());
        assert!(!limiter.take(b"", 1, at(600)).allowed());
        assert_eq!(limiter.check(b"", 0, at(30_600)).available(), 50);
        assert_eq!(limiter.check(b"", 0, at(60_600)).available(), 100);
        // A refused request costs nothing, and neither does a check.
        assert_eq!(limiter.check(b"", 101, at(60_600)).available(), 100);
    }

    #[test]
    fn slow_quotas_and_costs() {
        let mut limiter = limiter(10, 86_400);
        assert_eq!(limiter.take(b"", 7, at(0)).available(), 3);
        let refused = limiter.take(b"", 5, at(0));
        // Two units take 17280 s, but the client can use the three that
        // are left for longer.
        assert_eq!((refused.available(), refused.window()), (3, 25_920));
        assert_eq!(refused.retry_after(), 25_920);
        let refused = limiter.take(b"", 9, at(0));
        assert_eq!(refused.retry_after(), 51_840);
        // Never.
        let refused = limiter.take(b"", 11, at(0));
        assert_eq!((refused.allowed(), refused.retry_after()), (false, 86_400));
        assert!(!limiter.check(b"x", u64::MAX, at(0)).allowed());
        assert_eq!(
            limiter.take(b"", 3, at(0)).to_limit(limiter.policy()),
            ServiceLimit::new("p", 0)
                .unwrap()
                .with_window(8640)
                .with_cost(3)
        );
    }

    #[test]
    fn extremes_do_not_overflow() {
        let mut limiter = limiter(u64::MAX, u64::from(u32::MAX));
        let quota = limiter.policy().quota();
        for now in [Duration::ZERO, at(1), Duration::MAX] {
            let usage = limiter.take(b"", quota, now);
            assert!(usage.allowed() || now == at(1));
            assert!(!limiter.take(b"", quota + 1, now).allowed());
        }
        // The clock went back.
        let usage = limiter.check(b"", 1, Duration::ZERO);
        assert_eq!((usage.allowed(), usage.available()), (false, 0));
        for (policy, error) in [
            (QuotaPolicy::new("p", 0), InvalidPolicy::NoQuota),
            (QuotaPolicy::new("p", 1), InvalidPolicy::NoWindow),
        ] {
            assert_eq!(Limiter::new(policy.unwrap()).unwrap_err(), error);
        }
        let long = QuotaPolicy::new("p", 1).unwrap().with_window(1 << 32);
        assert_eq!(Limiter::new(long).unwrap_err(), InvalidPolicy::LongWindow);
        let unit = QuotaPolicy::new("p", 1).unwrap().with_window(1);
        let unit = unit.with_unit(QuotaUnit::ConcurrentRequests);
        assert_eq!(Limiter::new(unit).unwrap_err(), InvalidPolicy::Concurrency);
    }

    #[test]
    fn forgets_partitions() {
        let mut limiter = limiter(2, 10).with_max_partitions(2);
        limiter.take(b"a", 2, at(0));
        limiter.take(b"b", 1, at(0));
        // Makes `b`, whose quota is whole first, give way.
        limiter.take(b"c", 1, at(1));
        assert_eq!(limiter.len(), 2);
        assert!(!limiter.check(b"a", 1, at(1)).allowed());
        assert!(limiter.check(b"b", 2, at(1)).allowed());
        // Those with their whole quota go first.
        limiter.take(b"d", 1, at(20_000));
        assert_eq!(limiter.len(), 1);
        limiter = limiter.with_max_partitions(0);
        limiter.take(b"e", 1, at(20_000));
        assert_eq!(limiter.len(), 1);
        assert!(!alloc::format!("{limiter:?}").contains("[101]"));
    }
}
