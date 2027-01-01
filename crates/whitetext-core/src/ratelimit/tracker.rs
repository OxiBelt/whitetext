//! What a client knows of the quotas of servers (§7).

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use super::{
    Dimension, METHOD, Partition, PolicyName, QuotaPolicy, QuotaUnit, ServiceLimit, method_value,
};
use crate::date::{HttpDate, RetryAfter};
use crate::{HeaderMap, HeaderName, Method, ResponseHead, StatusCode};

/// How many scopes a [`QuotaTracker`] remembers by default.
pub const DEFAULT_MAX_SCOPES: usize = 256;

/// The longest that a [`QuotaTracker`] heeds a limit by default: ten
/// minutes, which the draft suggests (§9.5.1).
pub const DEFAULT_MAX_WINDOW: Duration = Duration::from_secs(600);

/// How many policies and limits a [`QuotaTracker`] remembers of a scope.
const MAX_PER_SCOPE: usize = 64;

/// The longest policy name and partition key that a [`QuotaTracker`]
/// remembers. Limits with longer ones are ignored.
const MAX_TEXT: usize = 256;

/// The most dimensions of a policy, and the longest that they are together,
/// that a [`QuotaTracker`] remembers. Those of a larger one are opaque.
const MAX_DIMENSIONS: usize = 16;
const MAX_DIMENSIONS_TEXT: usize = 1024;

/// The limits that servers told a client, and the requests that it sent
/// since, to tell whether the next one is within them.
///
/// Limits belong to a scope that the caller names, such as an origin, since
/// a limit of one server says nothing about another. Within a scope, a
/// limit is for every request, unless the server says how it divides the
/// quota:
///
/// - a `RateLimit-Partition` item whose fixed dimensions differ from the
///   request's rules its policy out;
/// - a limit with a partition key is for the requests with that key, if the
///   client can construct it: from the request method and the dimensions
///   that [`set_dimension`](Self::set_dimension) names. If it cannot, or if
///   the server's key is another than the one constructed for a request,
///   the policy's keys are opaque, and only its last limit counts.
///
/// Before a request, [`admit`](Self::admit) says whether it is within the
/// limits; after it, [`complete`](Self::complete) takes the response, or
/// [`cancel`](Self::cancel) the lack of one. In between, and until a
/// response says what is left, the request counts against the limits with
/// the cost that the server last gave, and at least one unit if the policy
/// counts requests. How many requests run at the same time is not counted:
/// of a policy for `concurrent-requests`, only a limit with nothing left is
/// heeded.
///
/// Responses to requests that were on their way at the same time come in any
/// order. What one says is left may not count the requests that ended since
/// its own was sent, so these are taken off, unless that gives less than was
/// known to be left before.
///
/// At the end of its effective window a limit is not taken for restored
/// (§3.1.2): what was left stays available, and at least one unit, so that
/// one request can find out while the others wait for its response, each
/// taken to cost at least one unit. If the responses say nothing, the limit
/// is forgotten.
///
/// `Retry-After` in a 429 (Too Many Requests) or 503 (Service Unavailable)
/// response takes precedence over the effective window (§7): the limits
/// that the response names, or the whole scope if it names none, are
/// exhausted until then. No limit is heeded for longer than
/// [`DEFAULT_MAX_WINDOW`], or [`with_max_window`](Self::with_max_window). A
/// limit without an effective window says nothing about time: it changes
/// what is left of a limit that is known, and is ignored otherwise. The
/// fields of a response with an `Age` are ignored (§8.4), and so are limits
/// whose names or partition keys are longer than 256 bytes.
///
/// Times are durations since a moment that the caller chooses, and must
/// come from a clock that does not go back.
#[derive(Clone)]
pub struct QuotaTracker {
    scopes: BTreeMap<String, Scope>,
    dimensions: BTreeMap<String, String>,
    max_scopes: usize,
    max_window: Duration,
    /// The last number given to a limit or the use of a scope.
    last: u64,
}

#[derive(Clone, Default)]
struct Scope {
    policies: BTreeMap<PolicyName, Known>,
    limits: Vec<Limit>,
    last_use: u64,
}

/// What is known of a policy besides its limits.
#[derive(Clone, Default)]
struct Known {
    cost: Cost,
    /// None also if it is too large to remember.
    partition: Option<Partition>,
    /// The server's keys are not those that the client constructs.
    opaque: bool,
    /// The partition key of the last limit.
    last_key: Option<Vec<u8>>,
}

/// What a request is taken to cost in the unit of a policy.
#[derive(Clone, Copy, Default)]
enum Cost {
    /// What the server said, at least one: the unit is requests.
    #[default]
    Request,
    /// What the server said, or nothing.
    Given,
    /// Nothing: the unit is not used up.
    Free,
}

impl Cost {
    fn of(unit: &QuotaUnit) -> Self {
        match unit {
            QuotaUnit::Requests => Self::Request,
            QuotaUnit::ConcurrentRequests => Self::Free,
            _ => Self::Given,
        }
    }

    fn units(self, given: Option<u64>) -> u64 {
        match self {
            Self::Request => given.unwrap_or(1).max(1),
            Self::Given => given.unwrap_or(0),
            Self::Free => 0,
        }
    }
}

#[derive(Clone)]
struct Limit {
    /// A new number for each window and `Retry-After`, so that requests sent
    /// before no longer count.
    id: u64,
    /// The policy and partition key; none for a `Retry-After` alone.
    policy: Option<(PolicyName, Option<Vec<u8>>)>,
    /// What the server last said is left.
    reported: u64,
    /// What is left, but for the requests on their way.
    available: u64,
    /// The cost of requests on their way.
    in_flight: u64,
    /// The cost of all requests that ended.
    ended: u64,
    /// The end of the effective window.
    until: Duration,
    window: Duration,
    /// What the next request is taken to cost.
    cost: u64,
    /// The window ended without news.
    renewed: bool,
}

impl Limit {
    fn left(&self) -> u64 {
        self.available.saturating_sub(self.in_flight)
    }

    /// What the next request is taken to cost: at least one unit if it is
    /// to find out what is left.
    fn next_cost(&self) -> u64 {
        self.cost.max(u64::from(self.renewed))
    }
}

/// Whether a request can be sent, from [`QuotaTracker::admit`].
#[derive(Debug)]
#[must_use = "a permit counts as a request until it is completed or cancelled"]
pub enum Admission {
    /// It can. Give the permit back when the request ends.
    Send(Permit),
    /// It would exceed a limit. Ask again at `until`, or as soon as another
    /// request of the scope ends.
    Wait {
        /// When the effective windows of the limits that it would exceed
        /// have ended.
        until: Duration,
        /// Whether the responses to requests on their way could allow it
        /// sooner.
        pending: bool,
    },
}

/// A request that counts against the limits of its scope.
pub struct Permit {
    scope: String,
    method: Method,
    counts: Vec<Count>,
}

/// How a request counts against a limit.
#[derive(Clone, Copy, Debug)]
struct Count {
    /// [`Limit::id`].
    id: u64,
    cost: u64,
    /// [`Limit::ended`] when it was sent.
    ended: u64,
}

impl fmt::Debug for Permit {
    /// Without the scope, which may name a user.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Permit")
            .field("method", &self.method)
            .field("limits", &self.counts.len())
            .finish_non_exhaustive()
    }
}

impl Permit {
    fn count(&self, limit: &Limit) -> Option<&Count> {
        self.counts.iter().find(|count| count.id == limit.id)
    }
}

impl Default for QuotaTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl QuotaTracker {
    /// Knows no limits.
    pub const fn new() -> Self {
        Self {
            scopes: BTreeMap::new(),
            dimensions: BTreeMap::new(),
            max_scopes: DEFAULT_MAX_SCOPES,
            max_window: DEFAULT_MAX_WINDOW,
            last: 0,
        }
    }

    /// Remembers at most `max` scopes, at least one; beyond that a new one
    /// replaces the one whose last request is the longest ago.
    pub fn with_max_scopes(mut self, max: usize) -> Self {
        self.max_scopes = max.max(1);
        while self.scopes.len() > self.max_scopes {
            self.evict_scope();
        }
        self
    }

    /// Heeds no limit for longer than `max`, whatever a server says.
    pub fn with_max_window(mut self, max: Duration) -> Self {
        self.max_window = max;
        self
    }

    /// Sets the value of the partition dimension `name` for the requests of
    /// this client, such as [`USER_ID`](super::USER_ID). That of
    /// [`METHOD`] always comes from the request.
    pub fn set_dimension(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.dimensions.insert(name.into(), value.into());
    }

    /// Whether a request with `method` in `scope` is within the limits at
    /// `now`. If so, it counts against them from now on.
    pub fn admit(&mut self, scope: &str, method: &Method, now: Duration) -> Admission {
        self.last += 1;
        let mut permit = Permit {
            scope: scope.into(),
            method: method.clone(),
            counts: Vec::new(),
        };
        let Some(scope) = self.scopes.get_mut(scope) else {
            return Admission::Send(permit);
        };
        scope.last_use = self.last;
        let Scope {
            policies, limits, ..
        } = scope;
        let mut wait: Option<(Duration, bool)> = None;
        for limit in limits.iter_mut() {
            if !applies(policies, limit, &self.dimensions, method) {
                continue;
            }
            if limit.until <= now {
                self.last += 1;
                limit.id = self.last;
                limit.available = limit.left().max(1);
                limit.reported = limit.available;
                limit.in_flight = 0;
                limit.until = now.saturating_add(limit.window);
                limit.renewed = true;
            }
            if limit.left() == 0 {
                let (until, pending) = wait.unwrap_or((limit.until, true));
                wait = Some((until.max(limit.until), pending && limit.in_flight > 0));
            }
            permit.counts.push(Count {
                id: limit.id,
                cost: limit.next_cost(),
                ended: limit.ended,
            });
        }
        if let Some((until, pending)) = wait {
            return Admission::Wait { until, pending };
        }
        for limit in limits.iter_mut() {
            if let Some(count) = permit.count(limit) {
                limit.in_flight = limit.in_flight.saturating_add(count.cost);
            }
        }
        Admission::Send(permit)
    }

    /// Takes `response`, the final response to the request of `permit`,
    /// which came at `now`. `date` is the time of day, for a `Retry-After`
    /// that is a date in a response without a `Date`.
    pub fn complete(
        &mut self,
        permit: Permit,
        response: &ResponseHead,
        now: Duration,
        date: HttpDate,
    ) {
        let headers = &response.headers;
        let cached = headers
            .get(HeaderName::AGE)
            .is_some_and(|age| age.as_bytes().iter().any(|b| (b'1'..=b'9').contains(b)));
        let mut limits = if cached {
            Vec::new()
        } else {
            ServiceLimit::from_headers(headers)
        };
        limits.retain(|limit| {
            let key = limit.partition_key().unwrap_or_default();
            limit.policy().as_str().len() <= MAX_TEXT && key.len() <= MAX_TEXT
        });
        limits.truncate(MAX_PER_SCOPE);
        let retry_after = match response.status {
            StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE if !cached => {
                retry_delay(headers, date)
            }
            _ => None,
        };
        if let Some(scope) = self.scopes.get_mut(&permit.scope) {
            scope.settle(&permit, |_| true);
        }
        self.note(&permit, headers, &limits, retry_after, now);
        // A limit that was renewed to find out, and that no response to
        // the requests since then says anything about.
        if let Some(scope) = self.scopes.get_mut(&permit.scope) {
            let limits = &mut scope.limits;
            limits.retain(|limit| {
                !limit.renewed || limit.in_flight > 0 || permit.count(limit).is_none()
            });
        }
    }

    /// Notes what a response says about the limits.
    fn note(
        &mut self,
        permit: &Permit,
        headers: &HeaderMap,
        limits: &[ServiceLimit],
        retry_after: Option<Duration>,
        now: Duration,
    ) {
        if limits.is_empty() && retry_after.is_none() {
            return;
        }
        if !self.scopes.contains_key(&permit.scope) {
            while self.scopes.len() >= self.max_scopes {
                self.evict_scope();
            }
        }
        self.last += 1;
        let scope = self.scopes.entry(permit.scope.clone()).or_default();
        scope.last_use = self.last;
        let retry_after = retry_after.map(|delay| delay.min(self.max_window));
        if limits.is_empty() {
            if let Some(delay) = retry_after {
                self.last += 1;
                scope.set(None, self.last, None, (0, 0), Some(delay), now);
            }
            return;
        }
        scope.learn(headers, limits, &self.dimensions, &permit.method);
        for limit in limits {
            let name = limit.policy();
            let known = scope.policies.get(name);
            let cost = known.map(|known| known.cost).unwrap_or_default();
            let cost = cost.units(limit.cost());
            let window = limit.window().map(Duration::from_secs);
            let (available, window) = match retry_after {
                Some(delay) => (0, Some(delay)),
                None => (limit.available(), window.map(|w| w.min(self.max_window))),
            };
            let policy = Some((name.clone(), limit.partition_key().map(<[u8]>::to_vec)));
            // `Retry-After` counts whenever the request was sent.
            let permit = retry_after.is_none().then_some(permit);
            self.last += 1;
            scope.set(policy, self.last, permit, (available, cost), window, now);
        }
    }

    /// The request of `permit` ended without a response. It may have used
    /// quota, which counts until the end of the window.
    pub fn cancel(&mut self, permit: Permit) {
        if let Some(scope) = self.scopes.get_mut(&permit.scope) {
            // If the limit was renewed, another request has to find out what
            // is left.
            scope.settle(&permit, |limit| !limit.renewed);
        }
    }

    /// The server surely did not process the request of `permit`, such as
    /// one that could not be sent: it used no quota.
    pub fn release(&mut self, permit: Permit) {
        if let Some(scope) = self.scopes.get_mut(&permit.scope) {
            scope.settle(&permit, |_| false);
        }
    }

    /// The limits of `scope` whose windows have not ended at `now`: the
    /// policy, or `None` for a `Retry-After` alone, the units that are left,
    /// and when the window ends.
    pub fn limits(
        &self,
        scope: &str,
        now: Duration,
    ) -> impl Iterator<Item = (Option<&PolicyName>, u64, Duration)> {
        let limits = self.scopes.get(scope).into_iter().flat_map(|s| &s.limits);
        limits.filter(move |limit| limit.until > now).map(|limit| {
            let policy = limit.policy.as_ref().map(|(name, _)| name);
            (policy, limit.left(), limit.until)
        })
    }

    /// Forgets the limits of `scope`.
    pub fn remove(&mut self, scope: &str) {
        self.scopes.remove(scope);
    }

    /// Forgets all limits. The dimensions stay.
    pub fn clear(&mut self) {
        self.scopes.clear();
    }

    /// How many scopes are remembered.
    pub fn len(&self) -> usize {
        self.scopes.len()
    }

    /// Whether no scope is remembered.
    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }

    /// Forgets the scope whose last use is the longest ago.
    fn evict_scope(&mut self) {
        let oldest = self.scopes.iter().min_by_key(|(_, scope)| scope.last_use);
        if let Some(name) = oldest.map(|(name, _)| name.clone()) {
            self.scopes.remove(&name);
        }
    }
}

impl Scope {
    /// Ends the request of `permit`: `used` says whether it used the quota
    /// of a limit that it counted against.
    fn settle(&mut self, permit: &Permit, used: impl Fn(&Limit) -> bool) {
        for limit in &mut self.limits {
            let Some(&Count { cost, .. }) = permit.count(limit) else {
                continue;
            };
            limit.in_flight = limit.in_flight.saturating_sub(cost);
            if used(limit) {
                limit.available = limit.available.saturating_sub(cost);
                limit.ended = limit.ended.saturating_add(cost);
            }
        }
    }

    /// Notes what a response to a request with `method` says about the
    /// policies of `limits`.
    fn learn(
        &mut self,
        headers: &HeaderMap,
        limits: &[ServiceLimit],
        dimensions: &BTreeMap<String, String>,
        method: &Method,
    ) {
        let mut policies = QuotaPolicy::from_headers(headers);
        let mut partitions = Partition::from_headers(headers);
        // As many as limits: more are not worth the search.
        policies.truncate(MAX_PER_SCOPE);
        partitions.truncate(MAX_PER_SCOPE);
        for limit in limits {
            let name = limit.policy();
            if !self.policies.contains_key(name) && self.policies.len() >= MAX_PER_SCOPE {
                // A server that changes its names: start over.
                self.policies.clear();
            }
            let known = self.policies.entry(name.clone()).or_default();
            if let Some(policy) = policies.iter().find(|p| p.name() == name) {
                known.cost = Cost::of(policy.unit());
            }
            if let Some(partition) = partitions.iter().find(|p| p.policy() == name) {
                let partition = Some(partition).filter(|partition| is_small(partition));
                if known.partition.as_ref() != partition {
                    known.partition = partition.cloned();
                    known.opaque = false;
                }
            }
            if let Some(key) = limit.partition_key()
                && let Some(partition) = &known.partition
                && let Some(expected) = partition.key(|d| value(dimensions, method, d))
                && expected != key
            {
                known.opaque = true;
            }
            known.last_key = limit.partition_key().map(<[u8]>::to_vec);
        }
    }

    /// Notes that `reported` units of `policy` are left in `window`, or
    /// removes the limit if that is zero. `id` is a new number. `permit` is
    /// that of the request that was answered, which has ended, or `None` if
    /// the news stands whenever the request was sent.
    fn set(
        &mut self,
        policy: Option<(PolicyName, Option<Vec<u8>>)>,
        id: u64,
        permit: Option<&Permit>,
        (reported, cost): (u64, u64),
        window: Option<Duration>,
        now: Duration,
    ) {
        let at = self.limits.iter().position(|limit| limit.policy == policy);
        if let (Some(at), Some(permit)) = (at, permit) {
            let limit = &mut self.limits[at];
            // What the server may not have counted yet. Of a request that did
            // not count against this limit, that is unknown.
            let since = permit.count(limit).map_or(u64::MAX, |count| {
                let ended = limit.ended.saturating_sub(count.ended);
                ended.saturating_sub(count.cost)
            });
            if window == Some(Duration::ZERO) {
                if since == 0 {
                    self.limits.swap_remove(at);
                }
            } else {
                limit.update(reported, since, cost, window, now);
            }
            return;
        }
        if let Some(at) = at {
            self.limits.swap_remove(at);
        }
        let Some(window) = window.filter(|window| !window.is_zero()) else {
            return;
        };
        if self.limits.len() >= MAX_PER_SCOPE {
            let ends = self.limits.iter().enumerate();
            if let Some((first, _)) = ends.min_by_key(|(_, limit)| limit.until) {
                self.limits.swap_remove(first);
            }
        }
        self.limits.push(Limit {
            id,
            policy,
            reported,
            available: reported,
            in_flight: 0,
            ended: 0,
            until: now.saturating_add(window),
            window,
            cost,
            renewed: false,
        });
    }
}

impl Limit {
    /// Takes the news that `reported` units are left in `window`, which may
    /// not count `since` units of requests that ended.
    fn update(
        &mut self,
        reported: u64,
        since: u64,
        cost: u64,
        window: Option<Duration>,
        now: Duration,
    ) {
        // As much as before at least, unless the server says less.
        let left = reported.saturating_sub(since).max(self.available);
        let available = if since == 0 {
            reported
        } else {
            left.min(reported)
        };
        // Within a window what is left goes down: the response with less is
        // the later one. One with more is an old one, unless it has more
        // even without what it may not count.
        if since > 0 && reported > self.reported && available == self.available {
            return;
        }
        if let Some(window) = window {
            let until = now.saturating_add(window);
            if since == 0 || reported < self.reported || until > self.until {
                self.until = until;
                self.window = window;
            }
        }
        self.reported = reported;
        self.available = available;
        self.cost = cost;
        self.renewed = false;
    }
}

/// Whether `partition` is small enough to remember.
fn is_small(partition: &Partition) -> bool {
    let mut text = 0;
    for (i, (name, dimension)) in partition.dimensions().enumerate() {
        text += name.len();
        if let Dimension::Fixed(value) = dimension {
            text += value.len();
        }
        if i >= MAX_DIMENSIONS || text > MAX_DIMENSIONS_TEXT {
            return false;
        }
    }
    true
}

/// Whether `limit` is for a request with `method`.
fn applies(
    policies: &BTreeMap<PolicyName, Known>,
    limit: &Limit,
    dimensions: &BTreeMap<String, String>,
    method: &Method,
) -> bool {
    let Some((name, key)) = &limit.policy else {
        return true;
    };
    let Some(known) = policies.get(name) else {
        return key.is_none();
    };
    let partition = known.partition.as_ref();
    if partition.is_some_and(|p| !p.applies_to(|d| value(dimensions, method, d))) {
        return false;
    }
    if key.is_none() {
        return true;
    }
    let expected = partition
        .filter(|_| !known.opaque)
        .and_then(|p| p.key(|d| value(dimensions, method, d)));
    match expected {
        Some(expected) => key.as_ref() == Some(&expected),
        None => *key == known.last_key,
    }
}

/// The value of `dimension` for a request with `method`.
fn value<'a>(
    dimensions: &'a BTreeMap<String, String>,
    method: &Method,
    dimension: &str,
) -> Option<Cow<'a, str>> {
    if dimension == METHOD {
        return Some(method_value(method).into());
    }
    dimensions.get(dimension).map(|value| value.as_str().into())
}

/// The delay that `Retry-After` asks for, if it is valid.
fn retry_delay(headers: &HeaderMap, now: HttpDate) -> Option<Duration> {
    let value = headers.get(HeaderName::RETRY_AFTER)?;
    let seconds = match RetryAfter::parse_at(value.as_bytes(), now).ok()? {
        RetryAfter::Delay(seconds) => seconds,
        RetryAfter::Date(date) => {
            // By the server's clock, if it says what time that has.
            let now = headers
                .get(HeaderName::DATE)
                .and_then(|now| HttpDate::parse(now.as_bytes()).ok())
                .unwrap_or(now);
            let seconds = date.unix_secs().saturating_sub(now.unix_secs());
            u64::try_from(seconds).unwrap_or(0)
        }
    };
    Some(Duration::from_secs(seconds))
}

impl fmt::Debug for QuotaTracker {
    /// How many scopes there are: neither who the user is nor where they
    /// have been.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuotaTracker")
            .field("scopes", &self.scopes.len())
            .field("dimensions", &self.dimensions.keys())
            .field("max_scopes", &self.max_scopes)
            .field("max_window", &self.max_window)
            .finish()
    }
}

#[cfg(test)]
#[path = "tracker_tests.rs"]
mod tests;
