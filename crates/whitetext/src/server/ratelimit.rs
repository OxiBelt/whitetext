//! A service that enforces quotas and advertises them in the `RateLimit`
//! fields (draft-ietf-httpapi-ratelimit-headers-12).

use std::borrow::Cow;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::future::Future;
use std::hash::BuildHasher;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::time::Instant;
use whitetext_core::problem_details;
use whitetext_core::ratelimit::{
    InvalidField, InvalidPolicy, Limiter, METHOD, Partition, PolicyName, Problem, QuotaPolicy,
    ServiceLimit, Usage, method_value,
};
use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, ResponseHead, StatusCode,
};

use super::Service;
use crate::body::Body;

/// The longest partition key that a limiter keeps as it is; a longer one is
/// kept as its hash.
const MAX_KEY: usize = 64;

/// The longest partition key that a response tells.
const MAX_SHOWN_KEY: usize = 256;

type Read<T> = Arc<dyn Fn(&Request<Body>) -> T + Send + Sync>;

/// A quota that [`RateLimit`] enforces: a policy, how it divides its quota
/// among requests, and what a request costs.
///
/// Without more, all requests share the quota and each costs one unit.
///
/// ```
/// use whitetext::HeaderName;
/// use whitetext::ratelimit::{QuotaPolicy, USER_ID};
/// use whitetext::server::QuotaRule;
///
/// // 100 requests a minute for each user and method.
/// let rule = QuotaRule::new(QuotaPolicy::new("api", 100)?.with_window(60))?
///     .per(USER_ID, |request| {
///         let user = request.headers().get(HeaderName::from_static("x-user"))?;
///         String::from_utf8(user.as_bytes().to_vec()).ok()
///     })?
///     .per_method()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct QuotaRule {
    limiter: Limiter,
    partition: Partition,
    dimensions: Vec<(String, Read<Option<String>>)>,
    hidden: Option<Read<Option<Vec<u8>>>>,
    /// The only method that the rule is for.
    method: Option<Method>,
    condition: Option<Read<bool>>,
    cost: Option<Read<u64>>,
}

impl QuotaRule {
    /// Enforces `policy`, which needs a quota and a window
    /// ([`Limiter::new`]). The quota is restored bit by bit rather than at
    /// the end of a window ([`Limiter`]).
    pub fn new(policy: QuotaPolicy) -> Result<Self, InvalidPolicy> {
        Ok(Self {
            partition: Partition::of(policy.name().clone()),
            limiter: Limiter::new(policy)?,
            dimensions: Vec::new(),
            hidden: None,
            method: None,
            condition: None,
            cost: None,
        })
    }

    /// Gives requests that differ in `dimension` quotas of their own, such
    /// as those of each [`USER_ID`](whitetext_core::ratelimit::USER_ID);
    /// `value` reads it from the request. Requests without a value share a
    /// quota.
    ///
    /// Clients learn the dimension from `RateLimit-Partition` and the value
    /// from the partition key in `RateLimit`: use
    /// [`per_hidden`](Self::per_hidden) for what they, or caches on the way
    /// to them, should not see (§6). `value` must not trust what a client
    /// can make up, or the client gets a new quota at will.
    pub fn per<F>(mut self, dimension: &str, value: F) -> Result<Self, InvalidField>
    where
        F: Fn(&Request<Body>) -> Option<String> + Send + Sync + 'static,
    {
        if dimension == METHOD {
            self.method = None;
        }
        self.partition = self.partition.varying(dimension)?;
        self.dimensions.retain(|(name, _)| name != dimension);
        self.dimensions.push((dimension.into(), Arc::new(value)));
        Ok(self)
    }

    /// Gives each request method a quota of its own. Methods that
    /// [`Method`] has no constant for share one, since clients can make them
    /// up.
    pub fn per_method(self) -> Result<Self, InvalidField> {
        self.per(METHOD, |request| {
            let method = request.method();
            (!method.is_extension()).then(|| method_value(method))
        })
    }

    /// Enforces the policy for requests with `method` only, and tells
    /// clients so. `GET` does not include `HEAD`.
    pub fn only_method(mut self, method: Method) -> Result<Self, InvalidField> {
        self.partition = self.partition.fixed(METHOD, &method_value(&method))?;
        self.dimensions.retain(|(name, _)| name != METHOD);
        self.method = Some(method);
        Ok(self)
    }

    /// Gives requests with different keys quotas of their own, without
    /// telling clients: `key` could be their network address, which
    /// [`Builder::forwarded`](super::Builder) puts in the last element of
    /// `Forwarded`, or a session. Requests without a key share a quota.
    pub fn per_hidden<F>(mut self, key: F) -> Self
    where
        F: Fn(&Request<Body>) -> Option<Vec<u8>> + Send + Sync + 'static,
    {
        self.hidden = Some(Arc::new(key));
        self
    }

    /// Enforces the policy only for requests that `condition` takes, such
    /// as those to some path, without telling clients which.
    pub fn when<F>(mut self, condition: F) -> Self
    where
        F: Fn(&Request<Body>) -> bool + Send + Sync + 'static,
    {
        self.condition = Some(Arc::new(condition));
        self
    }

    /// What a request costs in units of the policy, instead of 1. It is
    /// known before the service answers: for `content-bytes`, `cost` could
    /// return the `Content-Length`.
    pub fn cost<F>(mut self, cost: F) -> Self
    where
        F: Fn(&Request<Body>) -> u64 + Send + Sync + 'static,
    {
        self.cost = Some(Arc::new(cost));
        self
    }

    /// Remembers at most `max` partitions
    /// ([`Limiter::with_max_partitions`]).
    pub fn max_partitions(mut self, max: usize) -> Self {
        self.limiter = self.limiter.with_max_partitions(max);
        self
    }

    fn applies_to(&self, request: &Request<Body>) -> bool {
        let method = self.method.as_ref();
        method.is_none_or(|method| method == request.method())
            && (self.condition.as_ref()).is_none_or(|condition| condition(request))
    }

    /// What the rule makes of `request`.
    fn ask(&self, rule: usize, request: &Request<Body>, hasher: &RandomState) -> Ask {
        let values: Vec<(&str, Option<String>)> = (self.dimensions.iter())
            .map(|(name, read)| (name.as_str(), read(request)))
            .collect();
        let hidden = self.hidden.as_ref().map(|read| read(request));
        // Every value with its length, so that no two requests get the same
        // key by accident.
        let mut key = Vec::new();
        let texts = values.iter().map(|(_, v)| v.as_deref().map(str::as_bytes));
        for value in texts.chain(hidden.iter().map(Option::as_deref)) {
            match value {
                Some(value) => {
                    key.push(1);
                    key.extend_from_slice(&(value.len() as u64).to_le_bytes());
                    key.extend_from_slice(value);
                }
                None => key.push(0),
            }
        }
        if key.len() > MAX_KEY {
            // The hasher is keyed: a client cannot choose collisions. The
            // first byte tells hashes from other keys.
            let (low, high) = (hasher.hash_one(&key), hasher.hash_one((&key, 1u8)));
            key = [&[2][..], &low.to_le_bytes(), &high.to_le_bytes()].concat();
        }
        let shown = (!self.partition_is_empty()).then(|| {
            self.partition.key(|name| {
                let (_, value) = values.iter().find(|(other, _)| *other == name)?;
                value.as_deref().map(Cow::Borrowed)
            })
        });
        Ask {
            rule,
            key,
            shown: shown.flatten().filter(|key| key.len() <= MAX_SHOWN_KEY),
            cost: self.cost.as_ref().map_or(1, |cost| cost(request)),
        }
    }

    fn partition_is_empty(&self) -> bool {
        self.partition.dimensions().next().is_none()
    }
}

impl fmt::Debug for QuotaRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuotaRule")
            .field("limiter", &self.limiter)
            .field("partition", &self.partition)
            .finish_non_exhaustive()
    }
}

/// A request to one rule.
struct Ask {
    rule: usize,
    /// The partition, for the limiter.
    key: Vec<u8>,
    /// The partition key that the client gets.
    shown: Option<Vec<u8>>,
    cost: u64,
}

/// Wraps a [`Service`] so that only requests within the quotas of all its
/// rules reach it, and tells clients about the quotas
/// (draft-ietf-httpapi-ratelimit-headers-12).
///
/// A request over a quota uses none, and gets 429 (Too Many Requests) with
/// `Retry-After`, the `RateLimit` fields of the policies that it exceeds
/// and the problem type `quota-exceeded` (§8.1). The responses of the
/// service get the fields of all policies that the request was subject to,
/// but for redirects, which a client might otherwise put off (§5). Every
/// request within the quotas counts, whatever the status of its response.
///
/// The fields tell clients what the server can take: use
/// [`hide_quotas`](Self::hide_quotas) if they should not know (§9.2). A
/// response that a shared cache stores tells others what was left to one
/// client; clients ignore the fields of cached responses (§8.4).
///
/// The quotas are kept in memory, and shared by the clones of a wrapper:
/// servers in different processes each allow the whole quota. Several
/// wrappers around one service each add their fields, so their policies
/// should have different names.
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::ratelimit::QuotaPolicy;
/// use whitetext::server::{QuotaRule, RateLimit, Server};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let burst = QuotaRule::new(QuotaPolicy::new("burst", 100)?.with_window(60))?;
/// let daily = QuotaRule::new(QuotaPolicy::new("daily", 10_000)?.with_window(86_400))?;
/// let service = |_request: Request<Body>| async {
///     Response::new(ResponseHead::new(StatusCode::OK), Body::from("hello"))
/// };
/// let service = RateLimit::new(service, [burst, daily])?;
/// Server::bind("127.0.0.1:8080").await?.serve(service).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct RateLimit<S> {
    inner: S,
    quotas: Arc<Quotas>,
    hide: bool,
}

/// The rules and what is left of them.
struct Quotas {
    /// The limiters of these stay unused.
    rules: Vec<QuotaRule>,
    limiters: Mutex<Vec<Limiter>>,
    started: Instant,
    hasher: RandomState,
}

impl<S> RateLimit<S> {
    /// Wraps `inner`, with the quotas of `rules`: at least one, whose
    /// policies have different names.
    pub fn new(inner: S, rules: impl IntoIterator<Item = QuotaRule>) -> Result<Self, InvalidField> {
        let rules: Vec<QuotaRule> = rules.into_iter().collect();
        let limiters: Vec<_> = rules.iter().map(|rule| rule.limiter.clone()).collect();
        // Tells whether the policies can be sent.
        let policies: Vec<_> = limiters.iter().map(|l| l.policy().clone()).collect();
        QuotaPolicy::header_value(&policies)?;
        Ok(Self {
            inner,
            quotas: Arc::new(Quotas {
                rules,
                limiters: Mutex::new(limiters),
                started: Instant::now(),
                hasher: RandomState::new(),
            }),
            hide: false,
        })
    }

    /// Enforces the quotas without telling clients about them: responses
    /// have no `RateLimit` fields, and refusals only `Retry-After`.
    pub fn hide_quotas(mut self) -> Self {
        self.hide = true;
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: fmt::Debug> fmt::Debug for RateLimit<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimit")
            .field("inner", &self.inner)
            .field("rules", &self.quotas.rules)
            .field("hide", &self.hide)
            .finish()
    }
}

impl Quotas {
    /// Uses the quotas for `request`: the asks, all allowed, or else those
    /// that were refused and what the limiters say about them.
    fn take(&self, request: &Request<Body>) -> Result<Vec<Ask>, Vec<(Ask, Usage)>> {
        let rules = self.rules.iter().enumerate();
        let asks: Vec<_> = rules
            .filter(|(_, rule)| rule.applies_to(request))
            .map(|(i, rule)| rule.ask(i, request, &self.hasher))
            .collect();
        // The callers' functions, which might panic, have run. A limiter
        // never does while it changes.
        let mut limiters = self.limiters.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.started.elapsed();
        let (mut allowed, mut refused) = (Vec::new(), Vec::new());
        for ask in asks {
            let usage = limiters[ask.rule].check(&ask.key, ask.cost, now);
            if usage.allowed() {
                allowed.push(ask);
            } else {
                refused.push((ask, usage));
            }
        }
        if !refused.is_empty() {
            return Err(refused);
        }
        for ask in &allowed {
            limiters[ask.rule].take(&ask.key, ask.cost, now);
        }
        Ok(allowed)
    }

    /// What is left for `asks` now, which other requests may have used since
    /// they were made.
    fn left(&self, asks: Vec<Ask>) -> Vec<(Ask, Usage)> {
        let limiters = self.limiters.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.started.elapsed();
        let left = asks.into_iter().map(|ask| {
            let usage = limiters[ask.rule].check(&ask.key, 0, now);
            (ask, usage)
        });
        left.collect()
    }

    /// Adds the fields for `uses` to `headers`.
    fn advertise(&self, uses: &[(Ask, Usage)], headers: &mut HeaderMap) {
        let policy = |ask: &Ask| self.rules[ask.rule].limiter.policy();
        let policies: Vec<_> = uses.iter().map(|(ask, _)| policy(ask).clone()).collect();
        let limits: Vec<ServiceLimit> = (uses.iter())
            .map(|(ask, usage)| {
                let limit = usage.to_limit(policy(ask)).with_cost(ask.cost);
                match &ask.shown {
                    Some(key) => limit.with_partition_key(key.as_slice()),
                    None => limit,
                }
            })
            .collect();
        let partitions: Vec<_> = (uses.iter())
            .map(|(ask, _)| &self.rules[ask.rule])
            .filter(|rule| !rule.partition_is_empty())
            .map(|rule| rule.partition.clone())
            .collect();
        // `new` checked the policies, and the values are ones that can be
        // sent; without any, there is no field.
        for (name, value) in [
            (
                HeaderName::RATELIMIT_POLICY,
                QuotaPolicy::header_value(&policies),
            ),
            (HeaderName::RATELIMIT, ServiceLimit::header_value(&limits)),
            (
                HeaderName::RATELIMIT_PARTITION,
                Partition::header_value(&partitions),
            ),
        ] {
            if let Ok(value) = value {
                headers.append(name, value);
            }
        }
    }

    /// The answer to a request that exceeds the quotas of `refused`.
    fn refuse(&self, refused: &[(Ask, Usage)], hide: bool) -> Response<Body> {
        let policies: Vec<PolicyName> = (refused.iter())
            .filter(|_| !hide)
            .map(|(ask, _)| self.rules[ask.rule].limiter.policy().name().clone())
            .collect();
        let problem = Problem::QuotaExceeded;
        let mut head = ResponseHead::new(problem.status());
        let retry_after = refused.iter().map(|(_, usage)| usage.retry_after()).max();
        head.headers.append(
            HeaderName::RETRY_AFTER,
            HeaderValue::from_u64(retry_after.unwrap_or(1)),
        );
        head.headers.append(
            HeaderName::CONTENT_TYPE,
            HeaderValue::from_static(problem_details::MEDIA_TYPE),
        );
        if !hide {
            self.advertise(refused, &mut head.headers);
        }
        Response::new(head, Body::from(problem.details(&policies).to_json()))
    }
}

fn is_redirect(status: StatusCode) -> bool {
    (300..400).contains(&status.as_u16())
}

impl<S: Service> Service for RateLimit<S> {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let answer = match self.quotas.take(&request) {
            Ok(asks) => Ok((self.inner.call(request), asks)),
            Err(refused) => Err(self.quotas.refuse(&refused, self.hide)),
        };
        async move {
            match answer {
                Ok((answer, asks)) => {
                    let mut response = answer.await;
                    if !self.hide && !is_redirect(response.status()) {
                        // What is left when the response is made (§3).
                        let uses = self.quotas.left(asks);
                        self.quotas.advertise(&uses, response.headers_mut());
                    }
                    response
                }
                Err(refusal) => refusal,
            }
        }
    }
}
