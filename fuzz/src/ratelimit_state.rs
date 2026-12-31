//! `ratelimit_state`: the quotas of
//! draft-ietf-httpapi-ratelimit-headers-12 on both sides
//! (`whitetext_core::ratelimit::{Limiter, QuotaTracker}`).
//!
//! The input is a side, then a program:
//!
//! - of requests to a `Limiter`, which must do what a model does that keeps
//!   every partition, or be more generous if it forgot one, and must keep
//!   the rate of its policy;
//! - of requests from a client with a `QuotaTracker` to a server whose
//!   responses come late, in any order, without the fields or not at all.
//!   While the client knows the limit and no request was on its way when a
//!   window ended, the server never refuses one;
//! - of arbitrary `RateLimit` fields for a `QuotaTracker`, which must stay
//!   bounded and let a request go when it said so.

use std::collections::BTreeMap;
use std::time::Duration;

use whitetext_core::date::HttpDate;
use whitetext_core::ratelimit::{
    Admission, Limiter, Permit, QuotaPolicy, QuotaTracker, ServiceLimit, USER_ID, Usage,
};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Method, ResponseHead, StatusCode};

use crate::input::{Input, put_short_field};

const MAX_STEPS: usize = 256;
const SCOPE: &str = "https://api.example";

/// The `ratelimit_state` fuzz target.
pub fn ratelimit_state(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 3 {
        0 => limiter(&mut input),
        1 => client_and_server(&mut input),
        _ => arbitrary_fields(&mut input),
    }
}

fn limiter(input: &mut Input<'_>) {
    let quota = u64::from(input.byte() % 20) + 1;
    let window = u64::from(input.byte() % 60) + 1;
    let max_partitions = usize::from(input.byte() % 6) + 1;
    let policy = QuotaPolicy::new("p", quota).unwrap().with_window(window);
    let mut limiter = Limiter::new(policy)
        .unwrap()
        .with_max_partitions(max_partitions);
    // What each partition used, in units times the window in milliseconds;
    // a millisecond restores `quota` of these.
    let unit = u128::from(window) * 1000;
    let mut model: BTreeMap<u8, u128> = BTreeMap::new();
    // The units taken lately.
    let mut taken: Vec<(u8, u64, u64)> = Vec::new();
    let mut now = 0;
    for _ in 0..MAX_STEPS {
        if input.is_empty() {
            return;
        }
        let wait = u64::from(input.byte()) * 20;
        now += wait;
        for used in model.values_mut() {
            *used = used.saturating_sub(u128::from(wait) * u128::from(quota));
        }
        let op = input.byte();
        let (partition, cost) = (op % 8, u64::from(op >> 4));
        let at = Duration::from_millis(now);
        let used = model.entry(partition).or_default();
        let whole = u128::from(quota) * unit;
        let needed = *used + u128::from(cost) * unit;
        let before = limiter.check(&[partition], cost, at);
        let usage = limiter.take(&[partition], cost, at);
        assert_eq!(before, usage);
        check_usage(usage, quota, window);
        if model_fits(&taken, max_partitions) {
            assert_eq!(usage.allowed(), needed <= whole);
        }
        assert!(usage.allowed() || needed > whole);
        if usage.allowed() {
            // Nothing more than whole, even if the limiter forgot.
            *used = needed.min(whole);
            taken.push((partition, now, cost));
        }
        let left = (whole - *used) / unit;
        assert!(u128::from(usage.available()) >= left);
        assert!(limiter.len() <= max_partitions);
        if model_fits(&taken, max_partitions) {
            assert_eq!(u128::from(usage.available()), left);
            let window_ago = now.saturating_sub(window * 1000);
            let lately = taken
                .iter()
                .filter(|(p, at, _)| *p == partition && *at > window_ago);
            assert!(lately.map(|(_, _, cost)| cost).sum::<u64>() <= 2 * quota);
        }
        if !usage.allowed() && cost <= quota {
            // The advice is good.
            let later = at + Duration::from_secs(usage.retry_after());
            assert!(limiter.check(&[partition], cost, later).allowed());
        }
    }
}

/// Whether the limiter never had to forget a partition.
fn model_fits(taken: &[(u8, u64, u64)], max: usize) -> bool {
    let mut partitions: Vec<_> = taken.iter().map(|(partition, ..)| partition).collect();
    partitions.sort_unstable();
    partitions.dedup();
    partitions.len() <= max
}

fn check_usage(usage: Usage, quota: u64, window: u64) {
    assert!(usage.available() <= quota);
    assert!((1..=window).contains(&usage.window()));
    assert_eq!(usage.retry_after() == 0, usage.allowed());
    assert!(usage.retry_after() <= window);
    // Not above the rate of the policy (§5).
    assert!(usage.available() * window <= quota * usage.window());
}

/// How a server counts.
enum Server {
    Bucket(Limiter),
    /// Whole windows of a length in seconds: what is left in which.
    Fixed {
        quota: u64,
        window: u64,
        left: u64,
        current: u64,
    },
}

impl Server {
    /// Whether a request is allowed at `now`, in milliseconds, with the units
    /// left and the effective window.
    fn request(&mut self, now: u64) -> (bool, u64, u64) {
        match self {
            Self::Bucket(limiter) => {
                let usage = limiter.take(b"", 1, Duration::from_millis(now));
                (usage.allowed(), usage.available(), usage.window())
            }
            Self::Fixed {
                quota,
                window,
                left,
                current,
            } => {
                let length = *window * 1000;
                if now / length != *current {
                    *current = now / length;
                    *left = *quota;
                }
                let allowed = *left > 0;
                *left = left.saturating_sub(1);
                (allowed, *left, (length - now % length).div_ceil(1000))
            }
        }
    }
}

/// A request that the server has, or has answered.
struct Sent {
    permit: Permit,
    response: Option<ResponseHead>,
    /// Whether the client may take this one for allowed.
    known: bool,
}

fn client_and_server(input: &mut Input<'_>) {
    let kind = input.byte();
    let quota = u64::from(input.byte() % 12) + 1;
    let window = u64::from(input.byte() % 20) + 1;
    let mut server = if kind & 1 == 0 {
        let policy = QuotaPolicy::new("p", quota).unwrap().with_window(window);
        Server::Bucket(Limiter::new(policy).unwrap())
    } else {
        Server::Fixed {
            quota,
            window,
            left: quota,
            current: 0,
        }
    };
    let mut tracker = QuotaTracker::new();
    let mut sent: Vec<Sent> = Vec::new();
    let mut now = 0;
    // Whether the client knows of all requests that the server counts.
    let mut exact = true;
    for _ in 0..MAX_STEPS {
        if input.is_empty() {
            return;
        }
        let op = input.byte();
        let which = usize::from(op >> 3);
        match op % 8 {
            // A request.
            0..=2 => {
                let at = Duration::from_millis(now);
                let known = tracker.limits(SCOPE, at).count() > 0;
                if !known {
                    // Nothing says when the server gets what is on its way.
                    exact &= sent.is_empty();
                    sent.iter_mut().for_each(|sent| sent.known = false);
                    if !exact && sent.is_empty() {
                        tracker.clear();
                        exact = true;
                    }
                }
                match tracker.admit(SCOPE, &Method::GET, at) {
                    Admission::Send(permit) => sent.push(Sent {
                        permit,
                        response: None,
                        known: known && exact,
                    }),
                    Admission::Wait { until, .. } => {
                        assert!(until > at);
                        assert!(until <= at + Duration::from_secs(window));
                    }
                }
            }
            // The server gets one.
            3 | 4 => {
                let mut waiting: Vec<_> =
                    sent.iter_mut().filter(|s| s.response.is_none()).collect();
                if waiting.is_empty() {
                    continue;
                }
                let at = which % waiting.len();
                let (allowed, left, effective) = server.request(now);
                assert!(allowed || !waiting[at].known, "over a known quota");
                let mut head = ResponseHead::new(StatusCode::OK);
                if !allowed {
                    head.status = StatusCode::TOO_MANY_REQUESTS;
                }
                if op < 0xf8 {
                    let limit = ServiceLimit::new("p", left).unwrap().with_window(effective);
                    let value = ServiceLimit::header_value(&[limit]).unwrap();
                    head.headers.insert(HeaderName::RATELIMIT, value);
                }
                waiting[at].response = Some(head);
            }
            // The client gets a response, or gives up.
            5 | 6 if !sent.is_empty() => {
                let Sent {
                    permit, response, ..
                } = sent.swap_remove(which % sent.len());
                match response {
                    Some(head) => {
                        let at = Duration::from_millis(now);
                        tracker.complete(permit, &head, at, HttpDate::UNIX_EPOCH);
                    }
                    None => tracker.cancel(permit),
                }
            }
            _ => now += u64::from(input.byte()) * 40,
        }
    }
}

fn arbitrary_fields(input: &mut Input<'_>) {
    let max_window = Duration::from_secs(u64::from(input.byte()));
    let mut tracker = QuotaTracker::new()
        .with_max_window(max_window)
        .with_max_scopes(3);
    if input.bool() {
        tracker.set_dimension(USER_ID, "alice");
    }
    let mut permits: Vec<Permit> = Vec::new();
    let mut now = Duration::ZERO;
    for _ in 0..MAX_STEPS {
        if input.is_empty() {
            return;
        }
        let op = input.byte();
        let scope = ["a", "b", "c", "d"][usize::from(op >> 6)];
        let method = [Method::GET, Method::POST][usize::from(op >> 5 & 1)].clone();
        match op % 4 {
            0 => match tracker.admit(scope, &method, now) {
                Admission::Send(permit) => permits.push(permit),
                Admission::Wait { until, .. } => {
                    assert!(until > now);
                    assert!(until <= now + max_window);
                    // Then one request finds out, and the next one waits.
                    let mut later = tracker.clone();
                    let first = later.admit(scope, &method, until);
                    assert!(matches!(first, Admission::Send(_)));
                    let second = later.admit(scope, &method, until);
                    assert!(matches!(second, Admission::Wait { .. }));
                }
            },
            1 | 2 if !permits.is_empty() => {
                let permit = permits.swap_remove(input.choose(permits.len()));
                match input.byte() {
                    0xfe => {
                        tracker.release(permit);
                        continue;
                    }
                    0xff => {
                        tracker.cancel(permit);
                        continue;
                    }
                    _ => {}
                }
                let head = response(input);
                let date = HttpDate::from_unix_secs(784_111_777).unwrap();
                tracker.complete(permit, &head, now, date);
            }
            _ => now += Duration::from_millis(u64::from(input.u16())),
        }
        assert!(tracker.len() <= 3);
        for scope in ["a", "b", "c", "d"] {
            let mut count = 0;
            for (_, _, until) in tracker.limits(scope, now) {
                assert!(until > now && until <= now + max_window);
                count += 1;
            }
            assert!(count <= 64);
        }
    }
}

/// A response with the fields that a tracker reads.
fn response(input: &mut Input<'_>) -> ResponseHead {
    let statuses = [200, 429, 503, 404, 301];
    let status = StatusCode::from_u16(*input.pick(&statuses)).unwrap();
    let mut headers = HeaderMap::new();
    let fields = input.byte();
    for (i, name) in [
        HeaderName::RATELIMIT,
        HeaderName::RATELIMIT_PARTITION,
        HeaderName::RATELIMIT_POLICY,
        HeaderName::RETRY_AFTER,
        HeaderName::DATE,
        HeaderName::AGE,
    ]
    .into_iter()
    .enumerate()
    {
        if fields >> i & 1 != 0
            && let Ok(value) = HeaderValue::from_bytes(input.short_field())
        {
            headers.append(name, value);
        }
    }
    let mut head = ResponseHead::new(status);
    head.headers = headers;
    head
}

pub(crate) fn seeds() -> Vec<Vec<u8>> {
    // Five units in ten seconds: use all, one too many, wait, again.
    let limiter = vec![
        0, 4, 9, 5, 0, 0x20, 0, 0x20, 0, 0x20, 50, 0x10, 100, 0x11, 0, 0x60,
    ];
    let small = vec![
        0, 2, 3, 1, 0, 0x10, 0, 0x11, 0, 0x12, 1, 0x13, 0, 0x10, 200, 0x31,
    ];
    // One exchange, then three requests on their way, answered in reverse.
    let exchange = [0, 3, 5];
    let burst = [0, 0, 0, 3, 3, 3, 21, 13, 5, 7, 100, 0, 3, 5];
    let bucket = [&[1, 0, 4, 9][..], &exchange, &burst].concat();
    let fixed = [&[1, 1, 4, 9][..], &exchange, &burst].concat();
    // A response without the fields, and one that never comes.
    let silent = [
        &[1, 1, 2, 3][..],
        &exchange,
        &[0, 0xfc, 5, 0, 5, 7, 250, 0, 3, 5],
    ]
    .concat();
    let mut arbitrary = vec![2, 60, 1];
    for (status, fields) in [
        (
            0,
            &[
                "\"api\";a=0;w=5;pk=:R0VUH2FsaWNl:",
                "\"api\";user_id;method",
            ][..],
        ),
        (1, &["a;a=0;w=9, b;a=5;w=4;c=2"]),
    ] {
        arbitrary.extend([0, 1, 0, 0, status, (1 << fields.len()) - 1]);
        for field in fields {
            put_short_field(&mut arbitrary, field.as_bytes());
        }
        arbitrary.extend([0, 0x20, 3, 0x20, 0]);
    }
    // `RateLimit` and `Retry-After`.
    let mut retry = vec![2, 200, 0, 0, 1, 0, 0, 1, 0b1001];
    put_short_field(&mut retry, b"dynamic;a=15;w=40");
    put_short_field(&mut retry, b"20");
    retry.extend([0, 3, 0x4e, 0x20, 0]);
    vec![limiter, small, bucket, fixed, silent, arbitrary, retry]
}
