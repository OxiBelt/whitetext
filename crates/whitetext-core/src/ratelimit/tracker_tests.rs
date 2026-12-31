use alloc::format;
use alloc::string::ToString;

use super::*;
use crate::HeaderValue;
use crate::ratelimit::USER_ID;

const API: &str = "https://api.example";

fn at(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

fn response(status: u16, fields: &[(HeaderName, &str)]) -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::from_u16(status).unwrap());
    for (name, value) in fields {
        let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
        head.headers.append(name.clone(), value);
    }
    head
}

fn limit(value: &str) -> ResponseHead {
    response(200, &[(HeaderName::RATELIMIT, value)])
}

/// The permit of a request that can be sent.
fn send(tracker: &mut QuotaTracker, method: &Method, now: Duration) -> Permit {
    match tracker.admit(API, method, now) {
        Admission::Send(permit) => permit,
        Admission::Wait { until, .. } => panic!("has to wait until {until:?}"),
    }
}

/// How long a request has to wait.
fn wait(tracker: &mut QuotaTracker, method: &Method, now: Duration) -> Duration {
    match tracker.admit(API, method, now) {
        Admission::Send(_) => panic!("can be sent"),
        Admission::Wait { until, .. } => until,
    }
}

fn end(tracker: &mut QuotaTracker, permit: Permit, response: &ResponseHead, now: Duration) {
    tracker.complete(permit, response, now, HttpDate::UNIX_EPOCH);
}

/// Sends a request at `now` that is answered with `response` at once.
fn exchange(tracker: &mut QuotaTracker, method: &Method, response: &ResponseHead, now: Duration) {
    let permit = send(tracker, method, now);
    end(tracker, permit, response, now);
}

fn left(tracker: &QuotaTracker, now: Duration) -> Vec<(String, u64, u64)> {
    let limits = tracker.limits(API, now);
    limits
        .map(|(name, left, until)| {
            let name = name.map_or("-".into(), ToString::to_string);
            (name, left, until.as_secs())
        })
        .collect()
}

#[test]
fn waits_for_the_end_of_the_window() {
    let mut tracker = QuotaTracker::new();
    exchange(&mut tracker, &Method::GET, &limit("a;a=2;w=10"), at(0));
    // Two requests on their way use up what is left.
    let first = send(&mut tracker, &Method::GET, at(1));
    let second = send(&mut tracker, &Method::GET, at(1));
    assert_eq!(wait(&mut tracker, &Method::GET, at(1)), at(10));
    // One response says nothing, so its request counts. The other may have
    // come before it at the server.
    end(&mut tracker, first, &response(200, &[]), at(2));
    assert_eq!(wait(&mut tracker, &Method::GET, at(2)), at(10));
    end(&mut tracker, second, &limit("A;a=1;w=20"), at(3));
    assert_eq!(left(&tracker, at(3)), [("a".into(), 0, 23)]);
    exchange(&mut tracker, &Method::GET, &limit("A;a=1;w=20"), at(23));
    assert_eq!(left(&tracker, at(23)), [("a".into(), 1, 43)]);
    // Another scope has limits of its own.
    let other = tracker.admit("https://other.example", &Method::GET, at(3));
    assert!(matches!(other, Admission::Send(_)));
}

#[test]
fn one_request_finds_out_after_the_window() {
    let mut tracker = QuotaTracker::new();
    exchange(&mut tracker, &Method::GET, &limit("a;a=0;w=10"), at(0));
    assert_eq!(wait(&mut tracker, &Method::GET, at(9)), at(10));
    let first = send(&mut tracker, &Method::GET, at(10));
    // The others wait for its response, but not for ever.
    assert_eq!(wait(&mut tracker, &Method::GET, at(11)), at(20));
    let second = send(&mut tracker, &Method::GET, at(20));
    end(&mut tracker, first, &response(200, &[]), at(21));
    assert_eq!(wait(&mut tracker, &Method::GET, at(21)), at(30));
    // One that fails lets the next one try.
    tracker.cancel(second);
    let third = send(&mut tracker, &Method::GET, at(22));
    end(&mut tracker, third, &response(200, &[]), at(22));
    assert_eq!(left(&tracker, at(22)), []);
    let _ = send(&mut tracker, &Method::GET, at(22));
    let _ = send(&mut tracker, &Method::GET, at(22));
}

#[test]
fn what_was_left_stays_after_the_window() {
    let mut tracker = QuotaTracker::new();
    exchange(&mut tracker, &Method::GET, &limit("a;a=3;w=10"), at(0));
    let permits = [(); 3].map(|()| send(&mut tracker, &Method::GET, at(60)));
    assert_eq!(wait(&mut tracker, &Method::GET, at(60)), at(70));
    let [first, ..] = permits;
    // The other two still count.
    end(&mut tracker, first, &limit("a;a=5;w=10"), at(61));
    assert_eq!(left(&tracker, at(61)), [("a".into(), 3, 71)]);
}

#[test]
fn tells_whether_waiting_may_be_shorter() {
    let mut tracker = QuotaTracker::new();
    let head = limit("a;a=1;w=10, b;a=2;w=10");
    exchange(&mut tracker, &Method::GET, &head, at(0));
    let pending = |tracker: &mut QuotaTracker| match tracker.admit(API, &Method::GET, at(1)) {
        Admission::Wait { pending, .. } => pending,
        Admission::Send(_) => panic!("can be sent"),
    };
    let first = send(&mut tracker, &Method::GET, at(1));
    assert!(pending(&mut tracker));
    end(&mut tracker, first, &response(200, &[]), at(1));
    assert!(!pending(&mut tracker));
}

#[test]
fn responses_in_any_order() {
    let mut tracker = QuotaTracker::new();
    exchange(&mut tracker, &Method::GET, &limit("a;a=3;w=10"), at(0));
    let [first, second, third] = [(); 3].map(|()| send(&mut tracker, &Method::GET, at(1)));
    end(&mut tracker, third, &limit("a;a=0;w=10"), at(1));
    // Older news.
    end(&mut tracker, second, &limit("a;a=1;w=10"), at(2));
    end(&mut tracker, first, &limit("a;a=2"), at(2));
    assert_eq!(left(&tracker, at(2)), [("a".into(), 0, 11)]);
    // The other way around, the last news is no better than the first.
    exchange(&mut tracker, &Method::GET, &limit("a;a=3;w=10"), at(11));
    let [first, second] = [(); 2].map(|()| send(&mut tracker, &Method::GET, at(11)));
    end(&mut tracker, first, &limit("a;a=2;w=10"), at(12));
    end(&mut tracker, second, &limit("a;a=1;w=10"), at(12));
    assert_eq!(left(&tracker, at(12)), [("a".into(), 1, 22)]);
    // Nor does it undo a request that a response said nothing about.
    exchange(&mut tracker, &Method::GET, &limit("a;a=5;w=10"), at(22));
    let [first, second] = [(); 2].map(|()| send(&mut tracker, &Method::GET, at(22)));
    end(&mut tracker, first, &limit("a;a=5;w=10"), at(22));
    let third = send(&mut tracker, &Method::GET, at(22));
    end(&mut tracker, second, &response(200, &[]), at(22));
    end(&mut tracker, third, &limit("a;a=5;w=10"), at(22));
    assert_eq!(left(&tracker, at(22)), [("a".into(), 4, 32)]);
    // A request sent since then brings real news.
    exchange(&mut tracker, &Method::GET, &limit("a;a=9;w=10"), at(23));
    assert_eq!(left(&tracker, at(23)), [("a".into(), 9, 33)]);
    // So does one that others overlap, but for what these cost.
    let [first, second] = [(); 2].map(|()| send(&mut tracker, &Method::GET, at(23)));
    end(&mut tracker, second, &response(200, &[]), at(24));
    end(&mut tracker, first, &limit("a;a=20;w=10"), at(24));
    assert_eq!(left(&tracker, at(24)), [("a".into(), 19, 34)]);
    // An earlier request does not end a `Retry-After`.
    let [first, second] = [(); 2].map(|()| send(&mut tracker, &Method::GET, at(24)));
    let retry = [
        (HeaderName::RETRY_AFTER, "60"),
        (HeaderName::RATELIMIT, "a;a=0;w=10"),
    ];
    end(&mut tracker, second, &response(429, &retry), at(24));
    end(&mut tracker, first, &limit("a;a=20;w=10"), at(25));
    assert_eq!(left(&tracker, at(25)), [("a".into(), 0, 84)]);
}

#[test]
fn the_later_end_of_overlapping_responses() {
    // Sent before the limit was known, and while it was.
    let mut tracker = QuotaTracker::new();
    let [first, second] = [(); 2].map(|()| send(&mut tracker, &Method::GET, at(0)));
    end(&mut tracker, first, &limit("a;a=0;w=1"), at(0));
    end(&mut tracker, second, &limit("a;a=0;w=100"), at(1));
    assert_eq!(wait(&mut tracker, &Method::GET, at(2)), at(101));
    let mut tracker = QuotaTracker::new();
    exchange(&mut tracker, &Method::GET, &limit("a;a=2;w=5"), at(0));
    let [first, second, third] = [(); 3].map(|()| tracker.admit(API, &Method::GET, at(0)));
    let (Admission::Send(first), Admission::Send(second)) = (first, second) else {
        panic!("has to wait");
    };
    assert!(matches!(third, Admission::Wait { .. }));
    end(&mut tracker, first, &limit("a;a=0;w=5"), at(1));
    end(&mut tracker, second, &limit("a;a=0;w=100"), at(2));
    assert_eq!(wait(&mut tracker, &Method::GET, at(7)), at(102));
    // The response with less left is the later one, also if its window is
    // shorter: that of a token bucket ends when there is a unit again.
    let mut tracker = QuotaTracker::new();
    let [first, second] = [(); 2].map(|()| send(&mut tracker, &Method::GET, at(0)));
    end(&mut tracker, first, &limit("a;a=1;w=40"), at(0));
    end(&mut tracker, second, &limit("a;a=0;w=1"), at(1));
    assert_eq!(left(&tracker, at(1)), [("a".into(), 0, 2)]);
    // An older response neither makes a window longer nor shorter.
    let mut tracker = QuotaTracker::new();
    let [first, second, third] = [(); 3].map(|()| send(&mut tracker, &Method::GET, at(0)));
    end(&mut tracker, third, &limit("a;a=0;w=10"), at(0));
    end(&mut tracker, second, &limit("a;a=1;w=90"), at(0));
    end(&mut tracker, first, &limit("a;a=0;w=5"), at(0));
    assert_eq!(left(&tracker, at(0)), [("a".into(), 0, 10)]);
}

#[test]
fn one_request_finds_out_whatever_it_costs() {
    let bytes = [
        (HeaderName::RATELIMIT, "a;a=0;w=5"),
        (HeaderName::RATELIMIT_POLICY, "a;q=9;qu=\"content-bytes\""),
    ];
    for response in [
        response(503, &[(HeaderName::RETRY_AFTER, "5")]),
        response(200, &bytes),
        limit("a;a=0;w=5;c=0"),
    ] {
        let mut tracker = QuotaTracker::new();
        exchange(&mut tracker, &Method::GET, &response, at(0));
        let _probe = send(&mut tracker, &Method::GET, at(5));
        match tracker.admit(API, &Method::GET, at(5)) {
            Admission::Wait { until, pending } => assert_eq!((until, pending), (at(10), true)),
            Admission::Send(_) => panic!("can be sent"),
        }
    }
    // A request costs at least one of a quota of requests.
    let mut tracker = QuotaTracker::new();
    exchange(&mut tracker, &Method::GET, &limit("a;a=2;w=50;c=0"), at(0));
    let _permits = [(); 2].map(|()| send(&mut tracker, &Method::GET, at(0)));
    wait(&mut tracker, &Method::GET, at(0));
}

#[test]
fn a_renewed_limit_stays_while_requests_are_on_their_way() {
    let mut tracker = QuotaTracker::new();
    exchange(&mut tracker, &Method::GET, &limit("a;a=2;w=5"), at(0));
    let [first, second] = [(); 2].map(|()| send(&mut tracker, &Method::GET, at(5)));
    end(&mut tracker, first, &response(200, &[]), at(5));
    assert_eq!(wait(&mut tracker, &Method::GET, at(5)), at(10));
    end(&mut tracker, second, &response(200, &[]), at(5));
    assert_eq!(left(&tracker, at(5)), []);
}

#[test]
fn limits_without_a_window() {
    let mut tracker = QuotaTracker::new();
    exchange(&mut tracker, &Method::GET, &limit("a;a=1;w=300"), at(0));
    exchange(&mut tracker, &Method::GET, &limit("a;a=0"), at(1));
    assert_eq!(wait(&mut tracker, &Method::GET, at(1)), at(300));
    // A window of no length has ended.
    let mut tracker = QuotaTracker::new();
    exchange(&mut tracker, &Method::GET, &limit("a;a=1;w=300"), at(0));
    exchange(&mut tracker, &Method::GET, &limit("a;a=0;w=0"), at(1));
    assert_eq!(left(&tracker, at(1)), []);
}

#[test]
fn concurrent_requests_are_not_used_up() {
    let concurrent = |limit| {
        let policy = "a;q=2;qu=\"concurrent-requests\"";
        let policy = (HeaderName::RATELIMIT_POLICY, policy);
        response(200, &[(HeaderName::RATELIMIT, limit), policy])
    };
    let mut tracker = QuotaTracker::new();
    exchange(
        &mut tracker,
        &Method::GET,
        &concurrent("a;a=1;w=60;c=1"),
        at(0),
    );
    for _ in 0..3 {
        exchange(&mut tracker, &Method::GET, &response(200, &[]), at(0));
    }
    exchange(
        &mut tracker,
        &Method::GET,
        &concurrent("a;a=0;w=60;c=1"),
        at(0),
    );
    wait(&mut tracker, &Method::GET, at(0));
}

#[test]
fn a_request_that_was_not_sent_does_not_count() {
    let mut tracker = QuotaTracker::new();
    exchange(&mut tracker, &Method::GET, &limit("a;a=1;w=10"), at(0));
    let permit = send(&mut tracker, &Method::GET, at(1));
    assert!(!format!("{permit:?}").contains(API));
    tracker.release(permit);
    assert_eq!(left(&tracker, at(1)), [("a".into(), 1, 10)]);
}

#[test]
fn a_lost_request_counts() {
    let mut tracker = QuotaTracker::new();
    exchange(&mut tracker, &Method::GET, &limit("a;a=1;w=10"), at(0));
    let permit = send(&mut tracker, &Method::GET, at(1));
    tracker.cancel(permit);
    assert_eq!(wait(&mut tracker, &Method::GET, at(1)), at(10));
}

#[test]
fn costs() {
    let mut tracker = QuotaTracker::new();
    exchange(&mut tracker, &Method::GET, &limit("a;a=10;w=10;c=6"), at(0));
    let _first = send(&mut tracker, &Method::GET, at(0));
    // Something is left, if maybe too little.
    let _second = send(&mut tracker, &Method::GET, at(0));
    wait(&mut tracker, &Method::GET, at(0));
    // Requests have no known cost in other units.
    let mut tracker = QuotaTracker::new();
    let bytes = response(
        200,
        &[
            (HeaderName::RATELIMIT, "a;a=1;w=10"),
            (HeaderName::RATELIMIT_POLICY, "a;q=9;qu=\"content-bytes\""),
        ],
    );
    exchange(&mut tracker, &Method::GET, &bytes, at(0));
    for _ in 0..5 {
        let _ = send(&mut tracker, &Method::GET, at(0));
    }
    exchange(&mut tracker, &Method::GET, &limit("a;a=0;w=10"), at(0));
    wait(&mut tracker, &Method::GET, at(0));
}

#[test]
fn retry_after_takes_precedence() {
    let retry = |status, value, limits: &str| {
        let mut head = response(status, &[(HeaderName::RETRY_AFTER, value)]);
        if !limits.is_empty() {
            let limits = HeaderValue::from_bytes(limits.as_bytes()).unwrap();
            head.headers.append(HeaderName::RATELIMIT, limits);
        }
        head
    };
    for (response, expected) in [
        // Appendix A.3.
        (retry(429, "20", "\"dynamic\";a=15;w=40"), Some(20)),
        (retry(429, "20", ""), Some(20)),
        (retry(503, "20", "a;a=5"), Some(20)),
        (retry(503, "99999999999999999999999", ""), Some(600)),
        (retry(429, "Thu, 01 Jan 1970 00:00:30 GMT", ""), Some(30)),
        (retry(429, "0", "a;a=0;w=5"), None),
        (retry(429, "soon", "a;a=0;w=5"), Some(5)),
        (retry(301, "20", ""), None),
        (retry(200, "20", "a;a=0;w=5"), Some(5)),
    ] {
        let mut tracker = QuotaTracker::new();
        exchange(&mut tracker, &Method::GET, &response, at(0));
        match expected {
            Some(seconds) => {
                assert_eq!(wait(&mut tracker, &Method::POST, at(0)), at(seconds));
                let _ = send(&mut tracker, &Method::POST, at(seconds));
            }
            None => drop(send(&mut tracker, &Method::POST, at(0))),
        }
    }
    // A date by the server's clock.
    let mut head = retry(429, "Mon, 05 Aug 2019 09:27:05 GMT", "");
    let date = HeaderValue::from_static("Mon, 05 Aug 2019 09:27:00 GMT");
    head.headers.append(HeaderName::DATE, date);
    let mut tracker = QuotaTracker::new();
    exchange(&mut tracker, &Method::GET, &head, at(0));
    assert_eq!(wait(&mut tracker, &Method::GET, at(0)), at(5));
}

#[test]
fn what_is_ignored() {
    let long = limit("a;a=0;w=999999999999999");
    let mut tracker = QuotaTracker::new().with_max_window(at(30));
    exchange(&mut tracker, &Method::GET, &long, at(0));
    assert_eq!(wait(&mut tracker, &Method::GET, at(0)), at(30));
    for value in ["a;a=0", "a;a=0;w=0", "a;r=0;t=9", "a;a=0;w=9,"] {
        let mut tracker = QuotaTracker::new();
        exchange(&mut tracker, &Method::GET, &limit(value), at(0));
        let _ = send(&mut tracker, &Method::GET, at(0));
    }
    // From a cache, unless it just came from the server (§8.4).
    for (age, heeded) in [("0", true), ("00", true), ("10", false)] {
        let mut head = limit("a;a=0;w=9");
        let age = HeaderValue::from_static(age);
        head.headers.append(HeaderName::AGE, age);
        let mut tracker = QuotaTracker::new();
        exchange(&mut tracker, &Method::GET, &head, at(0));
        assert_eq!(left(&tracker, at(0)).len(), usize::from(heeded));
    }
}

fn partitioned(limit: &str, partition: &str) -> ResponseHead {
    response(
        200,
        &[
            (HeaderName::RATELIMIT, limit),
            (HeaderName::RATELIMIT_PARTITION, partition),
        ],
    )
}

#[test]
fn partitions_that_the_client_knows() {
    let mut tracker = QuotaTracker::new();
    tracker.set_dimension(USER_ID, "alice");
    // `POST` and `alice`; then `GET` and `alice`.
    let post = partitioned("api;a=0;w=9;pk=:UE9TVB9hbGljZQ==:", "api;user_id;method");
    exchange(&mut tracker, &Method::POST, &post, at(0));
    wait(&mut tracker, &Method::POST, at(0));
    let get = partitioned("api;a=5;w=9;pk=:R0VUH2FsaWNl:", "api;user_id;method");
    exchange(&mut tracker, &Method::GET, &get, at(0));
    wait(&mut tracker, &Method::POST, at(0));
    let _ = send(&mut tracker, &Method::GET, at(0));
    // A policy for one method only (§4.1), without a key.
    let mut tracker = QuotaTracker::new();
    let reads = partitioned("reads;a=0;w=9", "reads;method=GET");
    exchange(&mut tracker, &Method::GET, &reads, at(0));
    wait(&mut tracker, &Method::GET, at(0));
    let _ = send(&mut tracker, &Method::POST, at(0));
}

#[test]
fn opaque_partitions() {
    // The client does not know who the user is, or is wrong about it.
    for user in [None, Some("bob")] {
        let mut tracker = QuotaTracker::new();
        if let Some(user) = user {
            tracker.set_dimension(USER_ID, user);
        }
        let first = partitioned("api;a=0;w=9;pk=:YWxpY2U=:", "api;user_id");
        exchange(&mut tracker, &Method::GET, &first, at(0));
        wait(&mut tracker, &Method::GET, at(0));
    }
    // Without a `RateLimit-Partition`, the last key counts.
    let mut tracker = QuotaTracker::new();
    let first = send(&mut tracker, &Method::GET, at(0));
    let second = send(&mut tracker, &Method::GET, at(0));
    end(&mut tracker, first, &limit("api;a=0;w=9;pk=:YQ==:"), at(0));
    wait(&mut tracker, &Method::GET, at(0));
    end(&mut tracker, second, &limit("api;a=1;w=9;pk=:Yg==:"), at(0));
    let _ = send(&mut tracker, &Method::GET, at(0));
}

#[test]
fn is_bounded() {
    let mut tracker = QuotaTracker::new().with_max_scopes(2);
    for (i, scope) in ["a", "b", "a", "c"].into_iter().enumerate() {
        let now = at(i as u64);
        if let Admission::Send(permit) = tracker.admit(scope, &Method::GET, now) {
            end(&mut tracker, permit, &limit("p;a=1;w=99"), now);
        }
    }
    assert_eq!(tracker.len(), 2);
    assert_eq!(tracker.limits("a", at(3)).count(), 1);
    assert_eq!(tracker.limits("b", at(3)).count(), 0);
    // A server that makes up policies.
    for i in 0..200 {
        let head = limit(&format!("p{i};a=999;w=99, q{i};a=999;w=99"));
        exchange(&mut tracker, &Method::GET, &head, at(0));
    }
    assert_eq!(tracker.limits(API, at(0)).count(), MAX_PER_SCOPE);
    assert!(tracker.scopes[API].policies.len() <= MAX_PER_SCOPE);
    assert!(!format!("{tracker:?}").contains(API));
    // One that makes up long ones.
    let long = "x".repeat(MAX_TEXT + 1);
    for value in [
        format!("{long};a=0;w=9"),
        format!("a;a=0;w=9;pk=:{}:", "AAAA".repeat(MAX_TEXT / 3 + 1)),
    ] {
        let mut tracker = QuotaTracker::new();
        exchange(&mut tracker, &Method::GET, &limit(&value), at(0));
        assert!(tracker.is_empty());
    }
    let many: String = (0..99).map(|i| format!(";d{i}=x")).collect();
    let user_id = format!("a;user_id={}", "x".repeat(MAX_DIMENSIONS_TEXT));
    for partition in [format!("a{many}"), user_id] {
        let mut tracker = QuotaTracker::new();
        let head = partitioned("a;a=0;w=9;pk=:YQ==:", &partition);
        exchange(&mut tracker, &Method::GET, &head, at(0));
        let known = tracker.scopes[API].policies.values().next().unwrap();
        assert!(known.partition.is_none());
        wait(&mut tracker, &Method::GET, at(0));
    }
    tracker.remove(API);
    assert_eq!(tracker.len(), 1);
    tracker.clear();
    assert!(tracker.is_empty());
}
