#![allow(clippy::unwrap_used)]

use alloc::string::String;
use alloc::vec::Vec;
use alloc::{format, vec};
use core::time::Duration;

use super::*;
use crate::{Method, RequestHead, Uri};

fn request(uri: &str, fields: &[(&'static str, &str)]) -> RequestHead {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    for (name, value) in fields {
        let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
        head.headers.append(HeaderName::from_static(name), value);
    }
    head
}

fn values(detector: &Detector, head: &RequestHead) -> Vec<String> {
    let found = detector.credentials(head);
    found
        .map(|c| String::from_utf8(c.value().to_vec()).unwrap())
        .collect()
}

#[test]
fn the_places_that_every_server_knows() {
    let detector = Detector::new();
    assert!(!detector.detects(&request("http://h/?a=b", &[("accept", "*/*")])));
    for head in [
        request("http://h/", &[("authorization", "Basic eDp5")]),
        // Neither the syntax nor the validity counts.
        request("http://h/", &[("authorization", "")]),
        request("http://h/", &[("proxy-authorization", "\"")]),
        request("http://h/", &[("cookie", "a=b")]),
        request("http://h/", &[("cookie", "")]),
        request("http://h/?x&access_token=t", &[]),
        request("http://h/?access_token", &[]),
        request("http://h/?access%5Ftoken=t", &[]),
    ] {
        assert!(detector.detects(&head), "{head:?}");
    }
    let head = request(
        "http://h/?access_token=a%20b+c%2&access_token=2",
        &[
            ("cookie", "a=1; b"),
            ("authorization", "Bearer t"),
            ("authorization", "Bearer u"),
            ("proxy-authorization", "Basic eDp5"),
        ],
    );
    let expected = [
        "Bearer t",
        "Bearer u",
        "Basic eDp5",
        "1",
        "b",
        "a b c%2",
        "2",
    ];
    assert_eq!(values(&detector, &head), expected);
}

#[test]
fn places_of_one_server() {
    let head = request(
        "http://h/?key=1&Key=2",
        &[("cookie", "sid=3; lang=en"), ("x-api-key", "4")],
    );
    let detector = Detector::new()
        .with_field(HeaderName::from_static("x-api-key"))
        .with_query_param("key")
        .with_cookies(["sid"]);
    assert_eq!(values(&detector, &head), ["4", "3", "1"]);
    let sources: Vec<_> = detector
        .credentials(&head)
        .map(|c| c.source().clone())
        .collect();
    let expected = vec![
        Source::Field(HeaderName::from_static("x-api-key")),
        Source::Cookie(b"sid".to_vec()),
        Source::QueryParam("key".into()),
    ];
    assert_eq!(sources, expected);

    // No name, no cookie, however the field is asked for.
    let detector = Detector::new()
        .with_cookies([])
        .with_field(HeaderName::COOKIE);
    assert!(!detector.detects(&head));
    // Places given twice count once.
    let detector = Detector::new()
        .with_field(HeaderName::AUTHORIZATION)
        .with_query_param("access_token");
    let head = request("http://h/?access_token=1", &[("authorization", "2")]);
    assert_eq!(values(&detector, &head), ["2", "1"]);
}

#[test]
fn schemes_and_derived_credentials() {
    let detector = Detector::new().with_field(HeaderName::from_static("signature"));
    let one = |name: &'static str, value: &str| {
        let head = request("http://h/", &[(name, value)]);
        let credential = detector.credentials(&head).next();
        credential.unwrap().into_owned()
    };
    let bearer = one("authorization", "bearer  abc=");
    assert_eq!(bearer.scheme(), Some("bearer"));
    assert_eq!(bearer.data(), b"abc=");
    assert!(!bearer.is_derived());
    let bare = one("proxy-authorization", "Basic");
    assert_eq!((bare.scheme(), bare.data()), (Some("Basic"), &b""[..]));
    // No scheme: all of it is the credential.
    let broken = one("authorization", "a,b c");
    assert_eq!((broken.scheme(), broken.data()), (None, &b"a,b c"[..]));

    for value in [
        "Digest username=\"u\"",
        "SCRAM-sha-256 data=x",
        "HOBA result=x",
    ] {
        assert!(one("authorization", value).is_derived(), "{value}");
    }
    assert!(one("signature", "s=:AA==:").is_derived());
    // The scheme counts in the fields of authentication only.
    let cookie = one("cookie", "a=Digest x");
    assert!(cookie.scheme().is_none() && !cookie.is_derived());
    assert_eq!(cookie.data(), b"Digest x");
    assert!(!format!("{bearer:?}").contains("abc"));
}

#[test]
fn a_rate_limit_earns_actions_over_time() {
    let ms = Duration::from_millis;
    let mut limit = RateLimit::new(3, ms(300));
    let start = ms(1_000_000);
    let burst: Vec<bool> = (0..5).map(|_| limit.take(start)).collect();
    assert_eq!(burst, [true, true, true, false, false]);
    assert!(!limit.take(start + ms(99)));
    assert!(limit.take(start + ms(100)));
    assert!(!limit.take(start + ms(199)));
    // A clock that goes back earns nothing.
    assert!(!limit.take(ms(0)));
    // Time that nothing spent counts up to one burst.
    let later = start + ms(100_000);
    assert_eq!((0..9).filter(|_| limit.take(later)).count(), 3);
}

#[test]
fn the_ends_of_the_rate_limit() {
    let second = Duration::from_secs(1);
    for now in [Duration::ZERO, second, Duration::MAX] {
        assert!(!RateLimit::new(0, second).take(now));
        assert!(!RateLimit::new(0, Duration::ZERO).take(now));
        assert!(RateLimit::new(1, second).take(now));
        assert!(RateLimit::new(1, Duration::MAX).take(now));
        let mut free = RateLimit::new(1, Duration::ZERO);
        assert!((0..100).all(|_| free.take(now)));
    }
    // The longest time is no shorter for being at the end of the range.
    for max in [1, 2, 3, 1000] {
        let mut slow = RateLimit::new(max, Duration::MAX);
        for now in [Duration::ZERO, second, second * 1000] {
            let taken = (0..max + 9).filter(|_| slow.take(now)).count();
            let expected = if now.is_zero() { max } else { 0 };
            assert_eq!(taken, expected as usize, "{max} at {now:?}");
        }
    }
    let mut last = RateLimit::new(2, second);
    assert_eq!((0..9).filter(|_| last.take(Duration::MAX)).count(), 2);
    // An interval below a nanosecond is not for free.
    let mut fast = RateLimit::new(3, Duration::from_nanos(2));
    assert_eq!((0..9).filter(|_| fast.take(second)).count(), 3);
}
