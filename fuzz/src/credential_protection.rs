//! `credential_protection`: the credentials of a request (RFC 10095,
//! `whitetext_core::credential_protection`).
//!
//! The input is a mode, then a request (flags for the configuration, up to
//! four fields, a query), or a program for a rate limit. Every field that
//! holds credentials is found whole, with its scheme at its start, and so is
//! every query parameter of a watched name; nothing is found in a request
//! without any. A rate limit never lets more through in a span of time than
//! a burst and what the span earned.

use std::time::Duration;

use whitetext_core::credential_protection::{Credential, Detector, RateLimit, Source};
use whitetext_core::{HeaderName, HeaderValue, Method, PathAndQuery, RequestHead};

use crate::input::Input;

/// The names of fields and cookies to pick from.
const FIELDS: [&str; 5] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "accept",
];

/// The `credential_protection` fuzz target.
pub fn credential_protection(data: &[u8]) {
    let mut input = Input::new(data);
    if input.bool() {
        rate_limit(&mut input);
    } else {
        request(&mut input);
    }
}

fn request(input: &mut Input<'_>) {
    let flags = input.byte();
    let (api_key, one_cookie, key_param) = (flags & 1 != 0, flags & 2 != 0, flags & 4 != 0);
    let mut detector = Detector::new();
    if api_key {
        detector = detector.with_field(HeaderName::from_static("x-api-key"));
    }
    if one_cookie {
        detector = detector.with_cookies(["sid"]);
    }
    if key_param {
        detector = detector.with_query_param("a key");
    }

    let mut fields = Vec::new();
    for _ in 0..input.choose(5) {
        let name = *input.pick(&FIELDS);
        let Ok(value) = HeaderValue::from_bytes(input.short_field()) else {
            return;
        };
        fields.push((name, value));
    }
    let target = [b"/?", input.rest()].concat();
    let Ok(path) = PathAndQuery::from_bytes(&target) else {
        return;
    };
    let mut head = RequestHead::new(Method::GET, path);
    for (name, value) in &fields {
        head.headers
            .append(HeaderName::from_static(name), value.clone());
    }

    let found: Vec<Credential<'_>> = detector.credentials(&head).collect();
    for name in &FIELDS {
        let watched = match *name {
            "x-api-key" => api_key,
            name => name.ends_with("authorization"),
        };
        let expected = fields.iter().filter(|(field, _)| watched && field == name);
        let source = Source::Field(HeaderName::from_static(name));
        let values = found.iter().filter(|c| *c.source() == source);
        assert!(
            values
                .map(Credential::value)
                .eq(expected.map(|(_, v)| v.as_bytes()))
        );
    }
    let has_cookie = fields.iter().any(|(name, _)| *name == "cookie");
    for credential in &found {
        check(credential, one_cookie, has_cookie, key_param);
    }
    let expected = !found.is_empty() || (has_cookie && !one_cookie);
    assert_eq!(detector.detects(&head), expected);

    // Names without encodings are easy to find another way.
    let query = head.path.as_ref().and_then(PathAndQuery::query);
    let plain = query.unwrap_or_default().split('&');
    let plain = plain
        .filter(|pair| pair.starts_with("access_token="))
        .count();
    let token = Source::QueryParam("access_token".into());
    assert!(found.iter().filter(|c| *c.source() == token).count() >= plain);
}

fn check(credential: &Credential<'_>, one_cookie: bool, has_cookie: bool, key_param: bool) {
    match credential.source() {
        Source::Field(_) => {}
        Source::Cookie(name) => {
            assert!(has_cookie && (!one_cookie || name == b"sid"));
        }
        Source::QueryParam(name) => {
            assert!(name == "access_token" || (key_param && name == "a key"));
        }
        _ => unreachable!("no other source is known"),
    }
    assert!(credential.value().ends_with(credential.data()));
    match credential.scheme() {
        Some(scheme) => {
            let is_scheme_field = matches!(credential.source(), Source::Field(name)
                if name.as_str().ends_with("authorization"));
            assert!(is_scheme_field && !scheme.is_empty());
            assert!(credential.value().starts_with(scheme.as_bytes()));
            assert!(scheme.len() + credential.data().len() <= credential.value().len());
        }
        None => {
            assert_eq!(credential.data(), credential.value());
            assert!(!credential.is_derived());
        }
    }
    assert_eq!(credential.clone().into_owned(), *credential);
}

fn rate_limit(input: &mut Input<'_>) {
    let max = u32::from(input.byte() % 8);
    let per = u64::from(input.u16());
    let mut limit = RateLimit::new(max, Duration::from_nanos(per));
    let mut now = u64::from(input.u32());
    let mut allowed = Vec::new();
    for _ in 0..128 {
        if input.is_empty() {
            break;
        }
        now += u64::from(input.byte());
        if limit.take(Duration::from_nanos(now)) {
            allowed.push(now);
        }
    }
    assert!(max > 0 || allowed.is_empty());
    if max == 0 || per == 0 {
        return;
    }
    // Rounded down, and at least a nanosecond.
    let interval = (per / u64::from(max)).max(1);
    for (i, start) in allowed.iter().enumerate() {
        for (n, end) in allowed[i..].iter().enumerate() {
            let earned = (end - start) / interval;
            let most = u64::from(max) + earned;
            assert!((n as u64) < most, "{n} in {start}..={end}");
        }
    }
}
