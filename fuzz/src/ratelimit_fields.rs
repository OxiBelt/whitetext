//! `ratelimit_fields`: the fields and problem types of
//! draft-ietf-httpapi-ratelimit-headers-12
//! (`whitetext_core::ratelimit`).
//!
//! The input is a selector byte, then up to three field lines or a problem
//! details object, and for partitions the values of the request. What parses
//! keeps to the ranges of the draft and, if no policy repeats, writes a value
//! that parses to the same; policy names compare without regard to case; a
//! partition key has the values of its dimensions in their order.

use std::borrow::Cow;

use whitetext_core::problem_details::ProblemDetails;
use whitetext_core::ratelimit::{
    Dimension, InvalidField, MAX_VALUE, METHOD, Partition, PolicyName, Problem, QuotaPolicy,
    SEPARATOR, ServiceLimit, USER_ID,
};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue};

use crate::input::{Input, put_short_field};

/// The `ratelimit_fields` fuzz target.
pub fn ratelimit_fields(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 4 {
        0 => policies(&mut input),
        1 => limits(&mut input),
        2 => partitions(&mut input),
        _ => problem(input.rest()),
    }
}

/// The field `name` with up to three lines.
fn headers(name: &HeaderName, input: &mut Input<'_>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for _ in 0..input.choose(4) {
        if let Ok(value) = HeaderValue::from_bytes(input.short_field()) {
            headers.append(name.clone(), value);
        }
    }
    headers
}

/// Writes `items` and reads them again.
fn written<T: PartialEq + std::fmt::Debug>(
    name: HeaderName,
    items: &[T],
    write: fn(&[T]) -> Result<HeaderValue, InvalidField>,
    read: fn(&HeaderMap) -> Vec<T>,
) -> Result<(), InvalidField> {
    let value = write(items)?;
    let mut headers = HeaderMap::new();
    headers.insert(name, value);
    assert_eq!(read(&headers), items);
    Ok(())
}

fn repeats<K: PartialEq>(keys: &[K]) -> bool {
    (keys.iter().enumerate()).any(|(i, key)| keys[..i].contains(key))
}

/// What `write` has to say about `count` members, whose values it can write.
fn expected(count: usize, repeated: bool) -> Result<(), InvalidField> {
    match count {
        0 => Err(InvalidField::Empty),
        _ if repeated => Err(InvalidField::RepeatedPolicy),
        _ => Ok(()),
    }
}

fn policies(input: &mut Input<'_>) {
    let name = HeaderName::RATELIMIT_POLICY;
    let policies = QuotaPolicy::from_headers(&headers(&name, input));
    for policy in &policies {
        assert!(policy.quota() <= MAX_VALUE);
        assert!(policy.window().is_none_or(|w| (1..=MAX_VALUE).contains(&w)));
        same_name(policy.name());
    }
    let names: Vec<_> = policies.iter().map(QuotaPolicy::name).collect();
    let result = written(
        name,
        &policies,
        QuotaPolicy::header_value,
        QuotaPolicy::from_headers,
    );
    assert_eq!(result, expected(policies.len(), repeats(&names)));
}

fn limits(input: &mut Input<'_>) {
    let name = HeaderName::RATELIMIT;
    let limits = ServiceLimit::from_headers(&headers(&name, input));
    for limit in &limits {
        assert!(limit.available() <= MAX_VALUE);
        assert!(limit.window().is_none_or(|w| w <= MAX_VALUE));
        assert!(limit.cost().is_none_or(|c| c <= MAX_VALUE));
    }
    let keys: Vec<_> = (limits.iter().map(|l| (l.policy(), l.partition_key()))).collect();
    let result = written(
        name,
        &limits,
        ServiceLimit::header_value,
        ServiceLimit::from_headers,
    );
    assert_eq!(result, expected(limits.len(), repeats(&keys)));
}

fn partitions(input: &mut Input<'_>) {
    let user = String::from_utf8_lossy(input.short_field()).into_owned();
    let method = *input.pick(&["GET", "POST", "PATCH"]);
    let name = HeaderName::RATELIMIT_PARTITION;
    let partitions = Partition::from_headers(&headers(&name, input));
    let value = |dimension: &str| match dimension {
        METHOD => Some(Cow::Borrowed(method)),
        USER_ID => Some(Cow::Borrowed(user.as_str())),
        _ => None,
    };
    let mut writable = true;
    for partition in &partitions {
        let mut values = Some(Vec::new());
        let mut applies = true;
        for (name, dimension) in partition.dimensions() {
            let part = match dimension {
                Dimension::Varies => value(name).map(Cow::into_owned),
                Dimension::Fixed(fixed) => {
                    writable &= fixed.bytes().all(|b| (0x20..0x7f).contains(&b));
                    applies &= match name {
                        METHOD => fixed.eq_ignore_ascii_case(method),
                        USER_ID => *fixed == user,
                        _ => true,
                    };
                    Some(fixed.clone())
                }
                _ => {
                    writable = false;
                    None
                }
            };
            match (part, &mut values) {
                (Some(part), Some(values)) if !part.as_bytes().contains(&SEPARATOR) => {
                    values.push(part);
                }
                _ => values = None,
            }
        }
        let key = values.map(|values| values.join("\u{1f}").into_bytes());
        assert_eq!(partition.key(value), key);
        assert_eq!(partition.applies_to(value), applies);
    }
    let names: Vec<_> = partitions.iter().map(Partition::policy).collect();
    let mut expected = expected(partitions.len(), repeats(&names));
    if expected.is_ok() && !writable {
        expected = Err(InvalidField::Value);
    }
    let result = written(
        name,
        &partitions,
        Partition::header_value,
        Partition::from_headers,
    );
    assert_eq!(result, expected);
}

fn problem(data: &[u8]) {
    let Ok(details) = ProblemDetails::parse(data) else {
        return;
    };
    let violated = Problem::violated_policies(&details);
    let Some(problem) = Problem::of(&details) else {
        return;
    };
    violated.iter().for_each(same_name);
    let made = problem.details(&violated);
    assert_eq!(Problem::of(&made), Some(problem));
    assert_eq!(Problem::violated_policies(&made), violated);
    assert_eq!(made.status(), Some(problem.status()));
}

/// `name` in another case is the same name.
fn same_name(name: &PolicyName) {
    let upper = PolicyName::new(name.as_str().to_ascii_uppercase()).unwrap();
    assert_eq!(*name, upper);
    assert!(name.cmp(&upper).is_eq());
}

pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let lines = |head: &[u8], lines: &[&str]| {
        let mut out = head.to_vec();
        out.push(u8::try_from(lines.len()).unwrap());
        for line in lines {
            put_short_field(&mut out, line.as_bytes());
        }
        out
    };
    // `alice`, `GET`.
    let request = b"\x02\x05alice\x00";
    let mut problem = vec![3];
    problem.extend_from_slice(
        br#"{"type":"https://iana.org/assignments/http-problem-types#quota-exceeded",
        "title":"Quota Exceeded","status":429,"violated-policies":["daily","bandwidth",1]}"#,
    );
    vec![
        lines(&[0], &["\"burst\";q=100;w=60,\"daily\";q=1000;w=86400"]),
        lines(
            &[0],
            &["peruser;q=65535;qu=\"content-bytes\";w=10;pk=:c2Rm:"],
        ),
        lines(&[0], &["\"a\";q=1", "A;q=2;w=0, a;q=2;qu=\"request\""]),
        lines(&[1], &["\"default\";a=50;w=30;pk=:cHN5Y2hv:;c=2"]),
        lines(&[1], &["d;a=5;pk=:YQ==:, D;a=6;pk=:Yg==:", "d;a=0;w=0"]),
        lines(&[1], &["d;r=5;t=6, x;a=-1, y;a=1.5"]),
        lines(request, &["\"api\";user_id;method"]),
        lines(request, &["r;method=get;user_id=\"alice\", b;x=1;y=?0"]),
        lines(request, &["z;user_id=%\"%c3%a9\"", "r;other;method=PUT"]),
        problem,
    ]
}
