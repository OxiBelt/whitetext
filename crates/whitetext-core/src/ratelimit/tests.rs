use alloc::borrow::Cow;
use alloc::vec;

use super::*;
use crate::problem_details::ProblemDetails;
use crate::{Method, StatusCode};

fn headers(name: HeaderName, lines: &[&str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for line in lines {
        let value = HeaderValue::from_bytes(line.as_bytes()).unwrap();
        headers.append(name.clone(), value);
    }
    headers
}

fn policies(lines: &[&str]) -> Vec<QuotaPolicy> {
    QuotaPolicy::from_headers(&headers(HeaderName::RATELIMIT_POLICY, lines))
}

fn limits(lines: &[&str]) -> Vec<ServiceLimit> {
    ServiceLimit::from_headers(&headers(HeaderName::RATELIMIT, lines))
}

fn partitions(lines: &[&str]) -> Vec<Partition> {
    Partition::from_headers(&headers(HeaderName::RATELIMIT_PARTITION, lines))
}

fn alice(dimension: &str) -> Option<Cow<'static, str>> {
    match dimension {
        USER_ID => Some("alice".into()),
        METHOD => Some("GET".into()),
        _ => None,
    }
}

#[test]
fn reads_the_policies_of_the_draft() {
    // §2.
    let two = policies(&["burst;q=100;w=60,\"daily\";q=1000;w=86400"]);
    assert_eq!(
        two[0],
        QuotaPolicy::new("burst", 100).unwrap().with_window(60)
    );
    assert_eq!(*two[1].name(), "daily");
    assert_eq!((two[1].quota(), two[1].window()), (1000, Some(86_400)));
    // Several lines, and parameters of others.
    let lines = policies(&[
        "\"sliding\";q=100;w=60;burst=1000",
        "\"b\";q=5;qu=\"content-bytes\";pk=:YQ==:",
    ]);
    assert_eq!(lines.len(), 2);
    assert_eq!(*lines[0].unit(), QuotaUnit::Requests);
    assert_eq!(*lines[1].unit(), QuotaUnit::ContentBytes);
    assert_eq!(lines[1].partition_key(), Some(&b"a"[..]));
    assert_eq!(lines[1].window(), None);
}

#[test]
fn units() {
    for (name, unit) in [
        ("requests", QuotaUnit::Requests),
        ("request", QuotaUnit::Requests),
        ("content-bytes", QuotaUnit::ContentBytes),
        ("concurrent-requests", QuotaUnit::ConcurrentRequests),
        ("tokens", QuotaUnit::Other("tokens".into())),
    ] {
        assert_eq!(QuotaUnit::from_name(name), unit);
        assert!(unit.as_str().starts_with(name));
    }
}

#[test]
fn malformed_policies_are_ignored() {
    for bad in [
        "a",
        "a;q",
        "a;q=-1",
        "a;q=1.0",
        "a;q=\"1\"",
        "a;q=1;w=0",
        "a;q=1;w=-1",
        "a;q=1;w=1.5",
        "a;q=1;qu=requests",
        "a;q=1;pk=\"a\"",
        "1;q=1",
        ":YQ==:;q=1",
        "(a);q=1",
    ] {
        // The other members count.
        let line = alloc::format!("{bad}, ok;q=2");
        let read = policies(&[&line]);
        assert_eq!(read.len(), 1, "{bad}");
        assert_eq!(*read[0].name(), "ok");
    }
    // The whole field is malformed.
    for bad in ["a;q=1,", "a;q=1;W=1", "a;q=1000000000000000", "\u{e4};q=1"] {
        assert!(policies(&["ok;q=2", bad]).is_empty(), "{bad}");
    }
    assert!(policies(&[]).is_empty());
}

#[test]
fn reads_the_limits_of_the_draft() {
    let read = limits(&["default;a=50;w=30"]);
    assert_eq!(
        read,
        [ServiceLimit::new("default", 50).unwrap().with_window(30)]
    );
    let read = limits(&["\"api\";a=99;w=60;pk=:R0VUH2FsaWNl:;c=0;x=?1"]);
    assert_eq!(read[0].partition_key(), Some(&b"GET\x1falice"[..]));
    assert_eq!(read[0].cost(), Some(0));
    // A window of 0 is allowed here (§3.1.2).
    assert_eq!(limits(&["a;a=0;w=0"])[0].window(), Some(0));
    for bad in ["b;w=1", "b;a=-1", "b;a=1;w=-1", "b;a=1;c=x", "b;a=1;pk=x"] {
        let line = alloc::format!("{bad}, ok;a=2");
        assert_eq!(limits(&[&line]).len(), 1, "{bad}");
    }
}

#[test]
fn names_compare_without_case() {
    let names = policies(&["daily;q=1, \"DAILY\";q=2, Daily;q=3"]);
    assert_eq!(names.len(), 3);
    assert_eq!(names[0].name(), names[1].name());
    assert_eq!(names[1].name().cmp(names[2].name()), Ordering::Equal);
    assert!(PolicyName::new("a").unwrap() < PolicyName::new("B").unwrap());
    assert_eq!(names[1].name().as_str(), "DAILY");
    assert_eq!(
        QuotaPolicy::header_value(&names[..2]),
        Err(InvalidField::RepeatedPolicy)
    );
    assert_eq!(PolicyName::new("caf\u{e9}"), Err(InvalidField::PolicyName));
    assert_eq!(PolicyName::new("a\n"), Err(InvalidField::PolicyName));
}

#[test]
fn writes_fields() {
    let policies = [
        QuotaPolicy::new("hour", u64::MAX).unwrap().with_window(0),
        QuotaPolicy::new("a \"b\"", 0)
            .unwrap()
            .with_unit(QuotaUnit::ConcurrentRequests)
            .with_partition_key(*b"a"),
    ];
    let value = QuotaPolicy::header_value(&policies).unwrap();
    assert_eq!(
        value,
        "\"hour\";q=999999999999999;w=1, \"a \\\"b\\\"\";q=0;qu=\"concurrent-requests\";pk=:YQ==:"
    );
    let limit = |key: &[u8]| {
        let limit = ServiceLimit::new("a", 1).unwrap().with_window(2);
        limit.with_partition_key(key).with_cost(3)
    };
    let value = ServiceLimit::header_value(&[limit(b"x"), limit(b"y")]).unwrap();
    assert_eq!(
        value,
        "\"a\";a=1;w=2;pk=:eA==:;c=3, \"a\";a=1;w=2;pk=:eQ==:;c=3"
    );
    assert_eq!(
        ServiceLimit::header_value(&[limit(b"x"), limit(b"x")]),
        Err(InvalidField::RepeatedPolicy)
    );
    assert_eq!(ServiceLimit::header_value(&[]), Err(InvalidField::Empty));
    let unit = QuotaUnit::Other("\u{e4}".into());
    let bad = QuotaPolicy::new("a", 1).unwrap().with_unit(unit);
    assert_eq!(QuotaPolicy::header_value(&[bad]), Err(InvalidField::Value));
}

#[test]
fn partition_keys() {
    // §4.2.
    let read = partitions(&["\"api\";user_id;method, \"reads\";user_id;method=GET, api2"]);
    assert_eq!(read[0].key(alice).unwrap(), b"GET\x1falice");
    assert_eq!(read[1].key(alice).unwrap(), b"GET\x1falice");
    assert_eq!(read[2].key(alice).unwrap(), b"");
    let post = |name: &str| match name {
        METHOD => Some("post".into()),
        _ => None,
    };
    assert!(read[0].applies_to(post));
    assert!(!read[1].applies_to(post));
    assert!(read[1].applies_to(alice));
    // Nothing is known: it might apply.
    assert!(read[1].applies_to(|_| None));
    // A client that does not know the user cannot construct the key.
    assert_eq!(read[0].key(post), None);
    let separator = |_: &str| Some("a\x1fb".into());
    assert_eq!(read[0].key(separator), None);
    let get = partitions(&["a;method=get"]);
    assert!(get[0].applies_to(alice));
    // The key has the value of the parameter itself.
    assert_eq!(get[0].key(alice).unwrap(), b"get");
}

#[test]
fn dimensions_of_other_types() {
    let read = partitions(&["a;x=1;y=\"b c\";z=%\"%c3%a9\", b;x=?0, c;x=:YQ==:, d;x=1.5"]);
    assert_eq!(
        read[0].key(|_| None).unwrap(),
        "1\x1fb c\x1f\u{e9}".as_bytes()
    );
    for opaque in &read[1..] {
        assert_eq!(opaque.key(|_| Some("v".into())), None);
        assert!(opaque.applies_to(|_| Some("v".into())));
        assert_eq!(
            Partition::header_value(core::slice::from_ref(opaque)),
            Err(InvalidField::Value)
        );
    }
}

#[test]
fn writes_partitions() {
    let api = Partition::new("api").unwrap();
    let api = api.varying(USER_ID).unwrap().fixed(METHOD, "GET").unwrap();
    let plan = Partition::new("plan").unwrap();
    let plan = plan.fixed("acme-plan", "free tier").unwrap();
    let value = Partition::header_value(&[api.clone(), plan]).unwrap();
    assert_eq!(
        value,
        "\"api\";method=GET;user_id, \"plan\";acme-plan=\"free tier\""
    );
    assert_eq!(
        api.dimensions().collect::<Vec<_>>(),
        [
            (METHOD, &Dimension::Fixed("GET".into())),
            (USER_ID, &Dimension::Varies)
        ]
    );
    assert_eq!(
        api.clone().varying("User").unwrap_err(),
        InvalidField::DimensionName
    );
    assert_eq!(api.fixed("x", "a\x1f").unwrap_err(), InvalidField::Value);
    assert_eq!(method_value(&Method::GET), "GET");
}

#[test]
fn problems() {
    let daily = PolicyName::new("daily").unwrap();
    let bandwidth = PolicyName::new("bandwidth").unwrap();
    let details = Problem::QuotaExceeded.details(&[daily.clone(), bandwidth.clone()]);
    assert_eq!(
        details.to_json(),
        "{\"type\":\"https://iana.org/assignments/http-problem-types#quota-exceeded\",\
         \"status\":429,\"title\":\"Quota Exceeded\",\
         \"violated-policies\":[\"daily\",\"bandwidth\"]}"
    );
    assert_eq!(Problem::violated_policies(&details), [daily, bandwidth]);
    for (problem, status) in [
        (Problem::QuotaExceeded, StatusCode::TOO_MANY_REQUESTS),
        (
            Problem::AbnormalUsageDetected,
            StatusCode::TOO_MANY_REQUESTS,
        ),
        (
            Problem::TemporaryReducedCapacity,
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        let details = problem.details(&[]);
        assert_eq!(details.status(), Some(status));
        assert_eq!(Problem::of(&details), Some(problem));
    }
    assert_eq!(Problem::of(&ProblemDetails::new()), None);
    let odd = ProblemDetails::parse(b"{\"violated-policies\":[1,\"a\",\"\\n\"]}").unwrap();
    assert_eq!(
        Problem::violated_policies(&odd),
        vec![PolicyName::new("a").unwrap()]
    );
}
