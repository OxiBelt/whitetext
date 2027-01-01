use alloc::string::ToString;

use super::*;
use crate::{HeaderMap, HeaderName, HeaderValue, StatusCode};

fn headers(lines: &[&'static str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for line in lines {
        headers.append(HeaderName::IDEMPOTENCY_KEY, HeaderValue::from_static(line));
    }
    headers
}

fn key(value: &str) -> IdempotencyKey {
    IdempotencyKey::new(value).unwrap()
}

#[test]
fn reads_the_examples_of_the_draft() {
    for example in [
        "8e03978e-40d5-43e8-bc93-6894a57f9324",
        "clkyoesmbgybucifusbbtdsbohtyuuwz",
        "tenant-4821:1007",
    ] {
        let mut headers = HeaderMap::new();
        key(example).apply(&mut headers);
        let read = IdempotencyKey::from_headers(&headers).unwrap().unwrap();
        assert_eq!(read.as_str(), example);
        assert_eq!(read.to_string(), example);
    }
    assert_eq!(
        IdempotencyKey::from_headers(&headers(&["\"tenant-4821:1007\""])),
        Ok(Some(key("tenant-4821:1007")))
    );
}

#[test]
fn a_field_that_is_not_a_string_is_an_error_and_not_absent() {
    assert_eq!(IdempotencyKey::from_headers(&HeaderMap::new()), Ok(None));
    for value in [
        // Without quotes, as APIs from before the draft take it.
        "8e03978e-40d5-43e8-bc93-6894a57f9324",
        "token",
        "12",
        ":YWJj:",
        "?1",
        "%\"a\"",
        "\"a",
        "\"a\", \"b\"",
        "(\"a\")",
        "",
    ] {
        assert_eq!(
            IdempotencyKey::from_headers(&headers(&[value])),
            Err(InvalidKey),
            "{value:?}"
        );
    }
    // Two lines are a list, even of the same key.
    assert_eq!(
        IdempotencyKey::from_headers(&headers(&["\"a\"", "\"a\""])),
        Err(InvalidKey)
    );
}

#[test]
fn parameters_are_ignored() {
    assert_eq!(
        IdempotencyKey::from_headers(&headers(&["\"a\";v=1"])),
        Ok(Some(key("a")))
    );
}

#[test]
fn writes_what_it_reads() {
    for value in ["", " ", "a\"b\\c", "~!"] {
        let mut headers = HeaderMap::new();
        key("other").apply(&mut headers);
        key(value).apply(&mut headers);
        assert_eq!(
            IdempotencyKey::from_headers(&headers),
            Ok(Some(key(value))),
            "{value:?}"
        );
    }
    assert_eq!(key("a\"b\\c").to_header_value(), "\"a\\\"b\\\\c\"");
    assert!(key("a").to_header_value().is_sensitive());
    for value in ["é", "a\n", "\u{7f}", "\0"] {
        assert_eq!(IdempotencyKey::new(value), Err(InvalidKey), "{value:?}");
    }
}

#[test]
fn makes_uuids() {
    let uuid = IdempotencyKey::from_random([0; 16]);
    assert_eq!(uuid.as_str(), "00000000-0000-4000-8000-000000000000");
    let uuid = IdempotencyKey::from_random([0xff; 16]);
    assert_eq!(uuid.as_str(), "ffffffff-ffff-4fff-bfff-ffffffffffff");
    assert!(uuid.is_uuid());
    assert!(key("8E03978E-40D5-43e8-bc93-6894a57f9324").is_uuid());
    for other in [
        "",
        "8e03978e40d543e8bc936894a57f9324",
        "8e03978e-40d5-43e8-bc93-6894a57f932",
        "8e03978e-40d5-43e8-bc93-6894a57f93245",
        "8e03978e-40d5-43e8-bc93-6894a57f932g",
        "8e03978e040d5-43e8-bc93-6894a57f9324",
    ] {
        assert!(!key(other).is_uuid(), "{other:?}");
    }
}

#[test]
fn refusals_are_those_of_the_draft() {
    let documentation = Documentation::new("https://developer.example.com/idempotency").unwrap();
    let cases = [
        (Refusal::Missing, 400, "Idempotency-Key is missing"),
        (Refusal::Invalid, 400, "Idempotency-Key is invalid"),
        (Refusal::Reused, 422, "Idempotency-Key is already used"),
        (
            Refusal::InProgress,
            409,
            "A request is outstanding for this Idempotency-Key",
        ),
    ];
    for (refusal, status, title) in cases {
        let head = refusal.head(Some(&documentation));
        assert_eq!(head.status.as_u16(), status);
        assert_eq!(
            head.headers.get(HeaderName::LINK).unwrap(),
            "<https://developer.example.com/idempotency>; rel=\"describedby\"; type=\"text/html\""
        );
        assert_eq!(
            head.headers.get(HeaderName::CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
        let problem = refusal.problem(Some(&documentation));
        assert_eq!(problem.problem_type(), documentation.uri());
        assert_eq!(problem.status(), Some(head.status));
        assert_eq!(problem.title(), Some(title));

        assert!(!refusal.head(None).headers.contains(HeaderName::LINK));
        assert_eq!(refusal.problem(None).problem_type(), "about:blank");
    }
    assert_eq!(Refusal::InProgress.status(), StatusCode::CONFLICT);
    assert!(Documentation::new("not a uri").is_err());
}
