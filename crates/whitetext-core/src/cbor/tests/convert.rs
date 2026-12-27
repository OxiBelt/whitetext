use alloc::string::{String, ToString};

use super::hex;
use crate::cbor::{DecodeOptions, Map, ToJsonError, Value, tag};
use crate::json;

fn to_json(digits: &str) -> String {
    let value = Value::decode(&hex(digits)).unwrap();
    value.to_json().unwrap().to_json()
}

fn from_json(text: &str) -> String {
    let value = json::Value::parse(text.as_bytes()).unwrap();
    Value::from_json(&value).to_string()
}

#[test]
fn cbor_to_json() {
    for (digits, want) in [
        ("1bffffffffffffffff", "18446744073709551615"),
        ("3bffffffffffffffff", "-18446744073709551616"),
        ("f4", "false"),
        ("f5", "true"),
        ("f6", "null"),
        ("f7", "null"),
        ("f0", "null"),
        ("f93e00", "1.5"),
        ("f93c00", "1"),
        ("f97c00", "null"),
        ("f97e00", "null"),
        ("43fbffbf", "\"-_-_\""),
        ("41ff", "\"_w\""),
        ("a26161016162820203", r#"{"a":1,"b":[2,3]}"#),
        ("bf6161f6ff", r#"{"a":null}"#),
        // Bignums keep base64url whatever the tag around them says.
        ("c249010000000000000000", "\"AQAAAAAAAAAA\""),
        ("c349010000000000000000", "\"~AQAAAAAAAAAA\""),
        ("d6c241ff", "\"_w\""),
        // Hints reach every byte string inside but those with their own.
        ("d641ff", "\"/w==\""),
        ("d741ab", "\"AB\""),
        ("d782 41ab a1 6161 d6 81 41ff", r#"["AB",{"a":["/w=="]}]"#),
        ("d7c641ab", "\"AB\""),
        // Other tags leave their content.
        ("c11a514b67b0", "1363896240"),
        ("c48221196ab3", "[-2,27315]"),
        ("d9d9f7 6161", "\"a\""),
    ] {
        assert_eq!(to_json(digits), want, "{digits}");
    }
}

#[test]
fn keys_must_be_distinct_text() {
    for digits in ["a10102", "a1416102", "a1d8206161f6", "81a1f6f6"] {
        let value = Value::decode(&hex(digits)).unwrap();
        assert_eq!(value.to_json(), Err(ToJsonError::KeyNotText), "{digits}");
    }
    let options = DecodeOptions::new().allow_duplicate_keys(true);
    let value = Value::decode_with(&hex("a2616101616102"), options).unwrap();
    assert_eq!(value.to_json(), Err(ToJsonError::DuplicateKey));
}

#[test]
fn json_to_cbor() {
    for (text, want) in [
        ("0", "0"),
        ("-0", "0"),
        ("18446744073709551615", "18446744073709551615"),
        ("18446744073709551616", "18446744073709552000.0"),
        ("-18446744073709551616", "-18446744073709551616"),
        ("-18446744073709551617", "-18446744073709552000.0"),
        ("1.0", "1.0"),
        ("1e2", "100.0"),
        ("0.1", "0.1"),
        ("-0.0", "-0.0"),
        ("1e400", "Infinity"),
        ("-1e400", "-Infinity"),
        (
            r#"{"b": [null, true, false, "é"], "a": {}}"#,
            r#"{"b": [null, true, false, "é"], "a": {}}"#,
        ),
    ] {
        assert_eq!(from_json(text), want, "{text}");
    }
    let digits = "9".repeat(100_000);
    assert_eq!(from_json(&digits), "Infinity");
}

#[test]
fn round_trips_what_both_have() {
    let text = r#"{"a":[1,-1.5,"x",null,true],"b":{"c":18446744073709551615}}"#;
    let value = json::Value::parse(text.as_bytes()).unwrap();
    let cbor = Value::from_json(&value);
    assert_eq!(cbor.to_json(), Ok(value));
    let hinted = Value::tag(tag::EXPECTED_BASE16, b"\x01"[..].to_vec());
    let map: Map = [("id", hinted)].into_iter().collect();
    let json = Value::from(map).to_json().unwrap();
    assert_eq!(json.to_json(), r#"{"id":"01"}"#);
}
