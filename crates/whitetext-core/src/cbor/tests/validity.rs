use alloc::string::String;
use alloc::vec::Vec;

use super::hex;
use crate::cbor::{DecodeErrorKind, DecodeOptions, InvalidValue, KeyOrder, Map, Value, tag};

fn invalid(digits: &str) -> InvalidValue {
    let error = Value::decode(&hex(digits)).unwrap_err();
    assert_eq!(error.offset(), 0);
    match error.kind() {
        DecodeErrorKind::Invalid(reason) => reason,
        other => panic!("{digits}: {other:?}"),
    }
}

/// Pairs of keys, and whether they are duplicates of each other.
const KEYS: &[(&str, &str, bool)] = &[
    ("01", "01", true),
    ("01", "1801", true),
    ("6161", "7f6161ff", true),
    ("6161", "7f606161ff", true),
    ("80", "9fff", true),
    ("f93c00", "fb3ff0000000000000", true),
    ("f90000", "f98000", true),
    ("f97e00", "fa7fc00000", true),
    // Maps in any order (RFC 8949 §5.6.1), also inside others.
    ("a201020304", "a203040102", true),
    ("81a1a20102030405", "81a1a20304010205", true),
    // Bignums are integers (§3.4.3).
    ("05", "c24105", true),
    ("c24105", "c2420005", true),
    ("24", "c34104", true),
    ("81c24105", "8105", true),
    ("c249010000000000000000", "c24a00010000000000000000", true),
    ("01", "02", false),
    ("01", "20", false),
    ("01", "f93c00", false),
    ("4161", "6161", false),
    ("6161", "d8206161", false),
    ("c100", "d81800", false),
    ("f4", "00", false),
    ("e0", "00", false),
    ("f6", "f7", false),
    ("80", "a0", false),
    ("8101", "820101", false),
    ("a10102", "a10103", false),
    // NaNs with another payload, and another sign (erratum 8589).
    ("f97e00", "f97e01", false),
    ("f97e00", "f9fe00", false),
    ("c249010000000000000000", "c349010000000000000000", false),
];

#[test]
fn duplicate_keys() {
    let unchecked = DecodeOptions::new().check_tags(false);
    for &(a, b, duplicate) in KEYS {
        let key = |digits| Value::decode_with(&hex(digits), unchecked).unwrap();
        assert_eq!(key(a).is_equivalent(&key(b)), duplicate, "{a} {b}");
        assert_eq!(key(b).is_equivalent(&key(a)), duplicate, "{a} {b}");
        // With other entries between them, and in a map in an array.
        let data = hex(&alloc::format!("81a4 {a} 00 1903e7 00 {b} 00 1903e8 00"));
        let error = DecodeErrorKind::Invalid(InvalidValue::DuplicateKey);
        let result = Value::decode_with(&data, unchecked).map_err(|e| e.kind());
        assert_eq!(
            result.as_ref().err(),
            duplicate.then_some(&error),
            "{a} {b}"
        );
        // By option every entry is kept.
        let options = unchecked.allow_duplicate_keys(true);
        let value = Value::decode_with(&data, options).unwrap();
        let map = value.as_array().unwrap()[0].as_map().unwrap();
        assert_eq!(map.len(), 4);
    }
    // In a value of a map, and in a key.
    for digits in ["a100a201000100", "a1a20100010000", "d9ffffa200000000"] {
        if digits.starts_with("d9") {
            assert_eq!(invalid(digits), InvalidValue::InvalidTag(0xFFFF));
        } else {
            assert_eq!(invalid(digits), InvalidValue::DuplicateKey);
        }
    }
}

#[test]
fn tags_that_rfc_8949_defines() {
    let text = |number, content: &str| Value::tag(number, content);
    let valid = |value: &Value| {
        let decoded = Value::decode(&value.to_cbor());
        assert_eq!(decoded.is_ok(), value.validate().is_ok());
        let options = DecodeOptions::new().check_tags(false);
        assert_eq!(
            Value::decode_with(&value.to_cbor(), options).as_ref(),
            Ok(value)
        );
        value.validate().is_ok()
    };
    for (number, good, bad) in [
        (
            tag::DATE_TIME,
            &[
                "2013-03-21T20:04:00Z",
                "2003-12-13T18:30:02.25+01:00",
                "1990-12-31T23:59:60Z",
            ][..],
            &[
                "yesterday",
                "",
                "2013-03-21t20:04:00z",
                "2013-03-21T20:04:00z",
                "2013-03-21 20:04:00Z",
                "2013-02-29T20:04:00Z",
                "2013-03-21T20:04:00",
                " 2013-03-21T20:04:00Z",
                "2013-03-21T20:04Z",
            ][..],
        ),
        (
            tag::URI,
            &["http://www.example.com", "../a?b#c", ""],
            &["http://[", "a b", "%zz", "é"],
        ),
        (
            tag::BASE64URL,
            &["", "_-8", "AAAA"],
            &["_-8=", "/+8", "A", "_-9", "AA AA"],
        ),
        (
            tag::BASE64,
            &["", "/+8=", "AAAA"],
            &["/+8", "_-8=", "/+9=", "AAAA\n"],
        ),
        (tag::REGEXP, &["a*"], &[]),
        (tag::MIME, &["Subject: x\r\n\r\n"], &[]),
    ] {
        for content in good {
            assert!(valid(&text(number, content)), "{number}({content:?})");
        }
        for content in bad {
            let value = text(number, content);
            assert!(!valid(&value), "{number}({content:?})");
            assert_eq!(value.validate(), Err(InvalidValue::InvalidTag(number)));
        }
        assert!(!valid(&Value::tag(number, b"a"[..].to_vec())));
        assert!(!valid(&Value::tag(number, 1)));
    }
    for good in [
        "c100",
        "c120",
        "c1fb41d452d9ec200000",
        "c240",
        "c340",
        "c48221196ab3",
        "c5822003",
        "c48200c249010000000000000000",
        "d8184100",
        "d818456449455446",
        // Hints, self-described CBOR and unknown tags on anything.
        "d581f6",
        "d6f6",
        "d700",
        "d9d9f7f6",
        "d9270f80",
    ] {
        assert!(Value::decode(&hex(good)).is_ok(), "{good}");
    }
    for (bad, number) in [
        ("c1f6", 1),
        ("c1c240", 1),
        ("c200", 2),
        ("c36161", 3),
        ("c400", 4),
        ("c48100", 4),
        ("c483000000", 4),
        ("c482f9000000", 4),
        // The exponent cannot be a bignum.
        ("c482c2410000", 4),
        ("c58200f90000", 5),
        ("d81840", 24),
        ("d8186100", 24),
        ("d818420000", 24),
        ("d8184181", 24),
        ("d9ffff00", 0xFFFF),
        ("daffffffff00", 0xFFFF_FFFF),
        ("dbffffffffffffffff00", u64::MAX),
        // Inside an array, a map key, a map value and a tag.
        ("8200c200", 2),
        ("a1c20000", 2),
        ("a100c200", 2),
        ("d9d9f7c200", 2),
    ] {
        assert_eq!(invalid(bad), InvalidValue::InvalidTag(number), "{bad}");
    }
}

#[test]
fn deterministic_encoding_needs_validity() {
    let map: Map = [(1, 1), (1, 2)].into_iter().collect();
    let value = Value::from(map);
    assert_eq!(value.validate(), Err(InvalidValue::DuplicateKey));
    for order in [KeyOrder::Bytewise, KeyOrder::LengthFirst] {
        assert_eq!(
            value.to_deterministic(order),
            Err(InvalidValue::DuplicateKey)
        );
    }
    assert_eq!(value.to_cbor(), hex("a201010102"));
    let reasons: Vec<String> = [InvalidValue::DuplicateKey, InvalidValue::InvalidTag(2)]
        .iter()
        .map(|e| alloc::format!("{e}"))
        .collect();
    assert_eq!(
        reasons,
        ["duplicate key in a map", "invalid content of tag 2"]
    );
}
