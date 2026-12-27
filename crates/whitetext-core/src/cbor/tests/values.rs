use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::hex;
use super::rfc::{EXAMPLES, NOT_WELL_FORMED, TOO_SHORT};
use crate::cbor::{
    DecodeError, DecodeErrorKind, DecodeOptions, Decoder, Encoder, Integer, KeyOrder, MAX_DEPTH,
    Map, Simple, Value, tag,
};

fn decode(digits: &str) -> Value {
    Value::decode(&hex(digits)).unwrap()
}

#[test]
fn rfc_examples_decode_and_encode() {
    for (notation, digits) in EXAMPLES {
        let data = hex(digits);
        let value = Value::decode(&data).unwrap();
        let out = value.to_cbor();
        assert_eq!(Value::decode(&out).unwrap(), value, "{notation}");
        // The table has longer forms of the first three too.
        let special = matches!(*notation, "Infinity" | "-Infinity" | "NaN");
        let preferred = !notation.contains('_') && (data.len() == 3 || !special);
        if preferred {
            assert_eq!(out, data, "{notation}");
        } else {
            assert!(out.len() <= data.len() && out != data, "{notation}");
        }
    }
}

#[test]
fn values_have_the_right_types() {
    let value = decode("83019f0203ff820405");
    let items = value.as_array().unwrap();
    assert_eq!(items[0].as_i64(), Some(1));
    assert_eq!(items[1], Value::from(vec![Value::from(2), Value::from(3)]));
    let value = decode("bf6346756ef563416d7421ff");
    let map = value.as_map().unwrap();
    assert_eq!(map.get("Fun").and_then(Value::as_bool), Some(true));
    assert_eq!(map.get("Amt").and_then(Value::as_i64), Some(-2));
    assert_eq!(map.get("fun"), None);
    let strings = decode("825f42010243030405ff7f657374726561646d696e67ff");
    let strings = strings.as_array().unwrap();
    assert_eq!(strings[0].as_bytes(), Some(&[1, 2, 3, 4, 5][..]));
    assert_eq!(strings[1].as_str(), Some("streaming"));
    let date = decode("c11a514b67b0");
    let (number, content) = date.as_tag().unwrap();
    assert_eq!(number, tag::EPOCH_TIME);
    assert_eq!(content.as_u64(), Some(1_363_896_240));
    assert_eq!(decode("f8ff"), Value::from(Simple::new(255).unwrap()));
    assert!(decode("f6").is_null());
    assert_eq!(decode("f7"), Value::Undefined);
    assert_eq!(decode("f97e00"), Value::from(f64::NAN));
    assert_ne!(decode("f98000"), decode("f90000"));
    assert_ne!(decode("f93c00"), decode("01"));
}

#[test]
fn malformed_data_does_not_decode() {
    for digits in TOO_SHORT {
        let error = Value::decode(&hex(digits)).unwrap_err();
        assert_eq!(error.kind(), DecodeErrorKind::UnexpectedEnd, "{digits}");
    }
    for digits in NOT_WELL_FORMED {
        let data = hex(digits);
        let error = Value::decode(&data).unwrap_err();
        // `skip` finds the same.
        assert_eq!(Decoder::new(&data).skip().unwrap_err(), error, "{digits}");
    }
    let error = Value::decode(b"\x01\x02").unwrap_err();
    assert_eq!(
        (error.offset(), error.kind()),
        (1, DecodeErrorKind::TrailingData)
    );
    let text = alloc::format!("{error}");
    assert_eq!(text, "invalid CBOR at byte 1: data after the item");
}

#[test]
fn text_is_utf8() {
    let kind = |digits| Value::decode(&hex(digits)).unwrap_err().kind();
    assert_eq!(kind("61ff"), DecodeErrorKind::InvalidUtf8);
    // A surrogate, and a character split between chunks.
    assert_eq!(kind("63eda080"), DecodeErrorKind::InvalidUtf8);
    assert_eq!(kind("7f61c361bcff"), DecodeErrorKind::InvalidUtf8);
}

#[test]
fn announced_lengths_reserve_nothing() {
    // Arrays and maps of 2^64-1 items, nested, and a string of 2^63 bytes.
    let mut data = hex("9bffffffffffffffff").repeat(60);
    data.extend(hex("bbffffffffffffffff").repeat(60));
    data.extend(hex("7b8000000000000000"));
    let error = Value::decode(&data).unwrap_err();
    assert_eq!(
        error,
        DecodeError::new(data.len(), DecodeErrorKind::UnexpectedEnd)
    );
}

#[test]
fn nesting_is_limited() {
    let nested = |levels| {
        let mut data = vec![0x81; levels];
        data.push(0);
        data
    };
    assert!(Value::decode(&nested(MAX_DEPTH)).is_ok());
    let error = Value::decode(&nested(MAX_DEPTH + 1)).unwrap_err();
    assert_eq!(error.kind(), DecodeErrorKind::TooDeep);
    assert_eq!(error.offset(), MAX_DEPTH);
    let two = DecodeOptions::new().max_depth(2);
    assert!(Value::decode_with(&nested(2), two).is_ok());
    assert!(Value::decode_with(&nested(3), two).is_err());
    let raised = DecodeOptions::new().max_depth(usize::MAX);
    assert!(Value::decode_with(&nested(MAX_DEPTH + 1), raised).is_err());
}

#[test]
fn decodes_several_items_in_turn() {
    let mut decoder = Decoder::new(b"\x82\x01\x02\x61a\x82\x01");
    assert_eq!(decoder.token().map(|_| ()), Ok(()));
    for want in [Value::from(1), Value::from(2), Value::from("a")] {
        assert_eq!(decoder.value(DecodeOptions::new()), Ok(want));
    }
    // An item that is not there yet leaves the position before it.
    let error = decoder.value(DecodeOptions::new()).unwrap_err();
    assert_eq!(error.kind(), DecodeErrorKind::UnexpectedEnd);
    assert_eq!(decoder.position(), 5);
}

#[test]
fn deterministic_encoding_sorts_keys() {
    // The examples of RFC 8949 §4.2.1 and §4.2.3.
    let bytewise = ["0a", "1864", "20", "617a", "626161", "811864", "8120", "f4"];
    let length_first = ["0a", "20", "f4", "1864", "617a", "8120", "626161", "811864"];
    for (order, keys, other) in [
        (KeyOrder::Bytewise, bytewise, length_first),
        (KeyOrder::LengthFirst, length_first, bytewise),
    ] {
        let mut data = vec![0xA8];
        for key in keys {
            data.extend(hex(key));
            data.push(0);
        }
        let map: Map = other.iter().map(|k| (decode(k), 0)).collect();
        assert_eq!(Value::from(map).to_deterministic(order), Ok(data.clone()));
        let options = DecodeOptions::new().deterministic(order);
        assert!(Value::decode_with(&data, options).is_ok());
        let options = DecodeOptions::new().deterministic(match order {
            KeyOrder::Bytewise => KeyOrder::LengthFirst,
            KeyOrder::LengthFirst => KeyOrder::Bytewise,
        });
        let error = Value::decode_with(&data, options).unwrap_err();
        assert_eq!(error.kind(), DecodeErrorKind::NotDeterministic);
    }
    // Inside keys, values, arrays and tags too, with each value kept with
    // its key.
    let inner = |a: &str, b: &str| {
        let entries = [(Value::from(a), Value::from(a)), (Value::from(b), b.into())];
        Value::from(entries.into_iter().collect::<Map>())
    };
    let nest = |v: Value| {
        let mut map = Map::new();
        map.push(v.clone(), vec![Value::tag(1000, v)]);
        Value::from(map).to_deterministic(KeyOrder::Bytewise)
    };
    assert_eq!(nest(inner("b", "a")), nest(inner("a", "b")));
    let sorted = "a261616161 61626162".replace(' ', "");
    let want = hex(&alloc::format!("a1{sorted}81d903e8{sorted}"));
    assert_eq!(nest(inner("b", "a")).unwrap(), want);
}

#[test]
fn deterministic_decoding_refuses_other_forms() {
    let options = DecodeOptions::new().deterministic(KeyOrder::Bytewise);
    for ok in [
        "00",
        "1818",
        "f93e00",
        "fa49742408",
        "a201020304",
        "c249010000000000000000",
    ] {
        assert!(Value::decode_with(&hex(ok), options).is_ok(), "{ok}");
    }
    for bad in [
        "1817",
        "190017",
        "580100",
        "fa3fc00000",
        "fb7ff8000000000000",
        "9f01ff",
        "bf0102ff",
        "5f4101ff",
        "a203040102",
        "81a203040102",
        // Bignums with a leading zero, and of a value that fits an integer.
        "c24a00010000000000000000",
        "c24105",
    ] {
        let error = Value::decode_with(&hex(bad), options).unwrap_err();
        assert_eq!(error.kind(), DecodeErrorKind::NotDeterministic, "{bad}");
        assert!(Value::decode(&hex(bad)).is_ok(), "{bad}");
    }
}

#[test]
fn integers_and_bignums() {
    for (n, digits) in [
        (0i128, "00"),
        (u64::MAX.into(), "1bffffffffffffffff"),
        (1 << 64, "c249010000000000000000"),
        (-(1 << 64), "3bffffffffffffffff"),
        (-(1 << 64) - 1, "c349010000000000000000"),
        (i128::MAX, "c2507fffffffffffffffffffffffffffffff"),
        (i128::MIN, "c3507fffffffffffffffffffffffffffffff"),
    ] {
        let value = Value::from(n);
        assert_eq!(value.to_cbor(), hex(digits), "{n}");
        assert_eq!(value.as_i128(), Some(n));
        assert_eq!(decode(digits), value);
        if let Ok(unsigned) = u128::try_from(n) {
            assert_eq!(Value::from(unsigned), value);
        }
    }
    let max = Value::from(u128::MAX);
    assert_eq!(max.to_cbor()[..2], hex("c250"));
    assert_eq!(max.as_i128(), None);
    // Leading zeros, and the empty string for 0 and -1.
    assert_eq!(decode("c2420005").as_i128(), Some(5));
    assert_eq!(decode("c240").as_i128(), Some(0));
    assert_eq!(decode("c340").as_i128(), Some(-1));
    let mut zeros = hex("c25818");
    zeros.extend([0; 23]);
    zeros.push(7);
    assert_eq!(Value::decode(&zeros).unwrap().as_i128(), Some(7));
    assert_eq!(Value::from("5").as_i128(), None);
}

#[test]
fn maps_replace_equivalent_keys() {
    let mut map = Map::new();
    assert_eq!(map.insert("a", 1), None);
    assert_eq!(map.insert(5, 2), None);
    assert_eq!(map.insert("a", 3), Some(Value::from(1)));
    assert_eq!(
        map.insert(Value::tag(tag::BIGNUM, &[0u8, 5][..]), 4),
        Some(2.into())
    );
    assert_eq!(map.insert(5.0, 6), None);
    assert_eq!(map.insert(-0.0, 7), None);
    assert_eq!(map.insert(0.0, 8), Some(7.into()));
    assert_eq!(map.len(), 4);
    assert_eq!(map.get_integer(5), Some(&Value::from(4)));
    assert_eq!(map.get_value(&Value::from(5.0)), Some(&Value::from(6)));
    assert_eq!(
        map.iter().next(),
        Some((&Value::from("a"), &Value::from(3)))
    );
    assert_eq!(map.into_iter().count(), 4);
}

#[test]
fn encoder_takes_values() {
    let mut encoder = Encoder::new();
    encoder
        .array(2)
        .value(&decode("a1616101"))
        .begin_text()
        .value(&Value::from("x"))
        .end();
    assert_eq!(encoder.finish().unwrap(), hex("82a16161017f6178ff"));
}

#[test]
fn values_are_small() {
    assert!(size_of::<Value>() <= 32);
}

#[test]
fn many_entries_decode_in_n_log_n_time() {
    let map: Map = (0..100_000u32)
        .rev()
        .map(|n| (alloc::format!("a long prefix of the key {n}"), n))
        .collect();
    let value = Value::from(map);
    let data = value.to_deterministic(KeyOrder::Bytewise).unwrap();
    let options = DecodeOptions::new().deterministic(KeyOrder::Bytewise);
    let again = Value::decode_with(&data, options).unwrap();
    assert!(again.is_equivalent(&value));
    assert_ne!(again, value);
}

/// Maps as keys of maps, as deep as they can be, around a large leaf: the
/// work must not grow with a power of the depth.
#[test]
fn nested_keys_decode_in_linear_time() {
    let mut data = vec![0xA1; MAX_DEPTH];
    data.extend(Value::from("x".repeat(1 << 20)).to_cbor());
    data.extend([0; MAX_DEPTH]);
    let value = Value::decode(&data).unwrap();
    assert_eq!(value.to_cbor(), data);
}

#[test]
fn conversions() {
    let map: Map = [("a", Value::from(1.5f32)), ("b", b"\x01"[..].into())]
        .into_iter()
        .collect();
    let value: Value = map.into();
    assert_eq!(value.to_cbor(), hex("a2 6161 f93e00 6162 4101"));
    assert_eq!(Value::from(Integer::from(7)).as_u64(), Some(7));
    assert_eq!(Value::from(vec![1u8, 2]).as_bytes(), Some(&[1, 2][..]));
    let texts: Vec<Value> = vec![String::from("x").into(), true.into()];
    assert_eq!(Value::from(texts).to_cbor(), hex("826178f5"));
}

#[test]
fn single_precision_nans_keep_their_bits() {
    for bits in [0x7F80_0001, 0xFF80_0001, 0x7FC0_0001] {
        let data = Value::from(f32::from_bits(bits)).to_cbor();
        assert_eq!(data, [&[0xFA][..], &bits.to_be_bytes()].concat());
    }
}
