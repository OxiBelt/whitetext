//! `cbor` and `cbor_encoder`: `whitetext_core::cbor` (RFC 8949).
//!
//! `cbor` takes the input as CBOR data. The decoder agrees with
//! [`well_formed`], which follows the pseudocode of Appendix C, on whether
//! an item is well-formed, where it ends and whether data is missing.
//! What decodes encodes again to an equal value within a size bound;
//! validity agrees with [`has_duplicates`], which compares keys pair by
//! pair, and with [`numeric_tags`] on the content of tags 1 to 5;
//! deterministic encoding decodes as such, to an equivalent value; what
//! converts to JSON survives JSON text and CBOR; the tokens of an item make
//! the encoder write that item. The content of the other tags, the text
//! forms of byte strings in JSON and all but the control characters of the
//! diagnostic notation are left to the unit tests.
//!
//! `cbor_encoder` takes the input as a program of encoder calls. Output
//! that the encoder finishes is one well-formed item.

use whitetext_core::cbor::{
    DecodeErrorKind, DecodeOptions, Decoder, Encoder, KeyOrder, MAX_DEPTH, Simple, Token, Value,
    tag,
};
use whitetext_core::json;

use crate::input::Input;

/// Why [`well_formed`] refuses data.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    TooShort,
    TooDeep,
    Syntax,
}

/// The pseudocode of RFC 8949 Appendix C, with a depth limit: removes an
/// item from `data` and returns its major type, 99 for an item of
/// indefinite length or -1 for a "break". Clears `utf8` at a text string,
/// or a chunk of one, that is not UTF-8.
fn well_formed(
    data: &mut &[u8],
    breakable: bool,
    depth: usize,
    utf8: &mut bool,
) -> Result<i32, Refusal> {
    fn take<'a>(data: &mut &'a [u8], n: u64) -> Result<&'a [u8], Refusal> {
        if n > data.len() as u64 {
            return Err(Refusal::TooShort);
        }
        let (head, rest) = data.split_at(n as usize);
        *data = rest;
        Ok(head)
    }
    let ib = take(data, 1)?[0];
    let (mt, ai) = (ib >> 5, ib & 0x1f);
    let nests = (4..=6).contains(&mt) && depth == MAX_DEPTH;
    let val = match ai {
        24..=27 => {
            let bytes = take(data, 1 << (ai - 24))?;
            bytes.iter().fold(0, |n, b| n * 256 + u64::from(*b))
        }
        28..=30 => return Err(Refusal::Syntax),
        31 => {
            match mt {
                4 | 5 if nests => return Err(Refusal::TooDeep),
                2 | 3 => loop {
                    // A chunk of another kind is refused once its head is
                    // there, before its content is looked at.
                    match data.first() {
                        Some(0xff) => {}
                        Some(b) if b >> 5 != mt || b & 0x1f == 31 => {
                            let argument = match b & 0x1f {
                                ai @ 24..=27 => 1 << (ai - 24),
                                _ => 0,
                            };
                            take(data, 1 + argument)?;
                            return Err(Refusal::Syntax);
                        }
                        _ => {}
                    }
                    if well_formed(data, true, depth, utf8)? == -1 {
                        break;
                    }
                },
                4 => while well_formed(data, true, depth + 1, utf8)? != -1 {},
                5 => {
                    while well_formed(data, true, depth + 1, utf8)? != -1 {
                        well_formed(data, false, depth + 1, utf8)?;
                    }
                }
                7 if breakable => return Ok(-1),
                _ => return Err(Refusal::Syntax),
            }
            return Ok(99);
        }
        _ => ai.into(),
    };
    if nests {
        return Err(Refusal::TooDeep);
    }
    match mt {
        2 | 3 => {
            let string = take(data, val)?;
            *utf8 &= mt == 2 || std::str::from_utf8(string).is_ok();
        }
        4 => {
            for _ in 0..val {
                well_formed(data, false, depth + 1, utf8)?;
            }
        }
        5 => {
            for _ in 0..u128::from(val) * 2 {
                well_formed(data, false, depth + 1, utf8)?;
            }
        }
        6 => {
            well_formed(data, false, depth + 1, utf8)?;
        }
        7 if ai == 24 && val < 32 => return Err(Refusal::Syntax),
        _ => {}
    }
    Ok(mt.into())
}

/// The bytes of an integer or bignum without leading zeros, and its sign.
fn integer(value: &Value) -> Option<(bool, Vec<u8>)> {
    let (negative, bytes) = match value {
        Value::Integer(n) => {
            let n = i128::from(*n);
            let argument = if n < 0 { -1 - n } else { n };
            (n < 0, argument.to_be_bytes().to_vec())
        }
        Value::Tag(tag::BIGNUM, content) => (false, content.as_bytes()?.to_vec()),
        Value::Tag(tag::NEGATIVE_BIGNUM, content) => (true, content.as_bytes()?.to_vec()),
        _ => return None,
    };
    Some((
        negative,
        bytes.into_iter().skip_while(|b| *b == 0).collect(),
    ))
}

/// Equivalence of map keys (RFC 8949 §5.6.1), by comparison.
fn equivalent(a: &Value, b: &Value) -> bool {
    if let (Some(a), Some(b)) = (integer(a), integer(b)) {
        return a == b;
    }
    match (a, b) {
        (Value::Float(a), Value::Float(b)) => a == b || a.to_bits() == b.to_bits(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| equivalent(a, b))
        }
        (Value::Tag(m, a), Value::Tag(n, b)) => m == n && equivalent(a, b),
        (Value::Map(a), Value::Map(b)) => {
            // Each entry of `a` takes an entry of `b` of its own.
            let mut left: Vec<_> = b.iter().collect();
            a.len() == b.len()
                && a.iter().all(|(k, v)| {
                    let same = |e: &(&Value, &Value)| equivalent(k, e.0) && equivalent(v, e.1);
                    let found = left.iter().position(same);
                    found.map(|i| left.swap_remove(i)).is_some()
                })
        }
        _ => a == b,
    }
}

/// Whether a map in `value` has two equivalent keys.
fn has_duplicates(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(has_duplicates),
        // The bytes of a bignum hold no map.
        Value::Tag(_, content) => has_duplicates(content),
        Value::Map(map) => {
            let keys: Vec<_> = map.iter().map(|(k, _)| k).collect();
            map.iter()
                .any(|(k, v)| has_duplicates(k) || has_duplicates(v))
                || (1..keys.len()).any(|i| keys[..i].iter().any(|k| equivalent(k, keys[i])))
        }
        _ => false,
    }
}

/// Whether the tags 1 to 5 in `value` have the content of RFC 8949 §3.4,
/// or `None` if it has other tags, whose content this does not check.
fn numeric_tags(value: &Value) -> Option<bool> {
    let all = |mut results: Vec<Option<bool>>| {
        results.retain(|r| *r != Some(true));
        match results.as_slice() {
            [] => Some(true),
            results if results.contains(&None) => None,
            _ => Some(false),
        }
    };
    match value {
        Value::Array(items) => all(items.iter().map(numeric_tags).collect()),
        Value::Map(map) => all(map
            .iter()
            .flat_map(|(k, v)| [numeric_tags(k), numeric_tags(v)])
            .collect()),
        Value::Tag(1, content) => match **content {
            Value::Integer(_) | Value::Float(_) => Some(true),
            _ => all(vec![Some(false), numeric_tags(content)]),
        },
        Value::Tag(2 | 3, content) => match **content {
            Value::Bytes(_) => Some(true),
            _ => all(vec![Some(false), numeric_tags(content)]),
        },
        Value::Tag(4 | 5, content) => {
            let right = matches!(
                content.as_array(),
                Some([Value::Integer(_), mantissa]) if integer(mantissa).is_some()
            );
            all(vec![Some(right), numeric_tags(content)])
        }
        Value::Tag(..) => None,
        _ => Some(true),
    }
}

/// The most entries in one map for the quadratic oracle.
fn widest_map(value: &Value) -> usize {
    match value {
        Value::Array(items) => items.iter().map(widest_map).max().unwrap_or(0),
        Value::Tag(_, content) => widest_map(content),
        Value::Map(map) => map
            .iter()
            .map(|(k, v)| widest_map(k).max(widest_map(v)))
            .fold(map.len(), usize::max),
        _ => 0,
    }
}

/// The `cbor` fuzz target.
pub fn cbor(data: &[u8]) {
    let mut rest = data;
    let mut utf8 = true;
    let expected = well_formed(&mut rest, false, 0, &mut utf8);
    let len = data.len() - rest.len();
    let mut decoder = Decoder::new(data);
    let skipped = decoder.skip();
    let unchecked = DecodeOptions::new()
        .allow_duplicate_keys(true)
        .check_tags(false);
    let value = Decoder::new(data).value(unchecked);
    match (&expected, skipped) {
        (Ok(_), Ok(item)) => {
            assert_eq!(item, &data[..len]);
            assert_eq!(decoder.position(), len);
        }
        (Err(refusal), Err(e)) => {
            assert_eq!(decoder.position(), 0);
            let kind = match e.kind() {
                DecodeErrorKind::UnexpectedEnd => Refusal::TooShort,
                DecodeErrorKind::TooDeep => Refusal::TooDeep,
                _ => Refusal::Syntax,
            };
            assert_eq!(&kind, refusal);
            // Text that is not UTF-8 comes before the error.
            let value = value.unwrap_err();
            if utf8 {
                assert_eq!(value, e);
            } else {
                assert_eq!(value.kind(), DecodeErrorKind::InvalidUtf8);
            }
            return;
        }
        (expected, skipped) => panic!("{expected:?} {skipped:?}"),
    }
    let value = match value {
        Ok(value) => value,
        Err(e) => {
            assert_eq!(e.kind(), DecodeErrorKind::InvalidUtf8);
            assert!(!utf8);
            return;
        }
    };
    assert!(utf8);
    let whole = Value::decode_with(data, unchecked).map_err(|e| (e.kind(), e.offset()));
    if rest.is_empty() {
        assert_eq!(whole.as_ref(), Ok(&value));
    } else {
        assert_eq!(whole, Err((DecodeErrorKind::TrailingData, len)));
    }
    let item = &data[..len];
    round_trip(item, &value);
    validity(item, &value);
    replay(item, &value);
    to_json(&value);
}

/// How much longer than an item its encoding with definite lengths can be:
/// an array or map of 256 items or more has a longer head than one of
/// indefinite length with its "break".
fn definite_lengths(item: &[u8]) -> usize {
    item.len() / 256
}

fn round_trip(item: &[u8], value: &Value) {
    let unchecked = DecodeOptions::new()
        .allow_duplicate_keys(true)
        .check_tags(false);
    let out = value.to_cbor();
    assert!(out.len() <= item.len() + definite_lengths(item));
    let again = Value::decode_with(&out, unchecked).unwrap();
    assert_eq!(&again, value);
    assert_eq!(again.to_cbor(), out);
    let notation = value.to_string();
    assert!(!notation.chars().any(char::is_control));
}

fn validity(item: &[u8], value: &Value) {
    let valid = value.validate();
    let decoded = Value::decode(item);
    assert_eq!(decoded.is_ok(), valid.is_ok());
    assert!(value.is_equivalent(value));
    if widest_map(value) <= 64 {
        let keys_only = DecodeOptions::new().check_tags(false);
        let refused = Value::decode_with(item, keys_only).is_err();
        assert_eq!(refused, has_duplicates(value));
    }
    if let Some(right) = numeric_tags(value) {
        let tags_only = DecodeOptions::new().allow_duplicate_keys(true);
        assert_eq!(Value::decode_with(item, tags_only).is_ok(), right);
    }
    for order in [KeyOrder::Bytewise, KeyOrder::LengthFirst] {
        let options = DecodeOptions::new().deterministic(order);
        let Ok(out) = value.to_deterministic(order) else {
            assert!(valid.is_err());
            assert!(Value::decode_with(item, options).is_err());
            continue;
        };
        assert!(valid.is_ok());
        // A bignum of five bytes takes seven, as an integer nine.
        assert!(out.len() <= item.len() + item.len() * 2 / 7 + definite_lengths(item));
        let again = Value::decode_with(&out, options).unwrap();
        assert!(again.is_equivalent(value) && equivalent(&again, value));
        assert_eq!(Value::decode_with(item, options).is_ok(), out == item);
        sorted(&again, order);
    }
}

/// Checks the order of the keys (RFC 8949 §4.2.1, §4.2.3).
fn sorted(value: &Value, order: KeyOrder) {
    match value {
        Value::Array(items) => items.iter().for_each(|v| sorted(v, order)),
        Value::Tag(_, content) => sorted(content, order),
        Value::Map(map) => {
            let keys: Vec<_> = map.iter().map(|(k, _)| k.to_cbor()).collect();
            assert!(keys.is_sorted_by(|a, b| match order {
                KeyOrder::Bytewise => a < b,
                KeyOrder::LengthFirst => (a.len(), a) < (b.len(), b),
            }));
            for (k, v) in map.iter() {
                sorted(k, order);
                sorted(v, order);
            }
        }
        _ => {}
    }
}

/// Writes the tokens of an item again.
fn replay(item: &[u8], value: &Value) {
    let mut decoder = Decoder::new(item);
    let mut encoder = Encoder::new();
    while !decoder.remaining().is_empty() {
        match decoder.token().unwrap() {
            Token::Integer(n) => encoder.integer(n),
            Token::Bytes(b) => encoder.bytes(b),
            Token::Text(t) => encoder.text(t),
            Token::BytesStart => encoder.begin_bytes(),
            Token::TextStart => encoder.begin_text(),
            Token::Array(Some(len)) => encoder.array(len),
            Token::Array(None) => encoder.begin_array(),
            Token::Map(Some(len)) => encoder.map(len),
            Token::Map(None) => encoder.begin_map(),
            Token::Tag(n) => encoder.tag(n),
            Token::Bool(b) => encoder.bool(b),
            Token::Null => encoder.null(),
            Token::Undefined => encoder.undefined(),
            Token::Simple(s) => encoder.simple(s),
            Token::Float(n) => encoder.float(n),
            Token::Break => encoder.end(),
        };
    }
    let out = encoder.finish().unwrap();
    assert!(out.len() <= item.len());
    let unchecked = DecodeOptions::new()
        .allow_duplicate_keys(true)
        .check_tags(false);
    assert_eq!(&Value::decode_with(&out, unchecked).unwrap(), value);
}

fn to_json(value: &Value) {
    let Ok(json) = value.to_json() else {
        return;
    };
    let options = json::ParseOptions::new().allow_noncharacters(true);
    let parsed = json::Value::parse_with(json.to_json().as_bytes(), options).unwrap();
    assert_eq!(parsed, json);
    // Integers beyond 64 bits do not occur, so CBOR has every value; a
    // number like 1e300 comes back as the same floating-point number.
    assert_eq!(Value::from_json(&json).to_json(), Ok(json));
}

/// The `cbor_encoder` fuzz target.
pub fn cbor_encoder(data: &[u8]) {
    let mut input = Input::new(data);
    let mut encoder = Encoder::new();
    let mut calls = 0;
    while !input.is_empty() {
        calls += 1;
        match input.choose(18) {
            0 => encoder.integer(i64::from(input.byte()) - 128),
            1 => encoder.bytes(input.short_field()),
            2 => encoder.text(&String::from_utf8_lossy(input.short_field())),
            3 => encoder.bool(input.bool()),
            4 => encoder.null(),
            5 => encoder.undefined(),
            6 => match Simple::new(input.byte()) {
                Some(simple) => encoder.simple(simple),
                None => &mut encoder,
            },
            7 => encoder.float(f64::from(input.byte()) / 7.0),
            8 => encoder.array(input.byte().into()),
            9 => encoder.map(input.byte().into()),
            10 => encoder.map(u64::MAX - u64::from(input.byte())),
            11 => encoder.tag(input.byte().into()),
            12 => encoder.begin_bytes(),
            13 => encoder.begin_text(),
            14 => encoder.begin_array(),
            15 => encoder.begin_map(),
            16 => encoder.value(&Value::from(vec![Value::Null, Value::from("a")])),
            _ => encoder.end(),
        };
    }
    if let Ok(out) = encoder.finish() {
        assert!(calls > 0);
        let mut rest = &out[..];
        match well_formed(&mut rest, false, 0, &mut true) {
            Ok(_) => assert!(rest.is_empty()),
            // The encoder has no depth limit.
            Err(refusal) => assert_eq!(refusal, Refusal::TooDeep),
        }
    }
}
