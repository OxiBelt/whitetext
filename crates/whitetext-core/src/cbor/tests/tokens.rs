use alloc::vec;
use alloc::vec::Vec;

use super::hex;
use super::rfc::{EXAMPLES, NOT_WELL_FORMED, TOO_SHORT};
use crate::cbor::{DecodeErrorKind, Decoder, Encoder, Integer, MAX_DEPTH, Simple, Token};

fn tokens(input: &[u8]) -> Vec<Token<'_>> {
    let mut decoder = Decoder::new(input);
    let mut out = Vec::new();
    while !decoder.remaining().is_empty() {
        out.push(decoder.token().unwrap());
    }
    out
}

fn skip(input: &[u8]) -> Result<usize, DecodeErrorKind> {
    let mut decoder = Decoder::new(input);
    let result = decoder.skip().map(<[u8]>::len).map_err(|e| e.kind());
    assert_eq!(decoder.position(), result.unwrap_or(0));
    result
}

#[test]
fn reads_every_token() {
    let int = |n: i64| Token::Integer(Integer::from(n));
    assert_eq!(
        tokens(&hex(
            "83 01 20 9f a1 40 60 bf ff 5f 41 07 ff 7f 61 61 ff ff"
        )),
        [
            Token::Array(Some(3)),
            int(1),
            int(-1),
            Token::Array(None),
            Token::Map(Some(1)),
            Token::Bytes(b""),
            Token::Text(""),
            Token::Map(None),
            Token::Break,
            Token::BytesStart,
            Token::Bytes(b"\x07"),
            Token::Break,
            Token::TextStart,
            Token::Text("a"),
            Token::Break,
            Token::Break,
        ]
    );
    assert_eq!(
        tokens(&hex("d9d9f7 f4 f5 f6 f7 e0 f3 f820 f8ff f93e00 fa3fc00000")),
        [
            Token::Tag(55799),
            Token::Bool(false),
            Token::Bool(true),
            Token::Null,
            Token::Undefined,
            Token::Simple(Simple::new(0).unwrap()),
            Token::Simple(Simple::new(19).unwrap()),
            Token::Simple(Simple::new(32).unwrap()),
            Token::Simple(Simple::new(255).unwrap()),
            Token::Float(1.5),
            Token::Float(1.5),
        ]
    );
    // Arguments longer than needed are well-formed (RFC 8949 §4.1).
    for long in ["17", "1817", "190017", "1a00000017", "1b0000000000000017"] {
        assert_eq!(tokens(&hex(long)), [int(23)]);
    }
}

#[test]
fn rfc_examples_are_well_formed() {
    for (notation, digits) in EXAMPLES {
        let data = hex(digits);
        assert_eq!(skip(&data), Ok(data.len()), "{notation}");
        // Every shorter prefix needs more data.
        for len in 0..data.len() {
            let want = Err(DecodeErrorKind::UnexpectedEnd);
            assert_eq!(skip(&data[..len]), want, "{notation}");
        }
    }
}

#[test]
fn rfc_counterexamples_are_not_well_formed() {
    for digits in TOO_SHORT {
        let data = hex(digits);
        let error = Decoder::new(&data).skip().unwrap_err();
        assert_eq!(error.kind(), DecodeErrorKind::UnexpectedEnd, "{digits}");
        assert_eq!(error.offset(), data.len());
    }
    for digits in NOT_WELL_FORMED {
        let error = skip(&hex(digits)).unwrap_err();
        assert_ne!(error, DecodeErrorKind::UnexpectedEnd, "{digits}");
    }
    for (digits, offset, kind) in [
        ("82 00 1c", 2, DecodeErrorKind::ReservedInformation),
        ("81 f8 1f", 1, DecodeErrorKind::InvalidSimple),
        ("5f 41 00 61 00 ff", 3, DecodeErrorKind::InvalidChunk),
        ("bf 00 ff", 2, DecodeErrorKind::UnexpectedBreak),
    ] {
        let error = Decoder::new(&hex(digits)).skip().unwrap_err();
        assert_eq!((error.offset(), error.kind()), (offset, kind));
    }
}

#[test]
fn skips_one_item_of_several() {
    let mut decoder = Decoder::new(b"\x82\x01\x02\x61a\xFF");
    assert_eq!(decoder.skip().unwrap(), b"\x82\x01\x02");
    assert_eq!(decoder.skip().unwrap(), b"\x61a");
    assert_eq!(decoder.remaining(), b"\xFF");
    let error = decoder.skip().unwrap_err();
    assert_eq!(error.offset(), 5);
    assert_eq!(decoder.position(), 5);
}

#[test]
fn checks_utf8_when_text_is_read() {
    let data = b"\x81\x62\xC3\x28";
    assert_eq!(skip(data), Ok(4));
    let mut decoder = Decoder::new(data);
    decoder.token().unwrap();
    let error = decoder.token().unwrap_err();
    assert_eq!(
        (error.offset(), error.kind()),
        (1, DecodeErrorKind::InvalidUtf8)
    );
    // RFC 8949 §3.2.3: a character cannot be split between chunks.
    let mut decoder = Decoder::new(b"\x7F\x61\xC3\x61\xBC\xFF");
    assert_eq!(decoder.token(), Ok(Token::TextStart));
    assert!(decoder.token().is_err());
}

#[test]
fn limits_nesting() {
    // Arrays, arrays and maps of indefinite length, tags, and map keys.
    for (open, close) in [("81", ""), ("9f", "ff"), ("c1", ""), ("a1", "00")] {
        let nested = |levels| {
            let mut data = hex(open).repeat(levels);
            data.push(0);
            data.extend(hex(close).repeat(levels));
            data
        };
        let ok = nested(MAX_DEPTH);
        assert_eq!(skip(&ok), Ok(ok.len()), "{open}");
        assert_eq!(skip(&nested(MAX_DEPTH + 1)), Err(DecodeErrorKind::TooDeep));
        assert_eq!(skip(&nested(1_000_000)), Err(DecodeErrorKind::TooDeep));
    }
    // An empty array inside the deepest level is one more.
    let mut data = vec![0x81; MAX_DEPTH];
    data.push(0x80);
    assert_eq!(skip(&data), Err(DecodeErrorKind::TooDeep));
}

/// What the decoder reads, the encoder writes: for the examples that use
/// preferred serialization, the same bytes.
#[test]
fn rfc_examples_encode_again() {
    for (notation, digits) in EXAMPLES {
        let data = hex(digits);
        let mut encoder = Encoder::new();
        for token in tokens(&data) {
            match token {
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
        // The table also has the longer forms of these three.
        if matches!(*notation, "Infinity" | "-Infinity" | "NaN") {
            assert_eq!(out.len(), 3);
        } else {
            assert_eq!(out, data, "{notation}");
        }
    }
}
