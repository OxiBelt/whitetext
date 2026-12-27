use super::hex;
use crate::cbor::{EncodeError, Encoder, Simple};

#[test]
fn arguments_take_the_shortest_form() {
    for (n, digits) in [
        (0u64, "00"),
        (23, "17"),
        (24, "1818"),
        (255, "18ff"),
        (256, "190100"),
        (65_535, "19ffff"),
        (65_536, "1a00010000"),
        (4_294_967_295, "1affffffff"),
        (4_294_967_296, "1b0000000100000000"),
        (u64::MAX, "1bffffffffffffffff"),
    ] {
        let mut encoder = Encoder::new();
        encoder.integer(n);
        assert_eq!(encoder.finish().unwrap(), hex(digits));
        let mut encoder = Encoder::new();
        encoder.tag(n).null();
        let mut want = hex(digits);
        want[0] |= 6 << 5;
        want.push(0xF6);
        assert_eq!(encoder.finish().unwrap(), want);
    }
    let mut encoder = Encoder::new();
    encoder.bytes(&[7; 300]);
    let out = encoder.finish().unwrap();
    assert_eq!((&out[..3], out.len()), (&hex("59012c")[..], 303));
}

#[test]
fn tracks_the_structure() {
    let mut encoder = Encoder::new();
    encoder
        .begin_map()
        .array(0)
        .map(1)
        .tag(1)
        .integer(-1)
        .begin_text()
        .text("a")
        .text("")
        .end()
        .simple(Simple::new(32).unwrap())
        .begin_bytes()
        .end()
        .end();
    let want = hex("bf 80 a1 c1 20 7f 61 61 60 ff f8 20 5f ff ff");
    assert_eq!(encoder.finish().unwrap(), want);
}

#[test]
fn refuses_what_is_not_one_item() {
    let check = |calls: fn(&mut Encoder), want| {
        let mut encoder = Encoder::new();
        calls(&mut encoder);
        assert_eq!(encoder.finish(), Err(want));
    };
    use EncodeError::{Incomplete, InvalidChunk, TooLong, TrailingItem, UnexpectedEnd};
    check(|_| {}, Incomplete);
    check(|e| _ = e.array(1), Incomplete);
    check(|e| _ = e.map(1).null(), Incomplete);
    check(|e| _ = e.tag(1), Incomplete);
    check(|e| _ = e.begin_array().null(), Incomplete);
    check(|e| _ = e.null().null(), TrailingItem);
    check(|e| _ = e.array(0).null(), TrailingItem);
    check(|e| _ = e.begin_array().end().null(), TrailingItem);
    check(|e| _ = e.begin_bytes().text("a").end(), InvalidChunk);
    check(
        |e| _ = e.begin_text().begin_text().end().end(),
        InvalidChunk,
    );
    check(|e| _ = e.begin_text().tag(1).text("a").end(), InvalidChunk);
    check(|e| _ = e.end(), UnexpectedEnd);
    check(|e| _ = e.array(1).end(), UnexpectedEnd);
    check(|e| _ = e.begin_map().null().end(), UnexpectedEnd);
    check(|e| _ = e.begin_array().tag(1).end(), UnexpectedEnd);
    check(|e| _ = e.map(u64::MAX), TooLong);
    // The first error counts.
    check(|e| _ = e.end().null().null(), UnexpectedEnd);
}
