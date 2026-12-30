#![allow(clippy::unwrap_used)]

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::super::ApplyError::{Invalid, TooLarge, Unsupported};
use super::encode::write_integer;
use super::table::{ADD, COPY, DEFAULT, NOOP, RUN, TABLE_LENGTH, Table};
use super::*;

const LIMIT: usize = 1 << 24;

/// The base and target of the example of RFC 3284 §3.
const SOURCE: &[u8] = b"abcdefghijklmnop";
const TARGET: &[u8] = b"abcdwxyzefghefghefghefghzzzz";

fn integer(value: usize) -> Vec<u8> {
    let mut out = Vec::new();
    write_integer(value, &mut out);
    out
}

/// A window with the indicator `indicator`, a segment and three sections.
fn window(
    indicator: u8,
    segment: Option<(usize, usize)>,
    length: usize,
    sections: [&[u8]; 3],
) -> Vec<u8> {
    let mut out = vec![indicator];
    if let Some((length, position)) = segment {
        out.extend(integer(length));
        out.extend(integer(position));
    }
    out.extend(encoding(length, sections));
    out
}

/// The delta encoding of a window (§4.3).
fn encoding(length: usize, sections: [&[u8]; 3]) -> Vec<u8> {
    let mut encoding = integer(length);
    encoding.push(0);
    for section in sections {
        encoding.extend(integer(section.len()));
    }
    encoding.extend(sections.concat());
    [integer(encoding.len()), encoding].concat()
}

fn delta(windows: &[Vec<u8>]) -> Vec<u8> {
    [&MAGIC[..], &[0], &windows.concat()].concat()
}

#[test]
fn integers_are_those_of_section_2() {
    assert_eq!(integer(123_456_789), [0xba, 0xef, 0x9a, 0x15]);
    assert_eq!(integer(0), [0]);
    assert_eq!(integer(127), [127]);
    assert_eq!(integer(128), [0x81, 0]);
}

#[test]
fn the_default_table_is_that_of_section_5_6() {
    let code = |index: usize| {
        let [a, b] = DEFAULT.codes[index];
        [(a.kind, a.size, a.mode), (b.kind, b.size, b.mode)]
    };
    let none = (NOOP, 0, 0);
    assert_eq!(code(0), [(RUN, 0, 0), none]);
    assert_eq!(code(1), [(ADD, 0, 0), none]);
    assert_eq!(code(18), [(ADD, 17, 0), none]);
    for mode in 0..9 {
        let first = 19 + 16 * usize::from(mode);
        assert_eq!(code(first), [(COPY, 0, mode), none]);
        assert_eq!(code(first + 1), [(COPY, 4, mode), none]);
        assert_eq!(code(first + 15), [(COPY, 18, mode), none]);
        assert_eq!(
            code(247 + usize::from(mode)),
            [(COPY, 4, mode), (ADD, 1, 0)]
        );
    }
    for mode in 0..6 {
        let first = 163 + 12 * usize::from(mode);
        assert_eq!(code(first), [(ADD, 1, 0), (COPY, 4, mode)]);
        assert_eq!(code(first + 1), [(ADD, 1, 0), (COPY, 5, mode)]);
        assert_eq!(code(first + 11), [(ADD, 4, 0), (COPY, 6, mode)]);
    }
    for mode in 6..9 {
        let first = 235 + 4 * usize::from(mode - 6);
        assert_eq!(code(first), [(ADD, 1, 0), (COPY, 4, mode)]);
        assert_eq!(code(first + 3), [(ADD, 4, 0), (COPY, 4, mode)]);
    }
}

#[test]
fn applies_the_example_of_section_3() {
    let codes = [
        20, // COPY 4, address by itself
        5,  // ADD 4
        20, // COPY 4
        28, // COPY 12
        0, 4, // RUN 4
    ];
    let delta = delta(&[window(
        VCD_SOURCE,
        Some((SOURCE.len(), 0)),
        TARGET.len(),
        [b"wxyzz", &codes, &[0, 4, 24]],
    )]);
    assert_eq!(apply(SOURCE, &delta, TARGET.len()).unwrap(), TARGET);
    assert_eq!(apply(SOURCE, &delta, TARGET.len() - 1), Err(TooLarge));
    // Not for a shorter base, nor cut short.
    assert_eq!(apply(&SOURCE[1..], &delta, LIMIT), Err(Invalid));
    for length in 0..delta.len() {
        let cut = apply(SOURCE, &delta[..length], LIMIT);
        if length == 5 {
            // The header alone is the delta of nothing.
            assert_eq!(cut.unwrap(), b"");
        } else {
            assert_eq!(cut, Err(Invalid), "{length}");
        }
    }
}

/// Made with xdelta3 3.0.11 (`xdelta3 -e -A -n -S none -s old new`).
#[test]
fn applies_a_delta_of_xdelta3() {
    let base = "The quick brown fox jumps over the lazy dog.\n".repeat(4);
    let target = base.replacen("quick", "slow", 1) + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let delta = [
        0xd6, 0xc3, 0xc4, 0x00, 0x00, 0x01, 0x81, 0x34, 0x00, 0x14, 0x81, 0x53, 0x00, 0x05, 0x07,
        0x02, 0x73, 0x6c, 0x6f, 0x77, 0x61, 0x14, 0x05, 0x13, 0x81, 0x2b, 0x00, 0x20, 0x00, 0x09,
    ];
    assert_eq!(
        apply(base.as_bytes(), &delta, LIMIT).unwrap(),
        target.as_bytes()
    );
}

#[test]
fn applies_every_address_mode() {
    // The segment is the base, 16 bytes; each copy has four.
    let near = |slot: u8| 19 + 16 * (2 + slot) + 1;
    let same = |slot: u8| 19 + 16 * (6 + slot) + 1;
    let codes = [
        20,
        36,      // by itself: 8; from here (20): 20 - 19 = 1
        near(0), // 8 + 2 = 10
        near(1), // 1 + 3 = 4
        same(0), // the slot 10
        near(3), // 4 + 0
        near(0), // the oldest one now holds the address 10
    ];
    let addresses = [8, 19, 2, 3, 10, 0, 1];
    let delta = delta(&[window(
        VCD_SOURCE,
        Some((16, 0)),
        28,
        [b"", &codes, &addresses],
    )]);
    assert_eq!(
        apply(SOURCE, &delta, LIMIT).unwrap(),
        b"ijklbcdeklmnefghklmnefghlmno"
    );
}

#[test]
fn copies_from_the_target() {
    let delta = delta(&[
        window(0, None, 6, [b"abcdef", &[7], b""]),
        // "cdef" is the segment; the second copy overlaps itself.
        window(VCD_TARGET, Some((4, 2)), 12, [b"", &[20, 24], &[0, 6]]),
    ]);
    assert_eq!(apply(b"", &delta, LIMIT).unwrap(), b"abcdefcdefefefefef");
}

#[test]
fn refuses_what_is_not_valid() {
    let source = |length, sections| {
        let segment = Some((SOURCE.len(), 0));
        delta(&[window(VCD_SOURCE, segment, length, sections)])
    };
    let cases: [(&str, Vec<u8>); 13] = [
        (
            "copy across the end of the segment",
            source(4, [b"", &[20], &[14]]),
        ),
        ("copy from here", source(4, [b"", &[20], &[16]])),
        ("copy before the segment", source(4, [b"", &[36], &[17]])),
        ("longer than the window", source(3, [b"", &[20], &[0]])),
        ("shorter than the window", source(5, [b"", &[20], &[0]])),
        ("data that is not used", source(4, [b"x", &[20], &[0]])),
        (
            "addresses that are not used",
            source(4, [b"", &[20], &[0, 0]]),
        ),
        ("missing data", source(2, [b"x", &[3], b""])),
        ("missing address", source(4, [b"", &[20], b""])),
        (
            "integer overflow",
            source(
                4,
                [
                    b"",
                    &[20],
                    &[
                        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
                    ],
                ],
            ),
        ),
        (
            "segment beyond the base",
            delta(&[window(VCD_SOURCE, Some((16, 1)), 4, [b"", &[20], &[0]])]),
        ),
        (
            "segment beyond the target",
            delta(&[window(VCD_TARGET, Some((1, 0)), 4, [b"", &[20], &[0]])]),
        ),
        (
            "both segments",
            delta(&[window(3, Some((1, 0)), 4, [b"abcd", &[5], b""])]),
        ),
    ];
    for (what, delta) in cases {
        assert_eq!(apply(SOURCE, &delta, LIMIT), Err(Invalid), "{what}");
    }
    let good = source(4, [b"", &[20], &[0]]);
    for (at, value) in [(3, b'S'), (4, 4), (5, 5), (5, 0x80), (10, 1)] {
        let mut delta = good.clone();
        delta[at] = value;
        assert_eq!(apply(SOURCE, &delta, LIMIT), Err(Unsupported), "{at}");
    }
    let mut other = good;
    other[0] = b'V';
    assert_eq!(apply(SOURCE, &other, LIMIT), Err(Invalid));
}

#[test]
fn a_named_compressor_that_is_not_used_is_fine() {
    let mut delta = Vec::from(MAGIC);
    delta.extend([VCD_DECOMPRESS, 2]);
    delta.extend(window(0, None, 2, [b"hi", &[3], b""]));
    assert_eq!(apply(b"", &delta, LIMIT).unwrap(), b"hi");
}

/// A delta whose code table is `table`, with one window.
fn with_table(near: u8, same: u8, table: &[u8], window: &[u8]) -> Vec<u8> {
    let size = integer(table.len());
    let table = encoding(table.len(), [table, &[&[1], &size[..]].concat(), b""]);
    let mut delta = Vec::from(MAGIC);
    delta.push(VCD_CODETABLE);
    delta.extend(integer(2 + table.len()));
    delta.extend([near, same]);
    delta.extend(table);
    delta.extend_from_slice(window);
    delta
}

#[test]
fn application_defined_code_tables() {
    let mut table = DEFAULT.to_bytes();
    assert_eq!(table.len(), TABLE_LENGTH);
    // The code 7 becomes RUN 200 and COPY 5 in the only same mode, which is
    // 3 with one near slot.
    for (field, value) in [RUN, COPY, 200, 5, 0, 3].into_iter().enumerate() {
        table[field * 256 + 7] = value;
    }
    // The modes that these caches do not have go.
    for index in 0..256 {
        for field in [4, 5] {
            let mode = &mut table[field * 256 + index];
            *mode = (*mode).min(3);
        }
    }
    let sections: [&[u8]; 3] = [b"!", &[20, 7], &[3, 3]];
    let last = window(VCD_SOURCE, Some((16, 0)), 209, sections);
    let delta = with_table(1, 1, &table, &last);
    let expected = String::from("defg") + &"!".repeat(200) + "defgh";
    assert_eq!(apply(SOURCE, &delta, LIMIT).unwrap(), expected.as_bytes());
    // Without a near cache, the mode 3 is one too many.
    let delta = with_table(0, 1, &table, &last);
    assert_eq!(apply(SOURCE, &delta, LIMIT), Err(Invalid));
    // An unknown instruction, and a table that is too short.
    let mut wrong = table.clone();
    wrong[0] = 4;
    let delta = with_table(1, 1, &wrong, &last);
    assert_eq!(apply(SOURCE, &delta, LIMIT), Err(Invalid));
    let delta = with_table(1, 1, &table[1..], &last);
    assert_eq!(apply(SOURCE, &delta, LIMIT), Err(Invalid));
}

#[test]
fn tables_survive_their_string() {
    let table = Table::from_bytes(4, 3, &DEFAULT.to_bytes()).unwrap();
    assert!(table.codes == DEFAULT.codes);
}

#[test]
fn encodes_edits_in_few_bytes() {
    let base: Vec<u8> = (0..20_000u32)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_be_bytes())
        .collect();
    let mut target = base.clone();
    target.splice(30_000..30_010, *b"something else");
    target.drain(50_000..50_100);
    let delta = encode(&base, &target);
    assert!(delta.len() < 60, "{}", delta.len());
    assert_eq!(apply(&base, &delta, LIMIT).unwrap(), target);
    // Nothing in common, and nothing repeated: little overhead.
    let delta = encode(b"unrelated", &target);
    assert!(delta.len() < target.len() + 40);
    assert_eq!(apply(b"unrelated", &delta, LIMIT).unwrap(), target);
}

#[test]
fn encodes_repetition_and_several_windows() {
    let target = vec![b'z'; (2 << 20) + 5];
    let delta = encode(b"", &target);
    assert!(delta.len() < 80, "{}", delta.len());
    assert_eq!(apply(b"", &delta, LIMIT).unwrap(), target);
    let base: Vec<u8> = target.iter().copied().chain(*b"the end").collect();
    let delta = encode(&base, &target);
    assert_eq!(apply(&base, &delta, LIMIT).unwrap(), target);
}

#[test]
fn encodes_nothing_as_an_empty_window() {
    let empty = window(VCD_SOURCE, Some((4, 0)), 0, [b"", b"", b""]);
    assert_eq!(encode(b"base", b""), delta(&[empty]));
    let empty = window(0, None, 0, [b"", b"", b""]);
    assert_eq!(encode(b"", b""), delta(&[empty]));
    assert_eq!(apply(b"", &encode(b"", b""), 0).unwrap(), b"");
    assert_eq!(apply(b"", &delta(&[]), 0).unwrap(), b"");
}

#[test]
fn sizes_near_the_end_of_the_address_space() {
    let huge = |code: u8, size: usize, data: &[u8], addresses: &[u8]| {
        let codes = [&[code], &integer(size)[..]].concat();
        let segment = Some((SOURCE.len(), 0));
        delta(&[window(VCD_SOURCE, segment, size, [data, &codes, addresses])])
    };
    for size in [usize::MAX, usize::MAX / 2 + 1, usize::MAX / 2] {
        // From the segment, whose end it passes.
        let long = huge(19, size, b"", &[1]);
        assert_eq!(apply(SOURCE, &long, usize::MAX), Err(Invalid));
        // One byte over and over.
        let long = huge(0, size, b"x", b"");
        assert_eq!(apply(SOURCE, &long, usize::MAX), Err(TooLarge));
        // The same as a copy.
        let codes = [&[2, 35], &integer(size - 1)[..]].concat();
        let long = delta(&[window(0, None, size, [b"x", &codes, &[1]])]);
        assert_eq!(apply(SOURCE, &long, usize::MAX), Err(TooLarge));
    }
}
