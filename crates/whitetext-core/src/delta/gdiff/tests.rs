#![allow(clippy::unwrap_used)]

use alloc::vec;
use alloc::vec::Vec;

use super::super::ApplyError::{Invalid, TooLarge, Unsupported};
use super::*;

const LIMIT: usize = 1 << 24;

fn delta(commands: &[&[u8]]) -> Vec<u8> {
    [&MAGIC[..], &commands.concat()].concat()
}

#[test]
fn applies_every_command() {
    let base = b"ABCDEFG";
    let long = vec![b'l'; 300];
    let commands: [&[u8]; 13] = [
        &[249, 0, 0, 2],
        b"\x02XY",
        &[250, 0, 2, 0, 2],
        &[251, 0, 1, 0, 0, 0, 4],
        &[252, 0, 0, 0, 3, 1],
        &[253, 0, 0, 0, 4, 0, 1],
        &[254, 0, 0, 0, 5, 0, 0, 0, 1],
        &[255, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 1],
        &[247, 1, 44],
        &long,
        &[248, 0, 0, 0, 1],
        b"!",
        &[0],
    ];
    let expected = [b"ABXYCDBCDEDEFG".as_slice(), &long, b"!"].concat();
    let delta = delta(&commands);
    assert_eq!(apply(base, &delta, expected.len()).unwrap(), expected);
    assert_eq!(apply(base, &delta, expected.len() - 1), Err(TooLarge));
    for length in 0..delta.len() {
        assert_eq!(apply(base, &delta[..length], LIMIT), Err(Invalid));
    }
}

#[test]
fn refuses_what_is_not_valid() {
    let cases: [(&str, &[u8]); 6] = [
        ("copy beyond the base", &[249, 0, 1, 4, 0]),
        ("copy after the base", &[249, 0, 5, 0, 0]),
        ("negative length", &[251, 0, 0, 0xff, 0xff, 0xff, 0xff, 0]),
        ("negative position", &[252, 0x80, 0, 0, 0, 0, 0]),
        ("negative data length", &[248, 0x80, 0, 0, 0, 0]),
        ("something after the end", &[0, 0]),
    ];
    for (what, commands) in cases {
        let delta = delta(&[commands]);
        assert_eq!(apply(b"base", &delta, LIMIT), Err(Invalid), "{what}");
    }
    assert_eq!(
        apply(b"", &[0xd1, 0xff, 0xd1, 0xff, 5, 0], LIMIT),
        Err(Unsupported)
    );
    assert_eq!(
        apply(b"", &[0xd1, 0xff, 0xd1, 0xfe, 4, 0], LIMIT),
        Err(Invalid)
    );
}

#[test]
fn chooses_the_shortest_commands() {
    let command = |position, length| {
        let mut out = Vec::new();
        write_copy(position, length, &mut out);
        (out[0], out.len())
    };
    assert_eq!(command(0xffff, 0xff), (249, 4));
    assert_eq!(command(0xffff, 0x100), (250, 5));
    assert_eq!(command(0, 0x1_0000), (251, 7));
    assert_eq!(command(0x1_0000, 0xff), (252, 6));
    assert_eq!(command(0x7fff_ffff, 0xffff), (253, 7));
    assert_eq!(command(0x7fff_ffff, 0x1_0000), (254, 9));
    assert_eq!(command(0x8000_0000, 1), (255, 13));
    // One more than a length can be takes two copies.
    assert_eq!(command(0, 0x8000_0000), (251, 7 + 6));
    for (length, header) in [(1, 1), (246, 1), (247, 3), (65_535, 3), (65_536, 5)] {
        let mut out = Vec::new();
        write_data(&vec![0; length], &mut out);
        assert_eq!(out.len(), header + length);
    }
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
    for (base, target) in [("", ""), ("", "new"), ("old", ""), ("same", "same")] {
        let delta = encode(base.as_bytes(), target.as_bytes());
        let applied = apply(base.as_bytes(), &delta, LIMIT);
        assert_eq!(applied.unwrap(), target.as_bytes());
    }
}
