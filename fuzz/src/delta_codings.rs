//! `delta_vcdiff`: the delta coding of `whitetext_core::delta::vcdiff` (RFC
//! 3284).

use whitetext_core::delta::{ApplyError, DeltaCoding};

use crate::input::{Input, put_field};

/// The most bytes that a delta may make.
const LIMIT: usize = 1 << 16;

/// Applies `delta` within [`LIMIT`], and checks that the limit is exact.
fn apply(coding: DeltaCoding, base: &[u8], delta: &[u8]) -> Result<Vec<u8>, ApplyError> {
    let applied = coding.apply(base, delta, LIMIT)?;
    assert!(applied.len() <= LIMIT);
    let exact = coding.apply(base, delta, applied.len());
    assert_eq!(exact.as_ref(), Ok(&applied));
    if let Some(less) = applied.len().checked_sub(1) {
        let short = coding.apply(base, delta, less);
        assert_eq!(short, Err(ApplyError::TooLarge));
    }
    Ok(applied)
}

/// Encodes `target`, and checks that the delta gives it back and is hardly
/// longer.
fn encode(coding: DeltaCoding, base: &[u8], target: &[u8]) {
    let delta = coding.encode(base, target).expect("any content");
    let applied = coding.apply(base, &delta, target.len());
    assert_eq!(applied.as_deref(), Ok(target));
    assert!(delta.len() <= target.len() + 64);
}

/// What `delta` makes of `base`, step by step as RFC 3284 describes it: the
/// segment and the window are one string, and copies go byte by byte.
/// `None` for a delta with a code table of its own. `delta` has to be valid.
fn undo_vcdiff(base: &[u8], delta: &[u8]) -> Option<Vec<u8>> {
    fn integer(input: &mut Input<'_>) -> usize {
        let mut value = 0;
        loop {
            let byte = input.byte();
            value = value * 128 + usize::from(byte % 128);
            if byte < 128 {
                return value;
            }
        }
    }
    let mut input = Input::new(delta);
    input.bytes(4);
    match input.byte() {
        0 => {}
        1 => drop(input.byte()),
        _ => return None,
    }
    // The table of §5.6, line by line: (type, size, mode) of two.
    let sizes = |sizes: std::ops::RangeInclusive<usize>| std::iter::once(0).chain(sizes);
    let mut codes = vec![[('R', 0, 0), ('N', 0, 0)]];
    codes.extend(sizes(1..=17).map(|size| [('A', size, 0), ('N', 0, 0)]));
    for mode in 0..9 {
        codes.extend(sizes(4..=18).map(|size| [('C', size, mode), ('N', 0, 0)]));
    }
    for mode in 0..9 {
        for add in 1..=4 {
            for copy in 4..=if mode < 6 { 6 } else { 4 } {
                codes.push([('A', add, 0), ('C', copy, mode)]);
            }
        }
    }
    codes.extend((0..9).map(|mode| [('C', 4, mode), ('A', 1, 0)]));
    let mut out = Vec::new();
    while !input.is_empty() {
        let from = match input.byte() {
            0 => None,
            1 => Some(base),
            _ => Some(&out[..]),
        };
        let mut all = from.map_or_else(Vec::new, |from| {
            let (length, position) = (integer(&mut input), integer(&mut input));
            from[position..position + length].to_vec()
        });
        let segment = all.len();
        integer(&mut input);
        integer(&mut input);
        input.byte();
        let lengths = [(); 3].map(|()| integer(&mut input));
        let [mut data, mut inst, mut addr] = lengths.map(|n| Input::new(input.bytes(n)));
        let (mut near, mut next, mut same) = ([0; 4], 0, [0; 768]);
        while !inst.is_empty() {
            for (kind, size, mode) in codes[usize::from(inst.byte())] {
                if kind == 'N' {
                    continue;
                }
                let size = if size == 0 { integer(&mut inst) } else { size };
                match kind {
                    'A' => all.extend_from_slice(data.bytes(size)),
                    'R' => all.extend(vec![data.byte(); size]),
                    _ => {
                        let address = match mode {
                            0 => integer(&mut addr),
                            1 => all.len() - integer(&mut addr),
                            2..=5 => near[mode - 2] + integer(&mut addr),
                            _ => same[(mode - 6) * 256 + usize::from(addr.byte())],
                        };
                        near[next] = address;
                        next = (next + 1) % 4;
                        same[address % 768] = address;
                        for at in address..address + size {
                            all.push(all[at]);
                        }
                    }
                }
            }
        }
        out.extend_from_slice(&all[segment..]);
    }
    Some(out)
}

/// The `delta_vcdiff` fuzz target: whether to encode, a base, then a delta
/// or a target.
pub fn delta_vcdiff(data: &[u8]) {
    let mut input = Input::new(data);
    let is_target = input.bool();
    let base = input.field();
    let rest = input.rest();
    if is_target {
        encode(DeltaCoding::Vcdiff, base, rest);
        encode(DeltaCoding::Vcdiff, base, &[base, rest, base].concat());
    } else if let Ok(applied) = apply(DeltaCoding::Vcdiff, base, rest) {
        if let Some(model) = undo_vcdiff(base, rest) {
            assert_eq!(model, applied);
        }
        encode(DeltaCoding::Vcdiff, base, &applied);
    }
}

/// A base and what became of it.
const BASE: &[u8] = b"one line\nand another\n.\nand a third one\nand another\n";
const TARGET: &[u8] = b"one line\nand yet another\n.\n..\nand a third one\nand the last\n";

/// Seeds for a target that takes deltas in `coding`: the edit above both
/// ways, and `deltas` for the base.
fn seeds(coding: DeltaCoding, deltas: &[&[u8]]) -> Vec<Vec<u8>> {
    let seed = |mode: u8, base: &[u8], rest: &[u8]| {
        let mut seed = vec![mode];
        put_field(&mut seed, base);
        seed.extend_from_slice(rest);
        seed
    };
    let mut seeds = vec![
        seed(1, BASE, TARGET),
        seed(1, TARGET, BASE),
        seed(1, b"", &TARGET.repeat(20)),
        seed(1, &BASE.repeat(30), &TARGET.repeat(3)),
    ];
    for (base, target) in [(BASE, TARGET), (TARGET, BASE), (b"", BASE)] {
        let delta = coding.encode(base, target).unwrap_or_default();
        seeds.push(seed(0, base, &delta));
    }
    seeds.extend(deltas.iter().map(|delta| seed(0, BASE, delta)));
    seeds
}

pub(crate) fn delta_vcdiff_seeds() -> Vec<Vec<u8>> {
    // The code table data (RFC 3284 §7) of the default table: the sizes of
    // the caches, and a copy of all 1536 bytes.
    let table = b"\xd6\xc3\xc4\x00\x02\x0d\x04\x03\x0a\x8c\x00\x00\x00\x03\x01\x13\x8c\x00\x00";
    let window = b"\x00\x08\x02\x00\x01\x01\x00!\x02\x14";
    seeds(
        DeltaCoding::Vcdiff,
        &[
            // Every address mode, on a segment of the base.
            b"\xd6\xc3\xc4\x00\x00\x01\x10\x00\x14\x1c\x00\x00\x07\x07\
              \x14\x24\x34\x44\x74\x64\x34\x08\x13\x02\x03\x0a\x00\x01",
            // A window that copies from the one before it, and a run.
            b"\xd6\xc3\xc4\x00\x01\x02\x00\x0c\x06\x00\x06\x01\x00abcdef\x07\
              \x02\x04\x02\x09\x0c\x00\x00\x02\x02\x14\x18\x00\x06\
              \x00\x09\x85\x00\x00\x01\x03\x00!\x00\x85\x00",
            &[&table[..], &window[..]].concat(),
        ],
    )
}
