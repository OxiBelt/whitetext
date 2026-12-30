//! `delta_vcdiff`, `delta_gdiff` and `delta_diffe`: the delta codings of
//! `whitetext_core::delta` (RFC 3284, the Generic Diff Format, `diff -e`).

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
    let Some(delta) = coding.encode(base, target) else {
        assert_eq!(coding, DeltaCoding::Diffe);
        assert!(!is_text(base) || !is_text(target));
        return;
    };
    let applied = coding.apply(base, &delta, target.len());
    assert_eq!(applied.as_deref(), Ok(target));
    if coding != DeltaCoding::Diffe {
        assert!(delta.len() <= target.len() + 64);
    }
}

/// Whether `data` is text of whole lines.
fn is_text(data: &[u8]) -> bool {
    !data.contains(&0) && (data.is_empty() || data.ends_with(b"\n"))
}

/// Reads whether to encode, a base, then a delta or a target. `model`
/// applies deltas too.
fn run(coding: DeltaCoding, data: &[u8], model: impl Fn(&[u8], &[u8], &[u8])) {
    let mut input = Input::new(data);
    let is_target = input.bool();
    let base = input.field();
    let rest = input.rest();
    if is_target {
        encode(coding, base, rest);
        encode(coding, base, &[base, rest, base].concat());
    } else if let Ok(applied) = apply(coding, base, rest) {
        model(base, rest, &applied);
        encode(coding, base, &applied);
    }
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

/// The `delta_vcdiff` fuzz target.
pub fn delta_vcdiff(data: &[u8]) {
    run(DeltaCoding::Vcdiff, data, |base, delta, applied| {
        if let Some(model) = undo_vcdiff(base, delta) {
            assert_eq!(model, applied);
        }
    });
}

/// The `delta_gdiff` fuzz target.
pub fn delta_gdiff(data: &[u8]) {
    run(DeltaCoding::Gdiff, data, |_, _, _| {});
}

/// The `delta_diffe` fuzz target.
pub fn delta_diffe(data: &[u8]) {
    run(DeltaCoding::Diffe, data, |base, delta, applied| {
        assert_eq!(edit(base, delta), applied);
    });
}

/// What `ed` makes of `base` with the script `delta`, which is one that
/// `diff -e` could write: every command changes the lines that there are at
/// that time.
fn edit(base: &[u8], delta: &[u8]) -> Vec<u8> {
    let lines = |data: &'_ [u8]| -> Vec<Vec<u8>> {
        let lines = data.split_inclusive(|&byte| byte == b'\n');
        lines.map(<[u8]>::to_vec).collect()
    };
    let mut buffer = lines(base);
    let script = lines(delta);
    let mut script = script.iter();
    // The current line, counted from 1.
    let mut current = 0;
    while let Some(command) = script.next() {
        let command = std::str::from_utf8(command).expect("a command");
        if let Some((line, _)) = command.split_once('s') {
            // Its line number, if any, is that of the current line.
            assert!(line.is_empty() || line.parse() == Ok(current));
            buffer[current - 1].remove(0);
            continue;
        }
        let (range, name) = command.split_at(command.len() - 2);
        let number = |text: &str| text.parse().expect("a line number");
        let (from, to): (usize, usize) = match range.split_once(',') {
            Some((from, to)) => (number(from), number(to)),
            None if range.is_empty() => (current, current),
            None => (number(range), number(range)),
        };
        current = from;
        if name != "a\n" {
            buffer.drain(from - 1..to);
            current -= 1;
        }
        if name != "d\n" {
            for line in script.by_ref().take_while(|line| *line != b".\n") {
                buffer.insert(current, line.clone());
                current += 1;
            }
        }
    }
    buffer.concat()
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

pub(crate) fn delta_gdiff_seeds() -> Vec<Vec<u8>> {
    seeds(
        DeltaCoding::Gdiff,
        &[
            // Every kind of command.
            b"\xd1\xff\xd1\xff\x04\xf9\x00\x01\x02\x03xyz\xfa\x00\x02\x00\x03\
              \xfb\x00\x03\x00\x00\x00\x04\xfc\x00\x00\x00\x04\x05\
              \xfd\x00\x00\x00\x05\x00\x06\xfe\x00\x00\x00\x06\x00\x00\x00\x07\
              \xff\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00\x08\
              \xf7\x00\x01!\xf8\x00\x00\x00\x01?\x00",
        ],
    )
}

pub(crate) fn delta_diffe_seeds() -> Vec<Vec<u8>> {
    seeds(
        DeltaCoding::Diffe,
        &[
            b"5a\nx\n.\n4d\n2,3c\ny\n..\n.\ns/.//\na\nz\n.\n0a\n..\n.\ns/.//\n",
            b"5a\nx\n..\n.\n7s/.//\n7a\n..\n.\n8s/.//\n1d\n",
            b"3c\nx\n..\n.\ns/^\\.\\././\na\n..\n.\ns/.//\n2a\ny\n.\n1c\n.\n",
        ],
    )
}
