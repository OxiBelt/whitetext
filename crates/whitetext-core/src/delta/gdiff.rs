//! GDIFF, the delta coding `gdiff`: the Generic Diff Format of the W3C Note
//! of 1 September 1997 (<https://www.w3.org/TR/NOTE-gdiff-19970901>).
//!
//! A delta is a sequence of commands that append to the target: data that
//! the delta has, and parts of the base. It has no command for what the
//! target repeats, so a compression after it often pays off (RFC 3229
//! §10.9).

use alloc::vec::Vec;

use super::coding::{ApplyError, Reader, append};
use super::matcher::Matcher;

/// The start of every delta: the magic number and the version.
const MAGIC: [u8; 5] = [0xd1, 0xff, 0xd1, 0xff, 4];

/// The end of the commands.
const END: u8 = 0;
/// Data whose length is the command itself: 1 to this.
const MAX_SHORT_DATA: u8 = 246;
/// Data with its length in two bytes, and in four.
const DATA_USHORT: u8 = 247;
const DATA_INT: u8 = 248;
/// Copies, with the widths of their position and length in bytes.
const COPIES: [(u8, usize, usize); 7] = [
    (249, 2, 1),
    (250, 2, 2),
    (251, 2, 4),
    (252, 4, 1),
    (253, 4, 2),
    (254, 4, 4),
    (255, 8, 4),
];

/// The shortest copy: one takes up to eight bytes in a base of less than 2
/// GiB, with the data command that has to follow.
const MIN_COPY: usize = 12;

/// The greatest number of `width` bytes: those of one and two bytes have no
/// sign, those of four and eight do and are not negative here.
const fn max(width: usize) -> u64 {
    match width {
        1 => u8::MAX as u64,
        2 => u16::MAX as u64,
        4 => i32::MAX as u64,
        _ => i64::MAX as u64,
    }
}

/// Applies `delta` to `base`. The result has at most `max_output` bytes: a
/// few bytes can stand for very long content, so choose a limit that fits
/// what is expected.
pub fn apply(base: &[u8], delta: &[u8], max_output: usize) -> Result<Vec<u8>, ApplyError> {
    let mut reader = Reader::new(delta);
    let [magic @ .., version] = reader.array::<5>()?;
    if magic != MAGIC[..4] {
        return Err(ApplyError::Invalid);
    }
    if version != MAGIC[4] {
        return Err(ApplyError::Unsupported);
    }
    let mut out = Vec::new();
    loop {
        let data = match reader.byte()? {
            END if reader.is_empty() => return Ok(out),
            END => return Err(ApplyError::Invalid),
            length @ 1..=MAX_SHORT_DATA => reader.take(length.into())?,
            DATA_USHORT => {
                let length = number(&mut reader, 2)?;
                reader.take(length)?
            }
            DATA_INT => {
                let length = number(&mut reader, 4)?;
                reader.take(length)?
            }
            command => {
                let (_, position, length) = COPIES[usize::from(command - COPIES[0].0)];
                let position = number(&mut reader, position)?;
                let length = number(&mut reader, length)?;
                let mut rest = Reader::new(base);
                rest.take(position)?;
                rest.take(length)?
            }
        };
        append(&mut out, data, max_output)?;
    }
}

/// A number of `width` bytes, the most significant one first.
fn number(reader: &mut Reader<'_>, width: usize) -> Result<u64, ApplyError> {
    let bytes = reader.take(width as u64)?;
    let value = bytes
        .iter()
        .fold(0, |value, &byte| value << 8 | u64::from(byte));
    // A negative length or position.
    (value <= max(width))
        .then_some(value)
        .ok_or(ApplyError::Invalid)
}

/// The delta that makes `target` of `base`.
///
/// This takes time linear in the two lengths, and memory for an index of up
/// to eight times the length of `base` and at most 16 MiB.
pub fn encode(base: &[u8], target: &[u8]) -> Vec<u8> {
    let mut out = Vec::from(MAGIC);
    Matcher::new(base).run(target, false, MIN_COPY, |data, copy| {
        write_data(data, &mut out);
        if let Some(copy) = copy {
            write_copy(copy.at as u64, copy.length as u64, &mut out);
        }
    });
    out.push(END);
    out
}

fn write_data(data: &[u8], out: &mut Vec<u8>) {
    for data in data.chunks(max(4) as usize) {
        let length = data.len();
        // Each length fits its width.
        if length <= usize::from(MAX_SHORT_DATA) {
            out.push(length as u8);
        } else if length as u64 <= max(2) {
            out.push(DATA_USHORT);
            write_number(length as u64, 2, out);
        } else {
            out.push(DATA_INT);
            write_number(length as u64, 4, out);
        }
        out.extend_from_slice(data);
    }
}

fn write_copy(mut position: u64, mut length: u64, out: &mut Vec<u8>) {
    while length > 0 {
        let part = length.min(max(4));
        // The last one takes every part.
        let fits = |&&(_, p, l): &&(u8, usize, usize)| position <= max(p) && part <= max(l);
        let (command, position_width, length_width) =
            *COPIES.iter().find(fits).unwrap_or(&COPIES[6]);
        out.push(command);
        write_number(position, position_width, out);
        write_number(part, length_width, out);
        position += part;
        length -= part;
    }
}

fn write_number(value: u64, width: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&value.to_be_bytes()[8 - width..]);
}

#[cfg(test)]
mod tests;
