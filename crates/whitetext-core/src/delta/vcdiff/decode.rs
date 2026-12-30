//! Applies VCDIFF deltas.

use alloc::vec::Vec;

use super::super::coding::{ApplyError, Reader};
use super::table::{ADD, AddressCache, COPY, DEFAULT, RUN, TABLE_LENGTH, Table};
use super::{MAGIC, VCD_CODETABLE, VCD_DECOMPRESS, VCD_HERE, VCD_SELF, VCD_SOURCE, VCD_TARGET};

/// Applies `delta` to `base` (RFC 3284 §4 to §7). The result has at most
/// `max_output` bytes: a few bytes can stand for very long content, so
/// choose a limit that fits what is expected and the memory there is.
pub fn apply(base: &[u8], delta: &[u8], max_output: usize) -> Result<Vec<u8>, ApplyError> {
    let mut reader = Reader::new(delta);
    let [magic @ .., version] = reader.array::<4>()?;
    if magic != MAGIC[..3] {
        return Err(ApplyError::Invalid);
    }
    let indicator = reader.byte()?;
    if version != MAGIC[3] || indicator & !(VCD_DECOMPRESS | VCD_CODETABLE) != 0 {
        return Err(ApplyError::Unsupported);
    }
    if indicator & VCD_DECOMPRESS != 0 {
        // Whether the compressor was used is up to each window.
        reader.byte()?;
    }
    let custom;
    let table = if indicator & VCD_CODETABLE != 0 {
        let length = integer(&mut reader)?;
        custom = code_table(reader.take(length)?)?;
        &custom
    } else {
        &DEFAULT
    };
    let mut cache = AddressCache::new(table);
    let mut out = Vec::new();
    while !reader.is_empty() {
        window(base, &mut reader, table, &mut cache, &mut out, max_output)?;
    }
    Ok(out)
}

/// An unsigned integer: seven bits per byte, the most significant ones first
/// (§2).
fn integer(reader: &mut Reader<'_>) -> Result<u64, ApplyError> {
    let mut value = 0u64;
    loop {
        let byte = reader.byte()?;
        if value > u64::MAX >> 7 {
            return Err(ApplyError::Invalid);
        }
        value = value << 7 | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
}

/// Reads the code table data (§7): the sizes of the caches, and the table as
/// the delta encoding of a window (§4.3) whose segment is the default one.
fn code_table(data: &[u8]) -> Result<Table, ApplyError> {
    let mut reader = Reader::new(data);
    let [near, same] = reader.array()?;
    let default = DEFAULT.to_bytes();
    let mut table = Vec::with_capacity(TABLE_LENGTH);
    let mut cache = AddressCache::new(&DEFAULT);
    let segment = Segment::Base(&default);
    delta_encoding(
        &segment,
        &mut reader,
        &DEFAULT,
        &mut cache,
        &mut table,
        TABLE_LENGTH,
    )?;
    if !reader.is_empty() {
        return Err(ApplyError::Invalid);
    }
    Table::from_bytes(near, same, &table).ok_or(ApplyError::Invalid)
}

/// What a window copies from, besides itself.
enum Segment<'a> {
    Base(&'a [u8]),
    /// A part of the target before the window: its start and length.
    Target(usize, usize),
}

/// Applies the next window (§4.2).
fn window(
    base: &[u8],
    reader: &mut Reader<'_>,
    table: &Table,
    cache: &mut AddressCache,
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), ApplyError> {
    let indicator = reader.byte()?;
    if indicator & !(VCD_SOURCE | VCD_TARGET) != 0 {
        return Err(ApplyError::Unsupported);
    }
    let segment = if indicator == 0 {
        Segment::Base(&[])
    } else {
        let length = usize::try_from(integer(reader)?).map_err(|_| ApplyError::Invalid)?;
        let start = usize::try_from(integer(reader)?).map_err(|_| ApplyError::Invalid)?;
        let end = start.checked_add(length).ok_or(ApplyError::Invalid)?;
        match indicator {
            VCD_SOURCE => Segment::Base(base.get(start..end).ok_or(ApplyError::Invalid)?),
            VCD_TARGET if end <= out.len() => Segment::Target(start, length),
            // Beyond the target so far, or both bits.
            _ => return Err(ApplyError::Invalid),
        }
    };
    delta_encoding(&segment, reader, table, cache, out, max_output)
}

/// Applies the delta encoding of a window (§4.3), and appends the window to
/// `out`.
fn delta_encoding(
    segment: &Segment<'_>,
    reader: &mut Reader<'_>,
    table: &Table,
    cache: &mut AddressCache,
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), ApplyError> {
    let length = integer(reader)?;
    let mut encoding = Reader::new(reader.take(length)?);
    let start = out.len();
    let room = max_output.saturating_sub(start);
    let target = usize::try_from(integer(&mut encoding)?)
        .ok()
        .filter(|&target| target <= room)
        .ok_or(ApplyError::TooLarge)?;
    if encoding.byte()? != 0 {
        // Sections that a secondary compressor made.
        return Err(ApplyError::Unsupported);
    }
    let data = integer(&mut encoding)?;
    let codes = integer(&mut encoding)?;
    let addresses = integer(&mut encoding)?;
    let mut data = Reader::new(encoding.take(data)?);
    let mut codes = Reader::new(encoding.take(codes)?);
    let mut addresses = Reader::new(encoding.take(addresses)?);
    if !encoding.is_empty() {
        return Err(ApplyError::Invalid);
    }
    let end = start + target;
    cache.reset();
    while !codes.is_empty() {
        for instruction in table.codes[usize::from(codes.byte()?)] {
            if !matches!(instruction.kind, ADD | RUN | COPY) {
                continue;
            }
            let size = match instruction.size {
                0 => integer(&mut codes)?,
                size => u64::from(size),
            };
            let size = usize::try_from(size)
                .ok()
                .filter(|&size| size <= end - out.len())
                .ok_or(ApplyError::Invalid)?;
            match instruction.kind {
                ADD => out.extend_from_slice(data.take(size as u64)?),
                RUN => {
                    let byte = data.byte()?;
                    reserve(out, size)?;
                    out.resize(out.len() + size, byte);
                }
                _ => copy(
                    segment,
                    start,
                    address(&mut addresses, cache, instruction.mode, segment, start, out)?,
                    size,
                    out,
                )?,
            }
        }
    }
    if out.len() != end || !data.is_empty() || !addresses.is_empty() {
        return Err(ApplyError::Invalid);
    }
    Ok(())
}

/// Makes room for `size` bytes that the delta does not have itself: with a
/// very high limit they may be more than there can be.
fn reserve(out: &mut Vec<u8>, size: usize) -> Result<(), ApplyError> {
    out.try_reserve(size).map_err(|_| ApplyError::TooLarge)
}

impl Segment<'_> {
    fn length(&self) -> usize {
        match self {
            Self::Base(data) => data.len(),
            Self::Target(_, length) => *length,
        }
    }
}

/// Reads the address of a `COPY` (§5.3): one in the segment followed by the
/// window so far, which is `out` from `start`.
fn address(
    addresses: &mut Reader<'_>,
    cache: &mut AddressCache,
    mode: u8,
    segment: &Segment<'_>,
    start: usize,
    out: &[u8],
) -> Result<usize, ApplyError> {
    let here = (segment.length() + (out.len() - start)) as u64;
    let near = usize::from(mode).wrapping_sub(2);
    let address = match mode {
        VCD_SELF => integer(addresses)?,
        VCD_HERE => here
            .checked_sub(integer(addresses)?)
            .ok_or(ApplyError::Invalid)?,
        _ => match cache.near.get(near) {
            Some(near) => near
                .checked_add(integer(addresses)?)
                .ok_or(ApplyError::Invalid)?,
            None => {
                let slot = (near - cache.near.len()) * 256 + usize::from(addresses.byte()?);
                *cache.same.get(slot).ok_or(ApplyError::Invalid)?
            }
        },
    };
    if address >= here {
        return Err(ApplyError::Invalid);
    }
    cache.update(address);
    // Less than `here`, which is a `usize`.
    Ok(address as usize)
}

/// Copies `size` bytes from `address`, all of the segment or all of the
/// window (§3).
fn copy(
    segment: &Segment<'_>,
    start: usize,
    address: usize,
    size: usize,
    out: &mut Vec<u8>,
) -> Result<(), ApplyError> {
    let length = segment.length();
    let from = if let Some(offset) = address.checked_sub(length) {
        start + offset
    } else {
        if size > length - address {
            return Err(ApplyError::Invalid);
        }
        let end = address + size;
        match segment {
            Segment::Base(data) => {
                out.extend_from_slice(&data[address..end]);
                return Ok(());
            }
            Segment::Target(at, _) => at + address,
        }
    };
    // What is copied may only come to be as it is copied. The part that is
    // there repeats, so each step can take all that there is by then.
    reserve(out, size)?;
    let end = out.len() + size;
    while out.len() < end {
        let step = (out.len() - from).min(end - out.len());
        out.extend_from_within(from..from + step);
    }
    Ok(())
}
