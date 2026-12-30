//! Writes VCDIFF deltas.

use alloc::vec::Vec;

use super::super::matcher::{Copy, Matcher, Origin};
use super::table::{ADD_CODE, AddressCache, DEFAULT, MAX_CODED_ADD, MAX_CODED_COPY, copy_code};
use super::{MAGIC, VCD_HERE, VCD_SELF, VCD_SOURCE};

/// The longest window. Decoders hold one in memory, and some refuse very
/// large ones.
const WINDOW: usize = 1 << 20;

/// The shortest copy.
const MIN_COPY: usize = 8;

/// The delta that makes `target` of `base` (RFC 3284). An empty `base` is
/// fine: the delta is then a compressed form of `target`.
///
/// This takes time linear in the two lengths, and memory for an index of up
/// to eight times the length of `base` and at most 16 MiB.
pub fn encode(base: &[u8], target: &[u8]) -> Vec<u8> {
    let mut out = Vec::from(MAGIC);
    out.push(0); // Hdr_Indicator
    let matcher = Matcher::new(base);
    let mut cache = AddressCache::new(&DEFAULT);
    // Some decoders refuse a delta without a window.
    let nothing = target.is_empty().then_some(target);
    for window in target.chunks(WINDOW).chain(nothing) {
        let mut sections = Sections {
            cache: &mut cache,
            segment: base.len(),
            position: 0,
            data: Vec::new(),
            codes: Vec::new(),
            addresses: Vec::new(),
        };
        sections.cache.reset();
        matcher.run(window, true, MIN_COPY, |data, copy| {
            sections.add(data);
            if let Some(copy) = copy {
                sections.copy(copy);
            }
        });
        sections.write(window.len(), &mut out);
    }
    out
}

/// The sections of a window (§4.3).
struct Sections<'a> {
    cache: &'a mut AddressCache,
    /// The length of the segment, all of the base.
    segment: usize,
    /// How much of the window there is.
    position: usize,
    data: Vec<u8>,
    codes: Vec<u8>,
    addresses: Vec<u8>,
}

impl Sections<'_> {
    fn add(&mut self, data: &[u8]) {
        match data.len() {
            0 => return,
            // The size is at most 17.
            size @ 1..=MAX_CODED_ADD => self.codes.push(ADD_CODE + size as u8),
            size => {
                self.codes.push(ADD_CODE);
                write_integer(size, &mut self.codes);
            }
        }
        self.data.extend_from_slice(data);
        self.position += data.len();
    }

    fn copy(&mut self, copy: Copy) {
        let address = match copy.origin {
            Origin::Base => copy.at,
            Origin::Target => self.segment + copy.at,
        };
        let code = copy_code(self.address(address));
        match copy.length {
            // The size is at most 18.
            size @ 4..=MAX_CODED_COPY => self.codes.push(code + size as u8 - 3),
            size => {
                self.codes.push(code);
                write_integer(size, &mut self.codes);
            }
        }
        self.position += copy.length;
    }

    /// Writes `address` in the mode that makes it the smallest integer
    /// (§5.4), and returns the mode.
    fn address(&mut self, address: usize) -> u8 {
        let (near, full) = (self.cache.near.len(), address as u64);
        let slot = self.cache.slot(full);
        let same = slot.filter(|&slot| self.cache.same[slot] == full);
        let mode = if let Some(slot) = same {
            // One byte, in a cache of three times 256 slots.
            self.addresses.push((slot % 256) as u8);
            2 + near + slot / 256
        } else {
            let here = self.segment + self.position;
            let mut best = (address, usize::from(VCD_SELF));
            best = best.min((here - address, usize::from(VCD_HERE)));
            for (index, &near) in self.cache.near.iter().enumerate() {
                if let Some(distance) = full.checked_sub(near) {
                    // At most `address`.
                    best = best.min((distance as usize, 2 + index));
                }
            }
            write_integer(best.0, &mut self.addresses);
            best.1
        };
        self.cache.update(full);
        // Less than 9.
        mode as u8
    }

    fn write(self, length: usize, out: &mut Vec<u8>) {
        if self.segment == 0 {
            out.push(0); // Win_Indicator
        } else {
            out.push(VCD_SOURCE);
            write_integer(self.segment, out);
            write_integer(0, out);
        }
        let mut lengths = Vec::new();
        write_integer(length, &mut lengths);
        lengths.push(0); // Delta_Indicator
        let sections = [&self.data, &self.codes, &self.addresses];
        for section in sections {
            write_integer(section.len(), &mut lengths);
        }
        let total = sections.iter().map(|section| section.len()).sum::<usize>();
        write_integer(lengths.len() + total, out);
        out.extend_from_slice(&lengths);
        for section in sections {
            out.extend_from_slice(section);
        }
    }
}

/// Writes an integer (§2).
pub(super) fn write_integer(value: usize, out: &mut Vec<u8>) {
    let digits = (usize::BITS - value.leading_zeros()).div_ceil(7).max(1);
    for digit in (0..digits).rev() {
        let bits = (value >> (7 * digit)) as u8 & 0x7f;
        out.push(if digit > 0 { bits | 0x80 } else { bits });
    }
}
