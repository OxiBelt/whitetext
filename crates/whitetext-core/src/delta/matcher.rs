//! Finds what a new instance has in common with its base, for the encoders
//! of the binary formats.
//!
//! The matcher is greedy: at each position it looks up the next eight bytes
//! in an index with one position per slot, and takes the longest of at most
//! three candidates. Its time is linear in the length of the input whatever
//! that holds, since a candidate either becomes a match, which consumes what
//! was compared, or fails within a few bytes.

use alloc::vec;
use alloc::vec::Vec;

/// The bytes that the index looks up.
const SEED: usize = 8;

/// The most slots of an index, of four bytes each.
const MAX_SLOTS: usize = 1 << 22;

/// Where a copy comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Origin {
    Base,
    /// An earlier position of the target itself.
    Target,
}

/// A part of the target that is somewhere else too. The two overlap if a
/// copy from the target is longer than its distance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Copy {
    pub(super) origin: Origin,
    pub(super) at: usize,
    pub(super) length: usize,
}

/// Positions by the hash of the eight bytes there.
struct Index {
    /// Which multiple of `stride` a position is, plus one; 0 for none.
    slots: Vec<u32>,
    stride: usize,
    shift: u32,
}

impl Index {
    /// An empty index for data of `length` bytes.
    fn new(length: usize) -> Self {
        let stride = length.div_ceil(MAX_SLOTS).max(1);
        // At least two, so that the shift is less than 64.
        let slots = (length / stride).clamp(2, MAX_SLOTS).next_power_of_two();
        Self {
            slots: vec![0; slots],
            stride,
            shift: u64::BITS - slots.ilog2(),
        }
    }

    fn of(data: &[u8]) -> Self {
        let mut index = Self::new(data.len());
        // From the end, so that the first of equal seeds stays.
        for at in (0..data.len() / index.stride).rev() {
            index.insert(data, at * index.stride);
        }
        index
    }

    fn slot(&self, seed: u64) -> usize {
        // The multiplier is 2^64 divided by the golden ratio.
        (seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> self.shift) as usize
    }

    /// Adds the position `at`, a multiple of the stride.
    fn insert(&mut self, data: &[u8], at: usize) {
        if let Some(seed) = seed(data, at) {
            let slot = self.slot(seed);
            // Below `MAX_SLOTS`.
            self.slots[slot] = (at / self.stride) as u32 + 1;
        }
    }

    fn get(&self, seed: u64) -> Option<usize> {
        let at = self.slots[self.slot(seed)].checked_sub(1)?;
        Some(at as usize * self.stride)
    }
}

fn seed(data: &[u8], at: usize) -> Option<u64> {
    let bytes = data.get(at..)?.first_chunk::<SEED>()?;
    Some(u64::from_le_bytes(*bytes))
}

/// How many bytes `a` and `b` have in common at their start.
pub(super) fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    let blocks = a.as_chunks::<32>().0.iter().zip(b.as_chunks::<32>().0);
    let equal = blocks.take_while(|(a, b)| a == b).count() * 32;
    let rest = a[equal..].iter().zip(&b[equal..]);
    equal + rest.take_while(|(a, b)| a == b).count()
}

/// How many bytes `a` and `b` have in common at their end.
fn common_suffix(a: &[u8], b: &[u8]) -> usize {
    let pairs = a.iter().rev().zip(b.iter().rev());
    pairs.take_while(|(a, b)| a == b).count()
}

/// Finds copies from one base.
pub(super) struct Matcher<'a> {
    base: &'a [u8],
    index: Index,
}

impl<'a> Matcher<'a> {
    pub(super) fn new(base: &'a [u8]) -> Self {
        Self {
            base,
            index: Index::of(base),
        }
    }

    /// Splits `target` into data and copies of at least `min_length` bytes
    /// (but never fewer than eight), from the base and, with `itself`, from
    /// `target`: `emit` gets the data before each copy, which may be empty,
    /// with the copy, and at last the data at the end, if there is any.
    pub(super) fn run<'t>(
        &self,
        target: &'t [u8],
        itself: bool,
        min_length: usize,
        mut emit: impl FnMut(&'t [u8], Option<Copy>),
    ) {
        let mut own = itself.then(|| Index::new(target.len()));
        // `target[pending..at]` has no match yet.
        let (mut pending, mut at) = (0, 0);
        // Where the base goes on after the last copy from it, as the
        // position that corresponds to `pending`.
        let mut follows = 0;
        while let Some(next) = seed(target, at) {
            let mut best: Option<(usize, Copy)> = None;
            let mut consider = |origin, data: &[u8], from: usize| {
                if seed(data, from) != Some(next) {
                    return;
                }
                let ahead = common_prefix(&data[from..], &target[at..]);
                if best.is_some_and(|(longest, _)| ahead <= longest) {
                    return;
                }
                let behind = common_suffix(&data[..from], &target[pending..at]);
                let length = behind + ahead;
                if length >= min_length {
                    let at = from - behind;
                    best = Some((ahead, Copy { origin, at, length }));
                }
            };
            // Edited content often goes on where the edit left it.
            consider(Origin::Base, self.base, follows + (at - pending));
            if let Some(from) = self.index.get(next) {
                consider(Origin::Base, self.base, from);
            }
            if let Some(own) = &mut own {
                if let Some(from) = own.get(next) {
                    consider(Origin::Target, target, from);
                }
                if at.is_multiple_of(own.stride) {
                    own.insert(target, at);
                }
            }
            let Some((ahead, copy)) = best else {
                // Faster through data that matches nothing.
                at += 1 + ((at - pending) >> 7);
                continue;
            };
            let end = at + ahead;
            emit(&target[pending..end - copy.length], Some(copy));
            if let Some(own) = &mut own {
                let step = own.stride.max(4);
                for inside in (at.next_multiple_of(step)..end).step_by(step) {
                    own.insert(target, inside);
                }
            }
            if copy.origin == Origin::Base {
                follows = copy.at + copy.length;
            } else {
                follows += end - pending;
            }
            (pending, at) = (end, end);
        }
        if pending < target.len() {
            emit(&target[pending..], None);
        }
    }
}
