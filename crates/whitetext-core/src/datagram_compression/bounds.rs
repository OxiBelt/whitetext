//! What bounds the state and the work that a peer can cause (§8).

use alloc::vec::Vec;
use core::time::Duration;

/// The Context IDs that were used, which must not be again (§4.1.1), as
/// ranges of the ones that an end may allocate: every other number.
#[derive(Clone, Debug, Default)]
pub(super) struct UsedIds {
    /// Halves of Context IDs, first and last, in order and apart.
    ranges: Vec<(u64, u64)>,
}

impl UsedIds {
    /// The most ranges. An end that counts its IDs up needs one, or a few
    /// when it leaves gaps. Beyond that, the lowest gap counts as used.
    const MAX_RANGES: usize = 1024;

    pub(super) fn contains(&self, id: u64) -> bool {
        self.search(id / 2).is_ok()
    }

    /// The index of the range with `half`, or where one would go.
    fn search(&self, half: u64) -> Result<usize, usize> {
        let after = self.ranges.partition_point(|(first, _)| *first <= half);
        match after.checked_sub(1) {
            Some(i) if self.ranges[i].1 >= half => Ok(i),
            _ => Err(after),
        }
    }

    /// Adds `id`; `false` if it was there.
    pub(super) fn insert(&mut self, id: u64) -> bool {
        let half = id / 2;
        let Err(at) = self.search(half) else {
            return false;
        };
        let joins_next = self.ranges.get(at).is_some_and(|r| r.0 == half + 1);
        let joins_last = at > 0 && self.ranges[at - 1].1 + 1 == half;
        match (joins_last, joins_next) {
            (true, true) => {
                self.ranges[at - 1].1 = self.ranges[at].1;
                self.ranges.remove(at);
            }
            (true, false) => self.ranges[at - 1].1 = half,
            (false, true) => self.ranges[at].0 = half,
            (false, false) => self.ranges.insert(at, (half, half)),
        }
        if self.ranges.len() > Self::MAX_RANGES {
            self.ranges[0].1 = self.ranges[1].1;
            self.ranges.remove(1);
        }
        true
    }
}

/// Limits how much longer than their datagrams the packets of a peer may
/// become (§8.2), so that it cannot send a flood with a trickle.
///
/// Every packet may gain as many bytes as its payload has, and the
/// [`FREE`](Self::FREE) ones of common headers. Only what it gains beyond
/// that counts.
#[derive(Clone, Debug)]
pub(super) struct Expansion {
    /// How many bytes packets may still gain.
    left: u64,
    refilled: Duration,
}

impl Expansion {
    pub(super) const FREE: usize = 64;
    /// How many bytes a second brings, and the most that is saved up.
    pub(super) const RATE: u64 = 1 << 20;

    pub(super) const fn new() -> Self {
        Self {
            left: Self::RATE,
            refilled: Duration::ZERO,
        }
    }

    /// Whether a packet of `payload` bytes may become `gained` bytes longer
    /// now, which counts it.
    pub(super) fn allow(&mut self, payload: usize, gained: usize, now: Duration) -> bool {
        let counted = gained.saturating_sub(payload.saturating_add(Self::FREE)) as u64;
        if counted == 0 {
            return true;
        }
        let elapsed = now.saturating_sub(self.refilled);
        let new = elapsed.as_micros().saturating_mul(u128::from(Self::RATE)) / 1_000_000;
        if new > 0 {
            let new = u64::try_from(new).unwrap_or(u64::MAX);
            self.left = self.left.saturating_add(new).min(Self::RATE);
            self.refilled = now;
        }
        let left = self.left.checked_sub(counted);
        self.left = left.unwrap_or(self.left);
        left.is_some()
    }
}
