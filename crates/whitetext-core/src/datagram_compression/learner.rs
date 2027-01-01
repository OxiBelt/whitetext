//! Finding what payloads of an unknown protocol have in common.

use alloc::vec::Vec;

use super::StaticSegment;
use super::headers::longest;

/// How far into a payload to look: application headers come first.
const LOOK_AT: usize = 64;
/// How many payloads in a row must have the same bytes.
const IN_A_ROW: u8 = 8;
/// The shortest run of bytes worth a segment, and the least of all
/// segments together. A context takes a byte or two itself.
const MIN_RUN: usize = 4;
const MIN_TOTAL: usize = 8;

/// Watches payloads for bytes that stay the same, such as the connection
/// ID of QUIC packets.
#[derive(Clone, Debug)]
pub(super) struct Learner {
    last: Vec<u8>,
    /// How many payloads before the last had the same byte.
    repeated: [u8; LOOK_AT],
}

impl Learner {
    pub(super) const fn new() -> Self {
        Self {
            last: Vec::new(),
            repeated: [0; LOOK_AT],
        }
    }

    /// Looks at one more payload: the segments of a template, `max` at
    /// most, once enough bytes stayed the same for a while. It then starts
    /// over.
    pub(super) fn observe(&mut self, payload: &[u8], max: usize) -> Option<Vec<StaticSegment>> {
        let head = &payload[..payload.len().min(LOOK_AT)];
        for (at, repeated) in self.repeated.iter_mut().enumerate() {
            let same = head.get(at).is_some_and(|b| self.last.get(at) == Some(b));
            *repeated = if same { repeated.saturating_add(1) } else { 0 };
        }
        self.last.clear();
        self.last.extend_from_slice(head);
        let mut segments = Vec::new();
        let mut at = 0;
        while at < head.len() {
            let run = self.repeated[at..head.len()].iter();
            let run = run.take_while(|n| **n >= IN_A_ROW - 1).count();
            if run >= MIN_RUN {
                let bytes = head[at..at + run].to_vec();
                segments.push(StaticSegment::new(at as u64, bytes));
            }
            at += run + 1;
        }
        longest(&mut segments, max);
        if segments.iter().map(|s| s.bytes.len()).sum::<usize>() < MIN_TOTAL {
            return None;
        }
        *self = Self::new();
        Some(segments)
    }
}
