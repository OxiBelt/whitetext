//! Internet checksums (RFC 1071), their offload (§5.1.3, §5.2.3), and the
//! frame check sequence of Ethernet.

use core::ops::Range;

use super::packet::{self, Layout};
use super::{ChecksumOffload, Unprocessable};

/// The ones' complement sum of the 16-bit words of `data`, padded with a
/// zero byte.
pub(super) fn sum(data: &[u8]) -> u16 {
    let (words, rest) = data.as_chunks::<4>();
    let mut sum: u64 = 0;
    for word in words {
        sum += u64::from(u32::from_be_bytes(*word));
    }
    let mut last = [0; 4];
    last[..rest.len()].copy_from_slice(rest);
    fold(sum + u64::from(u32::from_be_bytes(last)))
}

/// Adds the carries of `sum` back in until 16 bits are left.
pub(super) fn fold(mut sum: u64) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // The loop leaves at most 16 bits.
    u16::try_from(sum).unwrap_or(u16::MAX)
}

/// The ones' complement sum of two sums.
pub(super) fn add(a: u16, b: u16) -> u16 {
    fold(u64::from(a) + u64::from(b))
}

/// The bytes of a frame check sequence as they follow the frame on the
/// wire (IEEE 802.3 §3.2.9): a CRC-32 whose first bit is that of the
/// highest power, where every other byte goes lowest bit first.
pub(super) fn frame_check_sequence(frame: &[u8]) -> [u8; 4] {
    let mut crc = u32::MAX;
    for byte in frame {
        // The lowest byte of `crc`.
        let index = crc.to_le_bytes()[0] ^ byte;
        crc = CRC_TABLE[usize::from(index)] ^ (crc >> 8);
    }
    (!crc).to_le_bytes()
}

const CRC_TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut n = 0;
    while n < 256 {
        let mut crc = n as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ (0xedb8_8320 * (crc & 1));
            bit += 1;
        }
        table[n] = crc;
        n += 1;
    }
    table
};

impl ChecksumOffload {
    /// Replaces the complete checksum of `packet` with the partial one that
    /// a receiver completes (§5.1.3): the sum of what the checksum covers
    /// besides the packet from [`start_offset`](Self::start_offset) on,
    /// such as a pseudo-header.
    ///
    /// This works backwards from the checksum, so the receiver gets the
    /// same packet, even one with a wrong checksum. A packet for which it
    /// would not, such as one without a UDP checksum, fails and is left as
    /// it was.
    pub fn begin(&self, layout: Layout, packet: &mut [u8]) -> Result<(), Unprocessable> {
        let (field, covered) = self.places(packet)?;
        let original = [packet[field.start], packet[field.start + 1]];
        packet[field.clone()].fill(0);
        let partial = add(!u16::from_be_bytes(original), !sum(&packet[covered]));
        packet[field.clone()].copy_from_slice(&partial.to_be_bytes());
        let completed = self.complete(layout, packet);
        let same = completed.is_ok() && packet[field.clone()] == original;
        let bytes = if same {
            partial.to_be_bytes()
        } else {
            original
        };
        packet[field].copy_from_slice(&bytes);
        same.then_some(()).ok_or(Unprocessable)
    }

    /// Completes the partial checksum in `packet` (§5.2.3). Fails if an
    /// offset is beyond the packet, which must then be dropped.
    pub fn complete(&self, layout: Layout, packet: &mut [u8]) -> Result<(), Unprocessable> {
        let (field, covered) = self.places(packet)?;
        let partial = u16::from_be_bytes([packet[field.start], packet[field.start + 1]]);
        // The checksum counts as zero.
        packet[field.clone()].fill(0);
        let mut checksum = !add(sum(&packet[covered]), partial);
        if checksum == 0 && packet::udp_checksum_offset(layout, packet) == Some(field.start) {
            // UDP has no checksum of zero: that means none.
            checksum = 0xffff;
        }
        packet[field].copy_from_slice(&checksum.to_be_bytes());
        Ok(())
    }

    /// The bytes of the checksum and those that it covers.
    fn places(&self, packet: &[u8]) -> Result<(Range<usize>, Range<usize>), Unprocessable> {
        let start = usize::try_from(self.start_offset).map_err(|_| Unprocessable)?;
        let field = usize::try_from(self.field_offset).map_err(|_| Unprocessable)?;
        let end = field.checked_add(2).ok_or(Unprocessable)?;
        if start > packet.len() || end > packet.len() {
            return Err(Unprocessable);
        }
        Ok((field..end, start..packet.len()))
    }
}
