//! Which fields of a packet stay the same in a flow, and which can be
//! derived (§5.1.6).

use alloc::vec::Vec;
use core::ops::Range;

use super::{DerivedField, DerivedFields, Layout, StaticSegment};

const TCP: u8 = 6;
const UDP: u8 = 17;

/// What the headers of a packet say about compressing it.
#[derive(Debug, Default)]
pub(super) struct Headers {
    /// Where the fields are that all packets of a flow have in common, in
    /// order and apart: addresses, ports, protocols and hop limits. The
    /// rest, such as DSCP, ECN, the flow label and the identification,
    /// often changes.
    stable: Vec<Range<usize>>,
    /// The derived fields of the IP header.
    pub(super) ip_fields: DerivedFields,
    /// These and the ones of the UDP or TCP header.
    pub(super) all_fields: DerivedFields,
}

impl Headers {
    /// Looks at `packet`, whose lengths and checksums may be wrong.
    pub(super) fn read(layout: Layout, packet: &[u8]) -> Self {
        let mut headers = Self::default();
        let ip = match layout {
            Layout::Opaque => return headers,
            Layout::Ip => 0,
            Layout::Ethernet => {
                let tagged = packet.get(12..14) == Some(&[0x81, 0x00]);
                let ip = if tagged { 18 } else { 14 };
                if packet.len() < ip {
                    return headers;
                }
                headers.stable.push(0..ip);
                if !matches!(packet[ip - 2..ip], [0x08, 0x00] | [0x86, 0xdd]) {
                    return headers;
                }
                ip
            }
        };
        match packet.get(ip).map(|b| b >> 4) {
            Some(4) => headers.ipv4(packet, ip),
            Some(6) => headers.ipv6(packet, ip),
            _ => {}
        }
        headers
    }

    fn ipv4(&mut self, packet: &[u8], ip: usize) {
        use DerivedField::{
            Ipv4HeaderChecksum, Ipv4TcpChecksum, Ipv4TotalLength, Ipv4UdpChecksum, Ipv4UdpLength,
        };
        let Some(header) = packet[ip..].first_chunk::<20>() else {
            return;
        };
        let transport = ip + usize::from(header[0] & 0x0f) * 4;
        self.stable
            .extend([ip..ip + 1, ip + 8..ip + 10, ip + 12..ip + 20]);
        self.ip_fields = DerivedFields::from([Ipv4TotalLength, Ipv4HeaderChecksum]);
        self.all_fields = self.ip_fields;
        // Fragments: only the first one has a transport header.
        if u16::from_be_bytes([header[6], header[7]]) & 0x3fff != 0 || transport < ip + 20 {
            return;
        }
        match header[9] {
            UDP => {
                self.all_fields.insert(Ipv4UdpLength);
                // Zero for no checksum.
                if packet.get(transport + 6..transport + 8) != Some(&[0, 0]) {
                    self.all_fields.insert(Ipv4UdpChecksum);
                }
            }
            TCP => {
                self.all_fields.insert(Ipv4TcpChecksum);
            }
            _ => return,
        }
        self.ports(packet, transport);
    }

    fn ipv6(&mut self, packet: &[u8], ip: usize) {
        use DerivedField::{Ipv6PayloadLength, Ipv6TcpChecksum, Ipv6UdpChecksum, Ipv6UdpLength};
        let Some(header) = packet[ip..].first_chunk::<40>() else {
            return;
        };
        self.stable.push(ip + 6..ip + 40);
        self.ip_fields = DerivedFields::from([Ipv6PayloadLength]);
        self.all_fields = self.ip_fields;
        // Extension headers are rare, and the flow is known without them.
        match header[6] {
            UDP => {
                self.all_fields.insert(Ipv6UdpLength);
                self.all_fields.insert(Ipv6UdpChecksum);
            }
            TCP => {
                self.all_fields.insert(Ipv6TcpChecksum);
            }
            _ => return,
        }
        self.ports(packet, ip + 40);
    }

    fn ports(&mut self, packet: &[u8], transport: usize) {
        if packet.len() >= transport + 4 {
            self.stable.push(transport..transport + 4);
        }
    }

    /// The segments of a template with the stable fields of `packet`, the
    /// `max` longest ones, once the bytes at `removed` are out of it.
    pub(super) fn segments(
        &self,
        packet: &[u8],
        removed: &[(usize, usize)],
        max: usize,
    ) -> Vec<StaticSegment> {
        let mut segments: Vec<StaticSegment> = Vec::with_capacity(self.stable.len());
        for range in &self.stable {
            let before = removed.iter().filter(|(at, _)| *at < range.start);
            let offset = range.start - before.map(|(_, len)| len).sum::<usize>();
            let bytes = &packet[range.clone()];
            match segments.last_mut() {
                Some(last) if last.offset + last.bytes.len() as u64 == offset as u64 => {
                    last.bytes.extend_from_slice(bytes);
                }
                _ => segments.push(StaticSegment::new(offset as u64, bytes.to_vec())),
            }
        }
        longest(&mut segments, max);
        segments
    }
}

/// Keeps the `max` longest of `segments`, in order.
pub(super) fn longest(segments: &mut Vec<StaticSegment>, max: usize) {
    while segments.len() > max {
        let shortest = segments.iter().enumerate();
        let Some((i, _)) = shortest.min_by_key(|(_, s)| s.bytes.len()) else {
            return;
        };
        segments.remove(i);
    }
}
