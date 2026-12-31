//! ICMP messages of IP tunnels: errors for packets that are not forwarded
//! (§7.2.1) and the echo that checks the IPv6 minimum MTU (§7.2).

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::packet::{Parsed, parse_whole};

/// The MTU that every IPv6 link must have (§7.2, RFC 8200 §5).
pub const MIN_IPV6_MTU: usize = 1280;

/// The most of an ICMPv4 error message, with its IP header (RFC 1812
/// §4.3.2.3).
const MAX_V4_ERROR: usize = 576;
/// The hop limit of the messages made here.
const HOP_LIMIT: u8 = 64;
const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
const V4_ECHO_REPLY: u8 = 0;
const V4_ECHO_REQUEST: u8 = 8;
const V6_ECHO_REQUEST: u8 = 128;
const V6_ECHO_REPLY: u8 = 129;

/// Why a packet was not forwarded, for the ICMP message that tells its
/// sender (§7.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IcmpError {
    /// There is no route to the destination: Destination Unreachable, code
    /// 0 in both versions.
    NoRoute,
    /// Policy forbids the destination: Destination Unreachable, code 13
    /// (IPv4) or 1 (IPv6).
    Prohibited,
    /// The destination does not answer: Destination Unreachable, code 1
    /// (IPv4) or 3 (IPv6).
    AddressUnreachable,
    /// The source address is not one the sender may use: Destination
    /// Unreachable, code 13 (IPv4) or 5 (IPv6).
    SourcePolicy,
    /// The hop limit ran out: Time Exceeded, code 0.
    TimeExceeded,
    /// The packet is larger than the next link takes: Destination
    /// Unreachable, code 4 (IPv4, RFC 1191), or Packet Too Big (IPv6).
    TooBig {
        /// The MTU of that link.
        mtu: u16,
    },
}

/// The ICMP message from `source`, an address of the end that makes it,
/// that reports `error` to the sender of `packet`, with as much of the
/// packet as fits.
///
/// `None` when there must be no message (RFC 1812 §4.3.2.7, RFC 4443
/// §2.4): the packet does not parse, is itself an ICMP error or a redirect,
/// is a later fragment of IPv4 or of an ICMPv6 message, comes from an
/// address that is not a single host's, or goes to a multicast or broadcast
/// address, unless it is an IPv6 packet that is
/// [`TooBig`](IcmpError::TooBig); and when an IPv4 packet that is too big
/// may be fragmented.
/// Also `None` when `source` is of the other IP version. The caller limits
/// how many it sends (RFC 4443 §2.4 (f)).
pub fn icmp_error(error: IcmpError, source: IpAddr, packet: &[u8]) -> Option<Vec<u8>> {
    let Parsed { info, payload, .. } = parse_whole(packet).ok()?;
    let reports_mtu = matches!(error, IcmpError::TooBig { .. }) && info.source.is_ipv6();
    if !is_host(info.source) || !(is_unicast(info.destination) || reports_mtu) {
        return None;
    }
    match (source, info.source) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let payload = payload?;
            let is_query = |t: u8| matches!(t, 0 | 8 | 9 | 10 | 13..=18);
            if info.protocol == ICMP && !payload.first().is_some_and(|t| is_query(*t)) {
                return None;
            }
            let may_fragment = packet[6] & 0x40 == 0;
            let (kind, code, mtu) = match error {
                IcmpError::NoRoute => (3, 0, 0),
                IcmpError::AddressUnreachable => (3, 1, 0),
                IcmpError::Prohibited | IcmpError::SourcePolicy => (3, 13, 0),
                IcmpError::TimeExceeded => (11, 0, 0),
                IcmpError::TooBig { .. } if may_fragment => return None,
                IcmpError::TooBig { mtu } => (3, 4, mtu),
            };
            let quoted = &packet[..packet.len().min(MAX_V4_ERROR - 28)];
            let mut body = Vec::with_capacity(8 + quoted.len());
            body.extend_from_slice(&[kind, code, 0, 0, 0, 0]);
            body.extend_from_slice(&mtu.to_be_bytes());
            body.extend_from_slice(quoted);
            v4_message(from, to, body)
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            // Types below 128 are errors; 137 is a redirect.
            let kind = payload.and_then(|p| p.first());
            if info.protocol == ICMPV6 && !kind.is_some_and(|t| *t >= 128 && *t != 137) {
                return None;
            }
            let (kind, code, mtu) = match error {
                IcmpError::NoRoute => (1, 0, 0),
                IcmpError::Prohibited => (1, 1, 0),
                IcmpError::AddressUnreachable => (1, 3, 0),
                IcmpError::SourcePolicy => (1, 5, 0),
                IcmpError::TimeExceeded => (3, 0, 0),
                IcmpError::TooBig { mtu } => (2, 0, mtu),
            };
            let quoted = &packet[..packet.len().min(MIN_IPV6_MTU - 48)];
            let mut body = Vec::with_capacity(8 + quoted.len());
            body.extend_from_slice(&[kind, code, 0, 0, 0, 0]);
            body.extend_from_slice(&mtu.to_be_bytes());
            body.extend_from_slice(quoted);
            v6_message(from, to, body)
        }
        _ => None,
    }
}

/// An ICMPv6 Echo Request from `source` to all nodes of the link
/// (`ff02::1`) that is [`MIN_IPV6_MTU`] bytes long, with 1232 bytes of data
/// (§7.2). A router that gets no answer
/// ([`is_mtu_probe_reply`]) must take the tunnel down.
pub fn mtu_probe(source: Ipv6Addr, identifier: u16, sequence: u16) -> Vec<u8> {
    let mut body = Vec::with_capacity(MIN_IPV6_MTU - 40);
    body.extend_from_slice(&[V6_ECHO_REQUEST, 0, 0, 0]);
    body.extend_from_slice(&identifier.to_be_bytes());
    body.extend_from_slice(&sequence.to_be_bytes());
    body.resize(MIN_IPV6_MTU - 40, 0);
    v6_message(source, ALL_NODES, body).unwrap_or_default()
}

/// Whether `packet` answers an [`mtu_probe`] with `source` and
/// `identifier`: an ICMPv6 Echo Reply to that address, as long as the
/// probe and with a valid checksum.
pub fn is_mtu_probe_reply(packet: &[u8], source: Ipv6Addr, identifier: u16) -> bool {
    let Ok(Parsed {
        info,
        payload: Some(payload),
        ..
    }) = parse_whole(packet)
    else {
        return false;
    };
    info.protocol == ICMPV6
        && info.destination == IpAddr::V6(source)
        && payload.len() == MIN_IPV6_MTU - 40
        && payload[..2] == [V6_ECHO_REPLY, 0]
        && payload[4..6] == identifier.to_be_bytes()
        && checksum_is_valid(info.source, info.destination, payload)
}

/// The Echo Reply of `address`, an address of this end, to `packet`, if
/// that is an ICMP Echo Request with a valid checksum to `address` or, for
/// IPv6, to all nodes of the link (`ff02::1`), which a tunnel's ends must
/// answer (§7.2).
///
/// [`Link`](super::Link) lets a reply to a link-local address pass, and one
/// to any other address if the peer routes or was assigned it. A peer whose
/// own address is neither still has to get the reply.
pub fn echo_reply(packet: &[u8], address: IpAddr) -> Option<Vec<u8>> {
    let Parsed { info, payload, .. } = parse_whole(packet).ok()?;
    let payload = payload?;
    let (request, reply) = match address {
        IpAddr::V4(_) => ((ICMP, V4_ECHO_REQUEST), V4_ECHO_REPLY),
        IpAddr::V6(_) => ((ICMPV6, V6_ECHO_REQUEST), V6_ECHO_REPLY),
    };
    let for_us = info.destination == address
        || address.is_ipv6() && info.destination == IpAddr::V6(ALL_NODES);
    if !for_us
        || !is_host(info.source)
        || payload.len() < 8
        || (info.protocol, payload[0]) != request
        || payload[1] != 0
        || is_fragment(packet)
        || !checksum_is_valid(info.source, info.destination, payload)
    {
        return None;
    }
    let mut body = payload.to_vec();
    body[..4].copy_from_slice(&[reply, 0, 0, 0]);
    match (address, info.source) {
        (IpAddr::V4(from), IpAddr::V4(to)) => v4_message(from, to, body),
        (IpAddr::V6(from), IpAddr::V6(to)) => v6_message(from, to, body),
        _ => None,
    }
}

/// Whether `addr` can be a single host's address.
fn is_host(addr: IpAddr) -> bool {
    match addr {
        // Neither of "this network" nor of the reserved class E.
        IpAddr::V4(v4) => !v4.is_loopback() && matches!(v4.octets()[0], 1..=223),
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_loopback() && !v6.is_multicast(),
    }
}

/// Whether packets to `addr` go to one host.
fn is_unicast(addr: IpAddr) -> bool {
    !addr.is_multicast() && !matches!(addr, IpAddr::V4(v4) if v4.is_broadcast())
}

/// Whether an IPv4 packet is the first fragment of several. IPv6 ones are
/// told by a checksum that does not cover the rest.
fn is_fragment(packet: &[u8]) -> bool {
    packet[0] >> 4 == 4 && packet[6] & 0x20 != 0
}

/// An IPv4 packet with the ICMP message `body`, whose checksum is filled
/// in; `None` when it is too long for one.
fn v4_message(from: Ipv4Addr, to: Ipv4Addr, mut body: Vec<u8>) -> Option<Vec<u8>> {
    let sum = !fold(sum(&body));
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    let len = u16::try_from(20 + body.len()).ok()?;
    let mut packet = Vec::with_capacity(20 + body.len());
    packet.extend_from_slice(&[0x45, 0]);
    packet.extend_from_slice(&len.to_be_bytes());
    // Identification 0 with don't-fragment set (RFC 6864 §4.1).
    packet.extend_from_slice(&[0, 0, 0x40, 0, HOP_LIMIT, ICMP, 0, 0]);
    packet.extend_from_slice(&from.octets());
    packet.extend_from_slice(&to.octets());
    let sum = !fold(self::sum(&packet));
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(&body);
    Some(packet)
}

/// Like [`v4_message`], for ICMPv6.
fn v6_message(from: Ipv6Addr, to: Ipv6Addr, mut body: Vec<u8>) -> Option<Vec<u8>> {
    let len = u16::try_from(body.len()).ok()?;
    let sum = !fold(sum(&body) + pseudo_header(from, to, body.len()));
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut packet = Vec::with_capacity(40 + body.len());
    packet.extend_from_slice(&[0x60, 0, 0, 0]);
    packet.extend_from_slice(&len.to_be_bytes());
    packet.extend_from_slice(&[ICMPV6, HOP_LIMIT]);
    packet.extend_from_slice(&from.octets());
    packet.extend_from_slice(&to.octets());
    packet.extend_from_slice(&body);
    Some(packet)
}

fn checksum_is_valid(from: IpAddr, to: IpAddr, message: &[u8]) -> bool {
    let pseudo = match (from, to) {
        (IpAddr::V6(from), IpAddr::V6(to)) => pseudo_header(from, to, message.len()),
        // ICMPv4 has none.
        _ => 0,
    };
    fold(sum(message) + pseudo) == 0xffff
}

/// The sum of the IPv6 pseudo-header of ICMPv6 (RFC 8200 §8.1).
fn pseudo_header(from: Ipv6Addr, to: Ipv6Addr, len: usize) -> u32 {
    // An IP packet's payload fits 16 bits.
    let len = u32::from(u16::try_from(len).unwrap_or(u16::MAX));
    sum(&from.octets()) + sum(&to.octets()) + len + u32::from(ICMPV6)
}

/// The sum of the 16-bit words of `data`, padded with zero: below 2^31
/// for an IP packet.
fn sum(data: &[u8]) -> u32 {
    let (words, rest) = data.as_chunks::<2>();
    let words: u32 = words
        .iter()
        .map(|w| u32::from(u16::from_be_bytes(*w)))
        .sum();
    words + rest.first().map_or(0, |b| u32::from(*b) << 8)
}

/// The ones' complement sum (RFC 1071) of a plain sum.
fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // The loop leaves at most 16 bits.
    u16::try_from(sum).unwrap_or(u16::MAX)
}
