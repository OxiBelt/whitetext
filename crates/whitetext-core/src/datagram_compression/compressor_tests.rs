use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;

use super::packet_tests::packet;
use super::*;
use crate::capsule::{Capsule, varint};

const NOW: Duration = Duration::ZERO;

/// Two ends of a tunnel, which move capsules at once.
struct Tunnel {
    client: Compressor,
    proxy: Compressor,
}

impl Tunnel {
    /// A tunnel whose proxy takes `proxy`.
    fn new(layout: Layout, proxy: Capabilities) -> Self {
        let client = Capabilities::default();
        Self {
            client: Compressor::new(Contexts::client(layout, client, proxy)),
            proxy: Compressor::new(Contexts::proxy(layout, proxy, client)),
        }
    }

    /// Sends `packet` to the proxy, which must get it unchanged: the length
    /// of the payload of its datagram.
    #[track_caller]
    fn send(&mut self, packet: &[u8], now: Duration) -> usize {
        let packed = self.client.pack(packet, now).unwrap();
        for capsule in &packed.capsules {
            let received = self.proxy.receive(capsule, now).unwrap();
            if let Some(Received::Assigned {
                acknowledgement, ..
            }) = received
            {
                self.client.receive(&acknowledgement, now).unwrap();
            }
        }
        let (terminal, received) = self.proxy.unpack(&packed.datagram, now).unwrap();
        assert_eq!((terminal, &*received), (0, packet));
        let (_, id_len) = varint::decode(&packed.datagram).unwrap();
        packed.datagram.len() - id_len
    }

    /// Sends `packet` until it no longer gets shorter.
    #[track_caller]
    fn settle(&mut self, packet: &[u8], now: Duration) -> usize {
        (0..10).map(|_| self.send(packet, now)).last().unwrap()
    }
}

fn takes(layout: Layout) -> Capabilities {
    Capabilities::recommended(layout)
}

/// A UDP packet over IPv4 from `port`.
fn from_port(port: u16) -> Vec<u8> {
    let mut packet = packet(true, true, &[], &[]);
    // The data, or it would take the checksum with it.
    packet[20..22].copy_from_slice(&port.to_be_bytes());
    let old = u16::from_be_bytes([packet[26], packet[27]]);
    let mut sum = u32::from(!old) + u32::from(!0xc199u16) + u32::from(port);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[26..28].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet
}

#[test]
fn flows_lose_their_headers() {
    for (v4, udp, left) in [
        // DSCP and ECN, the identification and the flags.
        (true, true, 5),
        // These, and the TCP header without ports and checksum.
        (true, false, 5 + 14),
        // The version, the traffic class and the flow label.
        (false, true, 4),
        (false, false, 4 + 14),
    ] {
        let mut tunnel = Tunnel::new(Layout::Ip, takes(Layout::Ip));
        for data in [&b"some data"[..], b"other", &[7; 1200]] {
            let packet = packet(v4, udp, &[], data);
            let len = tunnel.settle(&packet, NOW);
            assert_eq!(len, left + data.len(), "{v4} {udp}");
        }
        // One template for all of them, on one context for the fields.
        let contexts = tunnel.client.contexts();
        assert!(contexts.is_open(4) && !contexts.is_open(6));
    }
}

#[test]
fn ethernet_frames_lose_theirs() {
    let header = |tail: &[u8]| [&[2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2][..], tail].concat();
    let ip = packet(false, true, &[], b"data");
    for tail in [&[0x86, 0xdd][..], &[0x81, 0, 0, 5, 0x86, 0xdd]] {
        let mut tunnel = Tunnel::new(Layout::Ethernet, takes(Layout::Ethernet));
        let frame = [header(tail), ip.clone()].concat();
        assert_eq!(tunnel.settle(&frame, NOW), 4 + 4);
    }
    // Other protocols keep all but the header.
    let mut tunnel = Tunnel::new(Layout::Ethernet, takes(Layout::Ethernet));
    let arp = [header(&[0x08, 0x06]), vec![1; 28]].concat();
    assert_eq!(tunnel.settle(&arp, NOW), 28);
    // Padding is no part of the IP packet, so its length stays.
    let mut padded = [header(&[0x86, 0xdd]), ip].concat();
    padded.extend_from_slice(&[0; 6]);
    assert!(tunnel.settle(&padded, NOW) < padded.len() - 14);
}

#[test]
fn anything_arrives_as_it_was() {
    let mut tunnel = Tunnel::new(Layout::Ip, takes(Layout::Ip));
    let mut packets = vec![vec![], vec![0x45], vec![0x60; 40], vec![0; 100]];
    for v4 in [true, false] {
        for udp in [true, false] {
            let whole = packet(v4, udp, &[], b"data");
            packets.extend((0..whole.len()).step_by(3).map(|len| whole[..len].to_vec()));
            for at in 0..whole.len() {
                let mut wrong = whole.clone();
                wrong[at] ^= 0x21;
                packets.push(wrong);
            }
        }
    }
    for packet in &packets {
        tunnel.settle(packet, NOW);
    }
}

#[test]
fn only_what_the_peer_takes() {
    let packet = packet(true, true, &[], b"data");
    let none = Capabilities::default();
    let with = |max_templates, max_template_segments, derived| Capabilities {
        max_templates,
        max_template_segments,
        derived,
        ..none
    };
    let length = DerivedFields::from([DerivedField::Ipv4TotalLength]);
    for (proxy, removed) in [
        (none, 0),
        (with(0, 0, DerivedFields::IP), 8),
        (with(0, 0, length), 2),
        (with(1, 0, DerivedFields::NONE), 15),
        (with(1, 0, DerivedFields::IP), 8 + 15),
        // The longest segment: the protocol, addresses and ports.
        (with(1, 1, DerivedFields::IP), 8 + 14),
        (with(1, 1, DerivedFields::NONE), 12),
    ] {
        let mut tunnel = Tunnel::new(Layout::Ip, proxy);
        assert_eq!(tunnel.settle(&packet, NOW), packet.len() - removed);
    }
    let small = Capabilities {
        mtu: Some(100),
        ..takes(Layout::Ip)
    };
    let mut tunnel = Tunnel::new(Layout::Ip, small);
    assert_eq!(
        tunnel.client.pack(&[0; 101], NOW),
        Err(PacketTooLong { mtu: 100 })
    );
    tunnel.send(&[0; 100], NOW);
}

#[test]
fn contexts_wait_for_their_acknowledgement() {
    let mut tunnel = Tunnel::new(Layout::Ip, takes(Layout::Ip));
    let packet = packet(true, true, &[], b"data");
    let mut capsules = Vec::new();
    for _ in 0..5 {
        let packed = tunnel.client.pack(&packet, NOW).unwrap();
        assert_eq!(packed.datagram[0], 0);
        capsules.extend(packed.capsules);
    }
    let types: Vec<_> = capsules.iter().map(|c| c.capsule_type).collect();
    assert_eq!(types, [DERIVED_ASSIGN, TEMPLATE_ASSIGN]);
    // Flows get no more contexts while eight are on their way.
    let mut assigned = capsules.len();
    for port in 0..20 {
        for _ in 0..3 {
            let packed = tunnel.client.pack(&from_port(port), NOW).unwrap();
            assigned += packed.capsules.len();
        }
    }
    assert_eq!(assigned, 8);
}

#[test]
fn idle_templates_make_room() {
    let two = Capabilities {
        max_templates: 2,
        ..takes(Layout::Ip)
    };
    let mut tunnel = Tunnel::new(Layout::Ip, two);
    let at = Duration::from_secs;
    let short = tunnel.settle(&from_port(1), at(0));
    assert_eq!(short, 5);
    assert_eq!(tunnel.settle(&from_port(2), at(2)), short);
    assert_eq!(tunnel.settle(&from_port(3), at(4)), short + 15);
    // The first one has been idle for five seconds.
    assert_eq!(tunnel.settle(&from_port(3), at(5)), short);
    assert_eq!(tunnel.settle(&from_port(2), at(5)), short);
    assert_eq!(tunnel.settle(&from_port(1), at(5)), short + 15);
    assert_eq!(tunnel.settle(&from_port(1), at(10)), short);
}

#[test]
fn a_peer_that_closes_contexts_gets_no_more() {
    let mut tunnel = Tunnel::new(Layout::Ip, takes(Layout::Ip));
    let packet = packet(true, true, &[], b"data");
    let mut closed = 0;
    for _ in 0..100 {
        let packed = tunnel.client.pack(&packet, NOW).unwrap();
        // A template goes with the context that it leads to.
        closed += u32::from(!packed.capsules.is_empty());
        for capsule in packed.capsules {
            let Ok(Some(ContextCapsule::Assign {
                context_id,
                definition,
                ..
            })) = ContextCapsule::decode(&capsule)
            else {
                panic!("{capsule:?}");
            };
            let kind = definition.kind();
            let close = ContextCapsule::Close { kind, context_id };
            let close = close.to_capsule().unwrap();
            tunnel.client.receive(&close, NOW).unwrap();
        }
    }
    assert_eq!(closed, 8);
}

#[test]
fn payloads_with_a_common_part() {
    let mut tunnel = Tunnel::new(Layout::Opaque, takes(Layout::Opaque));
    // Like QUIC: a changing byte, a connection ID and what is encrypted.
    let payload = |i: u8, id: &[u8]| {
        let rest = (0..30).map(|n| i.wrapping_mul(31).wrapping_add(n * 7));
        [&[i | 0x40][..], id, &rest.collect::<Vec<_>>()].concat()
    };
    let lens: Vec<_> = (0..20)
        .map(|i| tunnel.send(&payload(i, b"connection"), NOW))
        .collect();
    assert_eq!(lens[..8], [41; 8]);
    assert_eq!(lens[8..], [31; 12]);
    // Payloads that have no such part, or are too short for it, go whole.
    assert_eq!(tunnel.send(b"@connecti", NOW), 9);
    for i in 0..20 {
        assert_eq!(tunnel.send(&payload(i, b""), NOW), 31);
    }
    // Another connection.
    let lens = (0..20).map(|i| tunnel.send(&payload(i, b"another-one"), NOW));
    assert_eq!(lens.last(), Some(31));
    assert_eq!(tunnel.send(&payload(1, b"connection"), NOW), 31);
}

#[test]
fn datagrams_without_a_context() {
    let mut tunnel = Tunnel::new(Layout::Ip, takes(Layout::Ip));
    let unknown = Err(Undeliverable::UnknownContext);
    assert_eq!(tunnel.proxy.unpack(&[], NOW), unknown);
    assert_eq!(tunnel.proxy.unpack(&[0x40], NOW), unknown);
    assert_eq!(tunnel.proxy.unpack(&[2, 1, 2], NOW), unknown);
    let other = Capsule::new(0x2a, vec![]);
    assert_eq!(tunnel.proxy.receive(&other, NOW), Ok(None));
}

#[test]
fn ends_agree_on_what_each_takes() {
    let headers = |compression: DatagramCompression, layout| {
        let mut headers = crate::HeaderMap::new();
        compression.offer(layout, &mut headers);
        // It replaces the field.
        compression.offer(layout, &mut headers);
        let lines = headers.get_all(crate::HeaderName::HTTP_DATAGRAM_CONTEXTS);
        assert!(lines.count() <= 1);
        headers
    };
    let both = DatagramCompression::new();
    let recommended = Capabilities::recommended;
    for layout in [Layout::Opaque, Layout::Ip, Layout::Ethernet] {
        let client = both.client(layout, &headers(both, layout));
        assert_eq!(*client.contexts().local(), recommended(layout));
        assert_eq!(*client.contexts().peer(), recommended(layout));
    }
    // Fields that UDP payloads do not have.
    let all = both.accept(recommended(Layout::Ethernet));
    let opaque = recommended(Layout::Opaque);
    assert_eq!(all.capabilities(Layout::Opaque), opaque);
    let proxy = both.proxy(Layout::Opaque, &headers(both, Layout::Ip));
    assert_eq!(*proxy.contexts().peer(), opaque);
    // Without compression, the limit of the peer stays.
    let mtu = Capabilities {
        mtu: Some(1400),
        ..Capabilities::default()
    };
    let limited = both.accept(Capabilities {
        mtu: Some(1400),
        ..recommended(Layout::Ip)
    });
    let proxy = both.compress(false);
    let proxy = proxy.proxy(Layout::Ip, &headers(limited, Layout::Ip));
    assert_eq!(*proxy.contexts().peer(), mtu);
    assert_eq!(*proxy.contexts().local(), recommended(Layout::Ip));
    // Nothing to say.
    let none = both.accept(Capabilities::default());
    assert!(headers(none, Layout::Ip).is_empty());
}
