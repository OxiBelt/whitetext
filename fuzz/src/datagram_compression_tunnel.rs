//! `datagram_compression_tunnel`: both ends of a tunnel with compressed
//! datagrams (draft-ietf-masque-http-datagram-compression-02).
//!
//! The input is a program. A client and a proxy send packets through their
//! [`Compressor`]s, define and close contexts by hand, and read what the
//! other sent whenever the program says, in order, as over a request
//! stream. Whatever crosses on the way, neither end may find a fault with
//! the other's capsules, and every packet has to arrive as it was sent,
//! unless its receiver limits how much packets grow. Capsules and datagrams
//! that no end sent may break the tunnel, but nothing else.

use core::time::Duration;
use std::collections::VecDeque;

use whitetext_core::capsule::Capsule;
use whitetext_core::datagram_compression::{
    CHECKSUM_CLOSE, Capabilities, Compressor, Contexts, Received, TEMPLATE_ASSIGN, Undeliverable,
};

use crate::datagram_compression_packets::{LAYOUTS, definition, derived, packet};
use crate::input::Input;

/// How many operations a program has at most.
const OPS: usize = 256;

enum Sent {
    Capsule(Capsule),
    /// A datagram, and the packet that it holds.
    Datagram(Vec<u8>, Vec<u8>),
}

struct End {
    compressor: Compressor,
    /// What the other end sent and this one has not read.
    incoming: VecDeque<Sent>,
    /// Contexts of its own, defined by hand.
    own: Vec<u64>,
}

/// The `datagram_compression_tunnel` fuzz target.
pub fn datagram_compression_tunnel(data: &[u8]) {
    let mut input = Input::new(data);
    let layout = *input.pick(&LAYOUTS);
    let client = capabilities(&mut input);
    let proxy = capabilities(&mut input);
    let end = |contexts| End {
        compressor: Compressor::new(contexts),
        incoming: VecDeque::new(),
        own: Vec::new(),
    };
    let mut ends = [
        end(Contexts::client(layout, client, proxy)),
        end(Contexts::proxy(layout, proxy, client)),
    ];
    let mut now = Duration::ZERO;
    for _ in 0..OPS {
        if input.is_empty() {
            break;
        }
        let op = input.byte();
        let [first, second] = &mut ends;
        let (end, other) = if op & 0x80 == 0 {
            (first, second)
        } else {
            (second, first)
        };
        match op & 0x7f {
            0..40 => {
                let packet = packet(&mut input, layout);
                send(end, other, packet, now);
            }
            40..80 => read(end, other, now),
            80..90 => now += Duration::from_millis(input.u16().into()),
            90..100 => {
                let next = id(&mut input, &end.own);
                let Some(definition) = definition(&mut input) else {
                    continue;
                };
                let contexts = end.compressor.contexts_mut();
                if let Ok((id, capsule)) = contexts.assign(next, definition) {
                    end.own.push(id);
                    other.incoming.push_back(Sent::Capsule(capsule));
                }
            }
            100..108 => {
                let id = id(&mut input, &end.own);
                let packet = packet(&mut input, layout);
                // Its capsule is on the way before it, acknowledged or not.
                if let Ok(datagram) = end.compressor.contexts().compress(id, &packet) {
                    other.incoming.push_back(Sent::Datagram(datagram, packet));
                }
            }
            108..112 => {
                // One of either end, but only its own is closed.
                let id = u64::from(input.byte());
                if let Some(capsule) = end.compressor.contexts_mut().close(id) {
                    other.incoming.push_back(Sent::Capsule(capsule));
                }
            }
            112..120 => {
                // On copies, since these may break the tunnel.
                let mut broken = end.compressor.clone();
                for _ in 0..=input.choose(3) {
                    let types = CHECKSUM_CLOSE - TEMPLATE_ASSIGN + 1;
                    let capsule_type = TEMPLATE_ASSIGN + u64::from(input.byte()) % types;
                    let capsule = Capsule::new(capsule_type, input.short_field().to_vec());
                    let _ = broken.receive(&capsule, now);
                }
                forged(&mut broken, input.short_field(), now);
            }
            _ => forged(&mut end.compressor, input.short_field(), now),
        }
    }
    // Everything that is left arrives.
    loop {
        let [first, second] = &mut ends;
        read(first, second, now);
        read(second, first, now);
        if first.incoming.is_empty() && second.incoming.is_empty() {
            break;
        }
    }
    // Both ends know the same contexts then.
    for end in &ends {
        assert_eq!(end.compressor.contexts().unacknowledged(), 0);
    }
}

fn send(end: &mut End, other: &mut End, packet: Vec<u8>, now: Duration) {
    let peer = *end.compressor.contexts().peer();
    match end.compressor.pack(&packet, now) {
        Ok(packed) => {
            assert!(peer.fits(packet.len()));
            // A Context ID has up to 8 bytes.
            assert!(packed.datagram.len() <= packet.len() + 8);
            let capsules = packed.capsules.into_iter().map(Sent::Capsule);
            other.incoming.extend(capsules);
            let datagram = Sent::Datagram(packed.datagram, packet);
            other.incoming.push_back(datagram);
        }
        Err(error) => {
            assert!(!peer.fits(packet.len()));
            assert_eq!(Some(error.mtu), peer.mtu);
        }
    }
}

/// `end` reads one thing that `other` sent.
fn read(end: &mut End, other: &mut End, now: Duration) {
    match end.incoming.pop_front() {
        None => {}
        Some(Sent::Capsule(capsule)) => {
            let received = end.compressor.receive(&capsule, now);
            let received = received.expect("capsules of the other end are valid");
            if let Received::Assigned {
                acknowledgement, ..
            } = received.expect("a capsule of the extension")
            {
                other.incoming.push_back(Sent::Capsule(acknowledgement));
            }
        }
        Some(Sent::Datagram(datagram, packet)) => match end.compressor.unpack(&datagram, now) {
            Ok((terminal, received)) => {
                assert_eq!(terminal, 0);
                assert_eq!(*received, packet);
            }
            Err(Undeliverable::RateLimited) => {}
            Err(error) => panic!("{error}"),
        },
    }
}

/// A datagram that no end sent.
fn forged(compressor: &mut Compressor, datagram: &[u8], now: Duration) {
    let mtu = compressor.contexts().local().mtu.unwrap_or(65_535);
    if let Ok((_, packet)) = compressor.unpack(datagram, now) {
        assert!(packet.len() as u64 <= mtu);
    }
}

fn id(input: &mut Input<'_>, own: &[u64]) -> u64 {
    match input.byte() {
        choice if choice & 1 == 0 || own.is_empty() => u64::from(choice >> 6),
        choice => own[usize::from(choice >> 1) % own.len()],
    }
}

fn capabilities(input: &mut Input<'_>) -> Capabilities {
    let flags = input.byte();
    Capabilities {
        max_templates: (flags & 7).into(),
        max_template_segments: (flags >> 3 & 3).into(),
        derived: derived(input),
        checksum: flags & 0x20 != 0,
        mtu: (flags & 0x40 != 0).then(|| u64::from(input.byte())),
    }
}
