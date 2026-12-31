//! `connect_ethernet_link`: one end of an Ethernet tunnel
//! (draft-ietf-masque-connect-ethernet-18 §6, §9.1, §10).
//!
//! The input is a program: the longest capsule value and the MTU (16 bits
//! each), a selector of the source filter, then the data stream of the
//! other end. The link takes exactly the frames that a simple model of it
//! does, with the same header, counts every other one, and what it took
//! arrives unchanged when it is sent again. The text of the addresses reads
//! back.

use whitetext_core::capsule::{DATAGRAM, Decoder, Event, varint};
use whitetext_core::connect_ethernet::{
    DropReason, FrameInfo, Link, MacAddr, Received, SourceFilter, parse_frame,
};

use crate::input::Input;

/// The `connect_ethernet_link` fuzz target.
pub fn connect_ethernet_link(data: &[u8]) {
    let mut input = Input::new(data);
    let max = usize::from(input.u16());
    let mtu = usize::from(input.u16());
    let mut model = Model::new(input.byte(), mtu);
    let mut link = Link::new().sources(model.filter());
    if let Some(mtu) = model.mtu {
        link = link.mtu(mtu);
    }

    let mut decoder = Decoder::new(max);
    decoder.push(input.rest());
    let mut dropped = [0; 3];
    while let Some(event) = decoder.next() {
        let expected = model.receive(&event);
        match (link.receive(event), expected) {
            (Received::Frame(frame, info), Expected::Frame(expected)) => {
                assert_eq!(frame, expected);
                check(&frame, &info);
                again(&link, &frame, &info);
            }
            (Received::Dropped(reason), Expected::Dropped(expected)) => {
                assert_eq!(reason, expected);
                dropped[index(reason)] += 1;
            }
            (Received::Ignored, Expected::Ignored) => {}
            (received, expected) => panic!("{received:?}, expected {expected:?}"),
        }
        let counts = link.dropped();
        let counts = [counts.malformed, counts.oversized, counts.source];
        assert_eq!(counts, dropped);
    }
}

fn index(reason: DropReason) -> usize {
    match reason {
        DropReason::Malformed => 0,
        DropReason::Oversized => 1,
        DropReason::Source => 2,
        _ => panic!("unknown reason"),
    }
}

/// The header of a frame says what its bytes do.
fn check(frame: &[u8], info: &FrameInfo) {
    assert_eq!(info.destination.octets(), frame[..6]);
    assert_eq!(info.source.octets(), frame[6..12]);
    assert_eq!(info.header_len + info.payload_len, frame.len());
    let ether_type = &frame[info.header_len - 2..info.header_len];
    assert_eq!(info.ether_type.to_be_bytes(), ether_type);
    assert_eq!(info.vlan.is_some(), info.header_len > 14);
    if let Some(tag) = info.vlan {
        let control = u16::from(tag.priority) << 13 | u16::from(tag.drop_eligible) << 12 | tag.id;
        assert_eq!(control.to_be_bytes(), frame[14..16]);
        let kind: [u8; 2] = if tag.service {
            [0x88, 0xa8]
        } else {
            [0x81, 0x00]
        };
        assert_eq!(kind, frame[12..14]);
    }
    for address in [info.destination, info.source] {
        assert_eq!(address.to_string().parse(), Ok(address));
    }
}

/// A frame that the link took arrives at another end as it is.
fn again(link: &Link, frame: &[u8], info: &FrameInfo) {
    let mut stream = Vec::new();
    link.send(frame).unwrap().encode(&mut stream).unwrap();
    let mut decoder = Decoder::new(frame.len() + 1);
    decoder.push(&stream);
    let received = Link::new().receive(decoder.next().unwrap());
    assert_eq!(received, Received::Frame(frame.to_vec(), *info));
    assert!(decoder.finish().is_ok());
}

#[derive(Debug)]
enum Expected {
    Frame(Vec<u8>),
    Dropped(DropReason),
    Ignored,
}

/// What the link is to do, written another way.
struct Model {
    mtu: Option<usize>,
    /// The addresses allowed so far.
    seen: Vec<[u8; 6]>,
    /// How many there may be; `None` for any.
    limit: Option<usize>,
}

impl Model {
    fn new(selector: u8, mtu: usize) -> Self {
        let few = usize::from(selector >> 4);
        let (seen, limit) = match selector & 3 {
            0 => (Vec::new(), None),
            1 => (Vec::new(), Some(few)),
            // One of a host, and one of a group, which never counts.
            _ => (vec![[2, 0, 0, 0, 0, 1], [3, 0, 0, 0, 0, 1]], Some(2)),
        };
        Self {
            mtu: (selector & 4 != 0).then_some(mtu),
            seen,
            limit,
        }
    }

    fn filter(&self) -> SourceFilter {
        match self.limit {
            None => SourceFilter::any(),
            Some(limit) if self.seen.is_empty() => SourceFilter::first(limit),
            Some(_) => SourceFilter::only(self.seen.iter().copied().map(MacAddr::new)),
        }
    }

    fn receive(&mut self, event: &Event) -> Expected {
        let value = match event {
            Event::Capsule(capsule) if capsule.capsule_type == DATAGRAM => &capsule.value,
            Event::Skipped { capsule_type, .. } if *capsule_type == DATAGRAM => {
                return Expected::Dropped(DropReason::Oversized);
            }
            _ => return Expected::Ignored,
        };
        let Some((0, context_len)) = varint::decode(value) else {
            return Expected::Ignored;
        };
        let frame = &value[context_len..];
        let mut header = 14;
        for _ in 0..2 {
            if let Some([0x81, 0x00] | [0x88, 0xa8]) = frame.get(header - 2..header) {
                header += 4;
            }
        }
        if frame.len() < header {
            assert!(parse_frame(frame).is_err());
            return Expected::Dropped(DropReason::Malformed);
        }
        if self.mtu.is_some_and(|mtu| frame.len() - header > mtu) {
            return Expected::Dropped(DropReason::Oversized);
        }
        let source: [u8; 6] = frame[6..12].try_into().unwrap();
        if !self.allows(source) {
            return Expected::Dropped(DropReason::Source);
        }
        Expected::Frame(frame.to_vec())
    }

    fn allows(&mut self, source: [u8; 6]) -> bool {
        if source[0] % 2 == 1 {
            return false;
        }
        let Some(limit) = self.limit else {
            return true;
        };
        if self.seen.contains(&source) {
            return true;
        }
        if self.seen.len() == limit {
            return false;
        }
        self.seen.push(source);
        true
    }
}
