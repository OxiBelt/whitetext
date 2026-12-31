//! `datagram_compression_packets`: the parts of HTTP Datagram compression
//! (draft-ietf-masque-http-datagram-compression-02) one by one.
//!
//! A field value or a capsule that parses writes one that parses equal.
//! What templates, derived fields and checksum offload take out of a packet,
//! they put back to the same bytes, and whatever they make of a payload that
//! no sender wrote stays within the limit.

use whitetext_core::capsule::Capsule;
use whitetext_core::datagram_compression::{
    CHECKSUM_CLOSE, Capabilities, ChecksumOffload, ContextCapsule, Definition, DerivedField,
    DerivedFields, Layout, StaticSegment, TEMPLATE_ASSIGN, Template, is_context_capsule,
};

use crate::input::Input;

pub(crate) const LAYOUTS: [Layout; 3] = [Layout::Opaque, Layout::Ip, Layout::Ethernet];
const TCP: u8 = 6;
const UDP: u8 = 17;

/// The `datagram_compression_packets` fuzz target.
pub fn datagram_compression_packets(data: &[u8]) {
    let mut input = Input::new(data);
    match input.choose(3) {
        0 => field(input.rest()),
        1 => {
            let types = CHECKSUM_CLOSE - TEMPLATE_ASSIGN + 2;
            let capsule_type = TEMPLATE_ASSIGN + u64::from(input.byte()) % types;
            capsule(&Capsule::new(capsule_type, input.rest().to_vec()));
        }
        _ => {
            let layout = *input.pick(&LAYOUTS);
            let fields = derived(&mut input);
            let template = template(&mut input);
            let offload = offload(&mut input);
            let max_len = usize::from(input.u16());
            let packet = if input.bool() {
                packet(&mut input, layout)
            } else {
                input.rest().to_vec()
            };
            taken_out(layout, fields, &packet);
            if let Some(template) = &template {
                static_bytes(template, max_len, &packet);
            }
            checksum(offload, layout, &packet);
        }
    }
}

fn field(value: &[u8]) {
    let Ok(capabilities) = Capabilities::parse(value) else {
        return;
    };
    let written = capabilities.to_header_value();
    let mut expected = capabilities;
    if capabilities.max_templates == 0 {
        // Then nobody has to know their segments.
        expected.max_template_segments = 0;
    }
    assert_eq!(Capabilities::parse(written.as_bytes()), Ok(expected));
    assert_eq!(Capabilities::parse_lines([value]), Ok(capabilities));
    // Later members win, so repeating them changes nothing. An empty line
    // would leave a comma without a member.
    let value = value.trim_ascii();
    if !value.is_empty() && !written.as_bytes().is_empty() {
        let twice = Capabilities::parse_lines([value, written.as_bytes()]);
        assert_eq!(twice, Ok(capabilities));
    }
    let limit = usize::try_from(capabilities.mtu.unwrap_or(0)).unwrap_or(0);
    assert!(capabilities.fits(limit));
}

fn capsule(capsule: &Capsule) {
    let read = ContextCapsule::decode(capsule);
    if !is_context_capsule(capsule.capsule_type) {
        assert_eq!(read, Ok(None));
        return;
    }
    let Ok(read) = read else { return };
    let read = read.expect("a type of the extension");
    // Another sender may use more bytes for a number.
    let written = read.to_capsule().expect("what was read can be written");
    assert_eq!(written.capsule_type, capsule.capsule_type);
    assert!(written.value.len() <= capsule.value.len());
    assert_eq!(ContextCapsule::decode(&written), Ok(Some(read)));
}

fn taken_out(layout: Layout, fields: DerivedFields, packet: &[u8]) {
    if let Ok(rest) = fields.remove(layout, packet) {
        let bytes = |field| match field {
            DerivedField::EthernetFcs => 4,
            _ => 2,
        };
        let removed: usize = fields.iter().map(bytes).sum();
        assert_eq!(rest.len() + removed, packet.len());
        assert_eq!(fields.restore(layout, &rest).as_deref(), Ok(packet));
        // A receiver may support more than one way to say it.
        for field in fields.iter() {
            let one = DerivedFields::from([field]);
            assert!(one.remove(layout, packet).is_ok(), "{field:?}");
        }
    }
    // As if it came from the peer. The packet has the fields then, though
    // others in it may be wrong.
    if let Ok(restored) = fields.restore(layout, packet) {
        match fields.remove(layout, &restored) {
            Ok(rest) => assert_eq!(rest, packet),
            // Only since bytes follow the end that the IP header gives.
            Err(_) => assert!(!ends_with_ip(layout, fields, &restored)),
        }
    }
}

/// Whether the length in the IP header reaches the end of `packet`, or the
/// frame check sequence that is one of `fields`.
fn ends_with_ip(layout: Layout, fields: DerivedFields, packet: &[u8]) -> bool {
    let lengths = [
        DerivedField::Ipv4TotalLength,
        DerivedField::Ipv6PayloadLength,
    ];
    lengths.into_iter().any(|length| {
        let mut wanted = fields.intersection(DerivedFields::from([DerivedField::EthernetFcs]));
        wanted.insert(length);
        wanted.remove(layout, packet).is_ok()
    })
}

fn static_bytes(template: &Template, max_len: usize, packet: &[u8]) {
    match template.remove(packet) {
        Ok(rest) => {
            assert_eq!(rest.len() + template.static_len(), packet.len());
            let restored = template.restore(&rest, packet.len());
            assert_eq!(restored.as_deref(), Ok(packet));
            if let Some(less) = packet.len().checked_sub(1) {
                assert!(template.restore(&rest, less).is_err());
            }
        }
        // A packet that has all the bytes fits.
        Err(_) => assert!(template.segments().iter().any(|segment| {
            let rest = usize::try_from(segment.offset).ok();
            let rest = rest.and_then(|at| packet.get(at..));
            rest.is_none_or(|rest| !rest.starts_with(&segment.bytes))
        })),
    }
    if let Ok(restored) = template.restore(packet, max_len) {
        assert!(restored.len() <= max_len);
        assert_eq!(template.remove(&restored).as_deref(), Ok(packet));
    }
}

fn checksum(offload: ChecksumOffload, layout: Layout, packet: &[u8]) {
    let mut sent = packet.to_vec();
    if offload.begin(layout, &mut sent).is_ok() {
        let mut received = sent.clone();
        assert_eq!(offload.complete(layout, &mut received), Ok(()));
        assert_eq!(received, packet);
    } else {
        assert_eq!(sent, packet);
    }
    let _ = offload.complete(layout, &mut sent);
    assert_eq!(sent.len(), packet.len());
}

/// Some of the derived fields.
pub(crate) fn derived(input: &mut Input<'_>) -> DerivedFields {
    let bits = input.u16();
    let fields = DerivedField::ALL.into_iter();
    fields.filter(|field| bits & 1 << field.code() != 0).fold(
        DerivedFields::NONE,
        |mut fields, field| {
            fields.insert(field);
            fields
        },
    )
}

/// A template near the start of packets.
pub(crate) fn template(input: &mut Input<'_>) -> Option<Template> {
    let mut end = 0;
    let segments = (0..input.choose(5)).map(|i| {
        let offset = end + u64::from(input.byte() % 32) + u64::from(i > 0);
        let len = 1 + input.choose(24);
        let mut bytes = input.bytes(len).to_vec();
        bytes.resize(len, 0);
        end = offset + len as u64;
        StaticSegment::new(offset, bytes)
    });
    Template::new(segments.collect()).ok()
}

/// Where a checksum may be: that of UDP or TCP often.
pub(crate) fn offload(input: &mut Input<'_>) -> ChecksumOffload {
    let capsule = |start: u64, at: u64| ChecksumOffload {
        start_offset: start,
        field_offset: at,
    };
    match input.choose(5) {
        0 => capsule(20, 26),
        1 => capsule(20, 36),
        2 => capsule(40, 46),
        3 => capsule(54, 70),
        _ => capsule(input.byte().into(), input.byte().into()),
    }
}

/// A definition of any kind.
pub(crate) fn definition(input: &mut Input<'_>) -> Option<Definition> {
    match input.choose(3) {
        0 => template(input).map(Definition::Template),
        1 => Some(Definition::Derived(derived(input))),
        _ => Some(Definition::Checksum(offload(input))),
    }
}

/// A packet of one of a few flows, whose lengths and checksums are right
/// unless a byte of it is changed, or a bit of a [`Shape`] says otherwise.
pub(crate) fn packet(input: &mut Input<'_>, layout: Layout) -> Vec<u8> {
    let choice = input.byte();
    let flow = choice >> 5;
    let data = input.bytes(usize::from(choice & 0x1f));
    let change = input.choose(4);
    let shape = Shape(if change == 2 { input.byte() } else { 0 });
    let mut packet = match layout {
        Layout::Opaque => [&[data.len() as u8][..], &[flow; 12], data].concat(),
        Layout::Ip => ip(flow, shape, data),
        Layout::Ethernet => {
            let ethertype: &[u8] = match (flow & 1, flow >> 2) {
                (0, 0) => &[0x86, 0xdd],
                (0, _) => &[0x81, 0, 0, 7, 0x86, 0xdd],
                (_, 0) => &[8, 0],
                (_, _) => &[0x81, 0, 0, 7, 8, 0],
            };
            [&[2; 6][..], &[flow; 6], ethertype, &ip(flow, shape, data)].concat()
        }
    };
    if change == 3 {
        let at = usize::from(input.byte()) % packet.len();
        packet[at] ^= input.byte();
    }
    packet
}

/// What is unusual about an IP packet, a bit each.
#[derive(Clone, Copy)]
struct Shape(u8);

impl Shape {
    /// An IPv4 router alert, or IPv6 Destination Options.
    const OPTIONS: u8 = 1;
    /// The first fragment.
    const FRAGMENT: u8 = 2;
    /// A checksum of zero.
    const NO_CHECKSUM: u8 = 4;
    /// Bytes that the IP packet counts and UDP does not (RFC 9868).
    const SURPLUS: u8 = 8;
    /// Bytes after the IP packet.
    const PADDING: u8 = 16;

    fn has(self, bit: u8) -> bool {
        self.0 & bit != 0
    }
}

fn ip(flow: u8, shape: Shape, data: &[u8]) -> Vec<u8> {
    let (v4, udp) = (flow & 1 != 0, flow & 2 != 0);
    let protocol = if udp { UDP } else { TCP };
    let ports = [0xc0, flow, 0x01, 0xbb];
    let (mut segment, checksum_at) = if udp {
        let len = u16::try_from(8 + data.len()).unwrap().to_be_bytes();
        ([&ports[..], &len, &[0, 0], data].concat(), 6)
    } else {
        let rest = [0, 0, 0, 1, 0, 0, 0, 2, 0x50, 0x10, 1, 0, 0, 0, 0, 0];
        ([&ports[..], &rest, data].concat(), 16)
    };
    let len = u16::try_from(segment.len()).unwrap();
    let address = if v4 { &[10; 4][..] } else { &[0x20; 16] };
    let addresses = [address, address].concat();
    let covered = sum(u32::from(protocol) + u32::from(len), &addresses);
    let checksum = match !sum(covered.into(), &segment) {
        0 if udp => 0xffff,
        checksum => checksum,
    };
    if !shape.has(Shape::NO_CHECKSUM) {
        segment[checksum_at..checksum_at + 2].copy_from_slice(&checksum.to_be_bytes());
    }
    if shape.has(Shape::SURPLUS) {
        segment.extend_from_slice(&[1; 5]);
    }
    let (options, fragment) = (shape.has(Shape::OPTIONS), shape.has(Shape::FRAGMENT));
    let len = u16::try_from(segment.len()).unwrap();
    let mut header = if v4 {
        let options: &[u8] = if options { &[0x94, 4, 0, 0] } else { &[] };
        let words = 5 + u8::try_from(options.len() / 4).unwrap();
        let total = (u16::from(words) * 4 + len).to_be_bytes();
        let flags = if fragment { 0x20 } else { 0x40 };
        let first = 0x40 | words;
        let fixed = [
            first, 0, total[0], total[1], 0, 0, flags, 0, 64, protocol, 0, 0,
        ];
        [&fixed[..], &addresses, options].concat()
    } else {
        const DESTINATION_OPTIONS: u8 = 60;
        const FRAGMENT: u8 = 44;
        let mut next = protocol;
        let mut headers = Vec::new();
        if fragment {
            headers = vec![next, 0, 0, 1, 0, 0, 0, flow];
            next = FRAGMENT;
        }
        if options {
            headers = [&[next, 0, 1, 4, 0, 0, 0, 0][..], &headers].concat();
            next = DESTINATION_OPTIONS;
        }
        let len = (len + u16::try_from(headers.len()).unwrap()).to_be_bytes();
        let fixed = [0x60, 0, 0, flow, len[0], len[1], next, 64];
        [&fixed[..], &addresses, &headers].concat()
    };
    if v4 {
        let checksum = !sum(0, &header);
        header[10..12].copy_from_slice(&checksum.to_be_bytes());
    }
    header.extend_from_slice(&segment);
    if shape.has(Shape::PADDING) {
        header.extend_from_slice(&[0; 7]);
    }
    header
}

/// The Internet checksum's sum of `bytes`, on top of `start`.
fn sum(start: u32, bytes: &[u8]) -> u16 {
    let mut sum = start;
    for (i, byte) in bytes.iter().enumerate() {
        sum += u32::from(*byte) << if i % 2 == 0 { 8 } else { 0 };
        sum = (sum & 0xffff) + (sum >> 16);
    }
    u16::try_from((sum & 0xffff) + (sum >> 16)).unwrap()
}
