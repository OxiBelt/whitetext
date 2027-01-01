use alloc::vec;
use alloc::vec::Vec;

use super::checksum::{frame_check_sequence, sum};
use super::tests::{hex, ipv6_template};
use super::*;

/// The packet of figure 14: TCP over IPv6, without data. The checksum there,
/// 0x8f6b, is not the one of this packet, which is 0x87b1.
pub(super) fn draft_packet() -> Vec<u8> {
    hex(
        "6004bcde 00200679 20010db885a3000000008a2e03707334 20010db8a42b000000007c3a143a1529
         0050d475 6caa4bd7 9b16794e 8010041e 87b10000 0101080a 119a5db3 d9b4d48d",
    )
}

/// The one's complement checksum of `parts`, computed the slow way.
fn checksum(parts: &[&[u8]]) -> u16 {
    let bytes = parts.concat();
    let mut sum = 0u32;
    for (i, byte) in bytes.iter().enumerate() {
        sum += u32::from(*byte) << if i % 2 == 0 { 8 } else { 0 };
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// UDP or TCP with `data` over IPv4 or IPv6, `extra` being IPv4 options
/// or IPv6 extension headers, with valid lengths and checksums.
pub(super) fn packet(v4: bool, udp: bool, extra: &[u8], data: &[u8]) -> Vec<u8> {
    let protocol = if udp { 17 } else { 6 };
    let mut segment = if udp {
        hex("c1991151 0000 0000")
    } else {
        hex("0050d475 6caa4bd7 9b16794e 5010041e 0000 0000")
    };
    segment.extend_from_slice(data);
    let len = (segment.len() as u16).to_be_bytes();
    if udp {
        segment[4..6].copy_from_slice(&len);
    }
    let addresses = if v4 {
        hex("c0000201 c0000202")
    } else {
        hex("20010db885a3000000008a2e03707334 20010db8a42b000000007c3a143a1529")
    };
    let mut sum = checksum(&[&addresses, &[0, protocol], &len, &segment]);
    if sum == 0 && udp {
        sum = 0xffff;
    }
    let at = if udp { 6 } else { 16 };
    segment[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    let mut packet = if v4 {
        let mut header = hex("4502 0000 1234 4000 40 00 0000");
        header[0] += (extra.len() / 4) as u8;
        header[9] = protocol;
        let len = (20 + extra.len() + segment.len()) as u16;
        header[2..4].copy_from_slice(&len.to_be_bytes());
        header.extend_from_slice(&addresses);
        header.extend_from_slice(extra);
        let sum = checksum(&[&header]);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
        header
    } else {
        let mut header = hex("6012bcde 0000 00 79");
        let len = (extra.len() + segment.len()) as u16;
        header[4..6].copy_from_slice(&len.to_be_bytes());
        header[6] = if extra.is_empty() { protocol } else { 60 };
        header.extend_from_slice(&addresses);
        header.extend_from_slice(extra);
        header
    };
    packet.extend_from_slice(&segment);
    packet
}

/// Every field that a packet of [`packet`] has.
fn all_fields(v4: bool, udp: bool) -> DerivedFields {
    use DerivedField::*;
    DerivedFields::of(match (v4, udp) {
        (true, true) => &[
            Ipv4TotalLength,
            Ipv4HeaderChecksum,
            Ipv4UdpLength,
            Ipv4UdpChecksum,
        ],
        (true, false) => &[Ipv4TotalLength, Ipv4HeaderChecksum, Ipv4TcpChecksum],
        (false, true) => &[Ipv6PayloadLength, Ipv6UdpLength, Ipv6UdpChecksum],
        (false, false) => &[Ipv6PayloadLength, Ipv6TcpChecksum],
    })
}

/// The packets of every kind with their fields, for `data`.
fn packets(data: &[u8]) -> Vec<(Vec<u8>, DerivedFields)> {
    let mut all = Vec::new();
    for v4 in [true, false] {
        for udp in [true, false] {
            // An IPv4 router alert; two Destination Options headers.
            let extra = if v4 {
                hex("94040000")
            } else {
                let last = if udp { "11" } else { "06" };
                [hex("3c00010400000000"), hex(last), hex("00010400000000")].concat()
            };
            for extra in [&[][..], &extra] {
                all.push((packet(v4, udp, extra, data), all_fields(v4, udp)));
            }
        }
    }
    all
}

/// Every subset of `fields`.
fn subsets(fields: DerivedFields) -> impl Iterator<Item = DerivedFields> {
    let fields: Vec<_> = fields.iter().collect();
    (0u32..1 << fields.len()).map(move |bits| {
        let chosen = fields.iter().enumerate();
        let chosen = chosen.filter(|(i, _)| bits & (1 << i) != 0);
        chosen.map(|(_, field)| *field).collect()
    })
}

#[test]
fn draft_example_over_ipv6() {
    // §7.1: the sender goes through the chain, and the receiver back.
    let packet = draft_packet();
    let offload = ChecksumOffload {
        field_offset: 56,
        start_offset: 40,
    };
    let length = DerivedFields::from([DerivedField::Ipv6PayloadLength]);
    let mut image = packet.clone();
    offload.begin(Layout::Ip, &mut image).unwrap();
    // The folded sum of the pseudo-header, not complemented.
    let pseudo = !checksum(&[&packet[8..40], &[0, 0, 0, 32, 0, 0, 0, 6]]);
    assert_eq!(image[56..58], pseudo.to_be_bytes());
    let image = length.remove(Layout::Ip, &image).unwrap();
    let payload = ipv6_template().remove(&image).unwrap();
    assert_eq!(payload.len(), packet.len() - 50, "50 bytes are removed");

    let image = ipv6_template().restore(&payload, 1500).unwrap();
    let mut restored = length.restore(Layout::Ip, &image).unwrap();
    offload.complete(Layout::Ip, &mut restored).unwrap();
    assert_eq!(restored, packet);
}

#[test]
fn draft_example_over_ethernet() {
    // §7.2: UDP over IPv4 with 1200 bytes of data.
    let ethernet = hex("00005E005301 00005E005302 0800");
    let ip = packet(true, true, &[], &[7; 1200]);
    let mut frame = [ethernet, ip].concat();
    // The header of figure 19, whose checksum is given.
    frame[18..20].copy_from_slice(&[0, 0]);
    frame[24..26].copy_from_slice(&[0xb2, 0x1b]);
    let fields = all_fields(true, true);
    let image = fields.remove(Layout::Ethernet, &frame).unwrap();
    let head = hex("00005E00530100005E00530208004502000040004011c0000201c0000202c1991151");
    let template = Template::new(vec![StaticSegment::new(0, head)]).unwrap();
    let payload = template.remove(&image).unwrap();
    assert_eq!(payload, [7; 1200]);
    let image = template.restore(&payload, 1500).unwrap();
    assert_eq!(fields.restore(Layout::Ethernet, &image).unwrap(), frame);
}

#[test]
fn every_set_of_fields_comes_back() {
    for data in [&b""[..], b"a", b"some data", &[0xff; 1301]] {
        for (packet, all) in packets(data) {
            for fields in subsets(all) {
                let image = fields.remove(Layout::Ip, &packet).unwrap();
                assert_eq!(image.len(), packet.len() - 2 * fields.iter().count());
                assert_eq!(fields.restore(Layout::Ip, &image).unwrap(), packet);
                for len in 0..image.len().min(100) {
                    // Whatever this gives, it does not panic.
                    let _ = fields.restore(Layout::Ip, &image[..len]);
                }
            }
        }
    }
}

#[test]
fn frames_with_and_without_a_tag() {
    for (v4, header) in [
        (true, "00005E00530100005E0053020800"),
        (true, "00005E00530100005E005302810020010800"),
        (false, "00005E00530100005E00530286dd"),
        (false, "00005E00530100005E0053028100200186dd"),
    ] {
        let packet = packet(v4, true, &[], b"data");
        let mut frame = [hex(header), packet.clone()].concat();
        let fields = all_fields(v4, true);
        let without_fcs = fields.remove(Layout::Ethernet, &frame).unwrap();
        let restored = fields.restore(Layout::Ethernet, &without_fcs).unwrap();
        assert_eq!(restored, frame);
        // The other version, and no IP packet where one should be.
        let other = all_fields(!v4, true);
        assert!(other.remove(Layout::Ethernet, &frame).is_err());
        assert!(fields.remove(Layout::Ethernet, &packet).is_err());

        let fcs = frame_check_sequence(&frame);
        frame.extend_from_slice(&fcs);
        // The IP packet does not go to the end of the frame, unless the
        // frame check sequence is derived too.
        assert!(fields.remove(Layout::Ethernet, &frame).is_err());
        let mut all = fields;
        all.insert(DerivedField::EthernetFcs);
        let image = all.remove(Layout::Ethernet, &frame).unwrap();
        assert_eq!(image, without_fcs);
        assert_eq!(all.restore(Layout::Ethernet, &image).unwrap(), frame);
        // It is not derived for IP packets.
        assert!(
            all.remove(Layout::Ip, &frame[frame.len() - packet.len()..])
                .is_err()
        );
    }
}

#[test]
fn frame_check_sequences() {
    // The check value of CRC-32/ISO-HDLC, lowest byte first.
    assert_eq!(frame_check_sequence(b"123456789"), [0x26, 0x39, 0xf4, 0xcb]);
    let fcs = DerivedFields::from([DerivedField::EthernetFcs]);
    assert!(fcs.remove(Layout::Ethernet, &[0; 17]).is_err());
    assert!(fcs.restore(Layout::Ethernet, &[0; 13]).is_err());
    assert_eq!(fcs.restore(Layout::Ethernet, &[0; 14]).unwrap().len(), 18);
}

/// Refused by the sender for `fields`, though right for the others.
#[track_caller]
fn refused(packet: &[u8], fields: &[DerivedField]) {
    let result = DerivedFields::of(fields).remove(Layout::Ip, packet);
    assert_eq!(result, Err(Unprocessable));
}

#[test]
fn values_that_the_receiver_would_not_compute() {
    use DerivedField::*;
    // Whatever byte is wrong, the receiver gets the same packet, if any.
    for (packet, all) in packets(b"data") {
        for at in 0..packet.len() {
            let mut wrong = packet.clone();
            wrong[at] ^= 1;
            if let Ok(image) = all.remove(Layout::Ip, &wrong) {
                assert_eq!(all.restore(Layout::Ip, &image).unwrap(), wrong);
            }
        }
        let mut wrong = packet.clone();
        *wrong.last_mut().unwrap() ^= 1;
        assert!(all.remove(Layout::Ip, &wrong).is_err(), "a wrong checksum");
    }
    // No UDP checksum (§6.8.1).
    let mut udp = packet(true, true, &[], b"data");
    udp[26..28].fill(0);
    refused(&udp, &[Ipv4UdpChecksum]);
    assert!(
        DerivedFields::from([Ipv4UdpLength])
            .remove(Layout::Ip, &udp)
            .is_ok()
    );
    // UDP options after the data (§6.5).
    let mut udp = packet(false, true, &[], b"data");
    udp.extend_from_slice(b"option");
    udp[5] += 6;
    refused(&udp, &[Ipv6UdpLength]);
    let checksum = DerivedFields::from([Ipv6UdpChecksum]);
    let image = checksum.remove(Layout::Ip, &udp).unwrap();
    assert_eq!(checksum.restore(Layout::Ip, &image).unwrap(), udp);
    // Bytes after the IP packet, which a receiver may count.
    for v4 in [true, false] {
        let udp = [packet(v4, true, &[], b"data"), vec![0; 3]].concat();
        let tcp = [packet(v4, false, &[], b"data"), vec![0; 3]].concat();
        refused(&udp, &[if v4 { Ipv4UdpLength } else { Ipv6UdpLength }]);
        refused(&tcp, &[if v4 { Ipv4TcpChecksum } else { Ipv6TcpChecksum }]);
        let checksum = DerivedFields::from([if v4 { Ipv4UdpChecksum } else { Ipv6UdpChecksum }]);
        let image = checksum.remove(Layout::Ip, &udp).unwrap();
        assert_eq!(checksum.restore(Layout::Ip, &image).unwrap(), udp);
    }
    // The header checksum covers the length, whatever that is (§6.6).
    let mut wrong = packet(true, true, &[], b"data");
    wrong[2] = 1;
    let sum = self::checksum(&[&wrong[..10], &wrong[12..20]]);
    wrong[10..12].copy_from_slice(&sum.to_be_bytes());
    let header = DerivedFields::from([Ipv4HeaderChecksum]);
    let image = header.remove(Layout::Ip, &wrong).unwrap();
    assert_eq!(header.restore(Layout::Ip, &image).unwrap(), wrong);
    refused(&wrong, &[Ipv4HeaderChecksum, Ipv4UdpChecksum]);
    // A jumbogram (§6.4).
    let mut jumbo = packet(false, true, &[], b"data");
    jumbo[4..6].fill(0);
    refused(&jumbo, &[Ipv6PayloadLength]);
    refused(&jumbo, &[Ipv6UdpLength]);
}

#[test]
fn packets_without_the_fields() {
    use DerivedField::*;
    let v4 = packet(true, true, &[], b"data");
    refused(&v4, &[Ipv6PayloadLength]);
    refused(&v4, &[Ipv4TcpChecksum]);
    refused(&v4, &[Ipv4UdpLength, Ipv4TcpChecksum]);
    refused(&v4, &[Ipv4TotalLength, Ipv6PayloadLength]);
    refused(&v4[..27], &[Ipv4UdpLength]);
    refused(&[], &[Ipv4TotalLength]);
    let length = DerivedFields::from([Ipv4TotalLength]);
    assert!(length.remove(Layout::Opaque, &v4).is_err());
    // Fragments (§6.2.2): more follow, or it is not the first one.
    for (at, bits) in [(6, 0x20), (7, 1)] {
        let mut fragment = v4.clone();
        fragment[at] |= bits;
        refused(&fragment, &[Ipv4UdpLength]);
        assert!(length.remove(Layout::Ip, &fragment).is_ok());
    }
    let v6 = packet(false, true, &hex("1100000000000000"), b"data");
    for (header, passes) in [
        // Destination Options, Fragment and an experimental header.
        (60, true),
        (44, false),
        (253, false),
    ] {
        let mut packet = v6.clone();
        packet[6] = header;
        let udp = DerivedFields::from([Ipv6UdpLength]);
        assert_eq!(udp.remove(Layout::Ip, &packet).is_ok(), passes, "{header}");
    }
    // An IHL below the minimum, and beyond the packet.
    for ihl in [4, 15] {
        let mut header = v4.clone();
        header[0] = 0x40 | ihl;
        refused(&header[..40.min(header.len())], &[Ipv4HeaderChecksum]);
    }
    // A TCP Data Offset below the minimum, and beyond the segment.
    for offset in [0x40, 0x60] {
        let mut tcp = packet(true, false, &[], &[]);
        tcp[32] = offset;
        refused(&tcp, &[Ipv4TcpChecksum]);
    }
}

#[test]
fn checksums_of_zero() {
    // Data that makes the UDP checksum come out as zero.
    let mut udp = packet(true, true, &[], &[0, 0]);
    let checksum = [udp[26], udp[27]];
    udp[28..30].copy_from_slice(&checksum);
    udp[26..28].fill(0xff);
    let derived = DerivedFields::from([DerivedField::Ipv4UdpChecksum]);
    let image = derived.remove(Layout::Ip, &udp).unwrap();
    assert_eq!(derived.restore(Layout::Ip, &image).unwrap(), udp);
    let offload = ChecksumOffload {
        field_offset: 26,
        start_offset: 20,
    };
    let mut partial = udp.clone();
    offload.begin(Layout::Ip, &mut partial).unwrap();
    offload.complete(Layout::Ip, &mut partial).unwrap();
    assert_eq!(partial, udp);
    // Zero means that there is none, which the receiver would not write.
    udp[26..28].fill(0);
    let mut none = udp.clone();
    assert_eq!(offload.begin(Layout::Ip, &mut none), Err(Unprocessable));
    assert_eq!(none, udp, "left as it was");
}

#[test]
fn checksum_offload() {
    for data in [&b""[..], b"a", b"some data"] {
        for (packet, fields) in packets(data) {
            let checksum = fields
                .iter()
                .find(|f| DerivedFields::from([*f]).has_transport_checksum());
            let image = DerivedFields::from([checksum.unwrap()]).remove(Layout::Ip, &packet);
            assert!(image.is_ok());
            let v4 = packet[0] >> 4 == 4;
            let start = if v4 {
                usize::from(packet[0] & 15) * 4
            } else if packet[6] == 60 {
                56
            } else {
                40
            };
            let udp = fields.contains(DerivedField::Ipv4UdpLength)
                || fields.contains(DerivedField::Ipv6UdpLength);
            let field = start + if udp { 6 } else { 16 };
            let offload = ChecksumOffload {
                field_offset: field as u64,
                start_offset: start as u64,
            };
            // A wrong checksum stays as wrong as it was.
            for flipped in [0, 0x10] {
                let mut packet = packet.clone();
                packet[field] ^= flipped;
                let mut partial = packet.clone();
                offload.begin(Layout::Ip, &mut partial).unwrap();
                offload.complete(Layout::Ip, &mut partial).unwrap();
                assert_eq!(partial, packet);
            }
        }
    }
    // Offsets beyond the packet (§5.2.3).
    for (field_offset, start_offset, fits) in [(8, 10, true), (9, 1, false), (0, 11, false)] {
        let offload = ChecksumOffload {
            field_offset,
            start_offset,
        };
        let done = offload.complete(Layout::Opaque, &mut [1; 10]);
        assert_eq!(done.is_ok(), fits, "{field_offset} {start_offset}");
    }
    // Nothing but zeros: the sum is zero, and the checksum all ones.
    let all = ChecksumOffload {
        field_offset: 1,
        start_offset: 1,
    };
    let mut zeros = [0; 4];
    all.complete(Layout::Opaque, &mut zeros).unwrap();
    assert_eq!(zeros, [0, 0xff, 0xff, 0]);
}

#[test]
fn templates_fill_the_gaps() {
    let template = Template::new(vec![
        StaticSegment::new(1, b"BC".to_vec()),
        StaticSegment::new(5, b"F".to_vec()),
    ])
    .unwrap();
    for (packet, payload) in [(&b"aBCdeF"[..], &b"ade"[..]), (b"aBCdeFgh", b"adegh")] {
        assert_eq!(template.remove(packet).unwrap(), payload);
        assert_eq!(template.restore(payload, packet.len()).unwrap(), packet);
        assert!(template.restore(payload, packet.len() - 1).is_err());
    }
    assert!(template.restore(b"ad", 100).is_err(), "a gap is left");
    for other in [&b"aBCde"[..], b"aBXdeF", b"aB", b""] {
        assert!(template.remove(other).is_err());
    }
    // A segment without bytes only asks for a length.
    let empty = Template::new(vec![StaticSegment::new(3, vec![])]).unwrap();
    assert_eq!(empty.remove(b"abc").unwrap(), b"abc");
    assert!(empty.remove(b"ab").is_err() && empty.restore(b"ab", 9).is_err());
    let far = Template::new(vec![StaticSegment::new(1 << 60, vec![1])]).unwrap();
    assert!(far.remove(b"ab").is_err() && far.restore(b"ab", usize::MAX).is_err());
}

#[test]
fn sums_of_any_length() {
    let data: Vec<u8> = (0..=255).cycle().take(999).collect();
    for len in 0..data.len() {
        assert_eq!(!sum(&data[..len]), checksum(&[&data[..len]]), "{len}");
    }
    assert_eq!(sum(&vec![0xff; 1 << 16]), 0xffff);
}
