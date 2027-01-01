use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::capsule::{Capsule, varint};
use crate::{HeaderMap, HeaderName, HeaderValue};

pub(super) fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| char::from(b).to_digit(16).unwrap() as u8)
        .collect();
    digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect()
}

/// The template of §7.1 (figure 18).
pub(super) fn ipv6_template() -> Template {
    Template::new(vec![
        StaticSegment::new(
            0,
            hex("6004bcde067920010db885a3000000008a2e0370733420010db8a42b000000007c3a143a15290050d475"),
        ),
        StaticSegment::new(56, hex("00000101080a")),
    ])
    .unwrap()
}

fn assign(context_id: u64, next_context_id: u64, definition: Definition) -> ContextCapsule {
    ContextCapsule::Assign {
        context_id,
        next_context_id,
        definition,
    }
}

#[test]
fn draft_examples_of_the_field() {
    // Figure 2.
    let client = Capabilities::parse(
        b"max-templates=20000, max-templates-segments=32, derived=(0 2 4), checksum=?1, mtu=1500",
    )
    .unwrap();
    let derived = DerivedFields::from([
        DerivedField::Ipv4TotalLength,
        DerivedField::Ipv4UdpLength,
        DerivedField::Ipv4HeaderChecksum,
    ]);
    let expected = Capabilities {
        max_templates: 20_000,
        max_template_segments: 32,
        derived,
        checksum: true,
        mtu: Some(1500),
    };
    assert_eq!(client, expected);
    assert_eq!(
        client.serialize(),
        "max-templates=20000, max-templates-segments=32, derived=(0 2 4), checksum, mtu=1500"
    );
    // Figure 3.
    let proxy =
        Capabilities::parse(b"max-templates=65535, derived=(0 1), checksum=?0, mtu=1500").unwrap();
    assert!(!proxy.checksum);
    assert_eq!(proxy.max_template_segments, 0);
    assert!(proxy.fits(1500) && !proxy.fits(1501));
    for capabilities in [client, proxy, Capabilities::default()] {
        let value = capabilities.serialize();
        assert_eq!(Capabilities::parse(value.as_bytes()), Ok(capabilities));
    }
}

#[test]
fn field_values_of_other_kinds() {
    // Unknown members, field types and parameters are ignored.
    let known = Capabilities::parse(b"new=1, derived=(1;a 77 1), mtu=9;b, other=(x)").unwrap();
    assert_eq!(known.derived, [DerivedField::Ipv6PayloadLength].into());
    assert_eq!(known.mtu, Some(9));
    for invalid in [
        "max-templates=?1",
        "max-templates=-1",
        "max-templates",
        "max-templates=(1)",
        "max-templates-segments=1.5",
        "derived=1",
        "derived=(a)",
        "derived=(-1)",
        "checksum=1",
        "mtu=\"1500\"",
        "mtu=1500 1",
    ] {
        let parsed = Capabilities::parse(invalid.as_bytes());
        assert_eq!(parsed, Err(InvalidCapabilities), "{invalid}");
    }
    let huge = Capabilities {
        max_templates: u64::MAX,
        ..Capabilities::default()
    };
    assert_eq!(huge.to_header_value(), "max-templates=999999999999999");
    assert!(Capabilities::parse(huge.serialize().as_bytes()).is_ok());
}

#[test]
fn field_lines_of_a_message() {
    let mut headers = HeaderMap::new();
    assert_eq!(
        Capabilities::from_headers(&headers),
        Capabilities::default()
    );
    for line in ["max-templates=1", "max-templates=2, mtu=1400"] {
        headers.append(
            HeaderName::HTTP_DATAGRAM_CONTEXTS,
            HeaderValue::from_static(line),
        );
    }
    let both = Capabilities::from_headers(&headers);
    assert_eq!((both.max_templates, both.mtu), (2, Some(1400)));
    headers.append(
        HeaderName::HTTP_DATAGRAM_CONTEXTS,
        HeaderValue::from_static("mtu=x"),
    );
    assert_eq!(
        Capabilities::from_headers(&headers),
        Capabilities::default()
    );
}

#[test]
fn draft_examples_of_the_capsules() {
    // Figures 16, 17 and 18, with the lengths that they state.
    let offload = ChecksumOffload {
        field_offset: 56,
        start_offset: 40,
    };
    let derived = DerivedFields::from([DerivedField::Ipv6PayloadLength]);
    let four = DerivedFields::from([
        DerivedField::Ipv4TotalLength,
        DerivedField::Ipv4UdpLength,
        DerivedField::Ipv4HeaderChecksum,
        DerivedField::Ipv4UdpChecksum,
    ]);
    let ethernet = hex("00005E00530100005E00530208004502000040004011c0000201c0000202c1991151");
    let ethernet = Template::new(vec![StaticSegment::new(0, ethernet)]).unwrap();
    for (capsule, capsule_type, len) in [
        (
            assign(2, 0, Definition::Checksum(offload)),
            CHECKSUM_ASSIGN,
            4,
        ),
        (
            assign(4, 2, Definition::Derived(derived)),
            DERIVED_ASSIGN,
            3,
        ),
        (
            assign(6, 4, Definition::Template(ipv6_template())),
            TEMPLATE_ASSIGN,
            54,
        ),
        // Figures 21 and 22.
        (assign(1, 0, Definition::Derived(four)), DERIVED_ASSIGN, 6),
        (
            assign(3, 1, Definition::Template(ethernet)),
            TEMPLATE_ASSIGN,
            38,
        ),
    ] {
        let encoded = capsule.to_capsule().unwrap();
        assert_eq!(encoded.capsule_type, capsule_type);
        assert_eq!(encoded.value.len(), len);
        assert_eq!(ContextCapsule::decode(&encoded), Ok(Some(capsule)));
    }
    let encoded = assign(4, 2, Definition::Derived(derived)).to_capsule();
    assert_eq!(encoded.unwrap().value, [4, 2, 1]);
}

#[test]
fn acknowledgements_and_closures() {
    use ContextKind::{Checksum, Derived, Template};
    for (kind, ack, close) in [
        (Template, 0x3ee3_1440, 0x3ee3_1441),
        (Derived, 0x3ee3_1443, 0x3ee3_1444),
        (Checksum, 0x3ee3_1446, 0x3ee3_1447),
    ] {
        let context_id = 300;
        for (capsule, capsule_type) in [
            (ContextCapsule::Ack { kind, context_id }, ack),
            (ContextCapsule::Close { kind, context_id }, close),
        ] {
            let mut encoded = capsule.to_capsule().unwrap();
            assert_eq!(encoded.capsule_type, capsule_type);
            assert!(is_context_capsule(capsule_type));
            assert_eq!(ContextCapsule::decode(&encoded), Ok(Some(capsule)));
            encoded.value.push(0);
            assert!(ContextCapsule::decode(&encoded).is_err(), "more data");
            encoded.value.clear();
            assert!(ContextCapsule::decode(&encoded).is_err(), "no Context ID");
        }
    }
    for other in [0, TEMPLATE_ASSIGN - 1, CHECKSUM_CLOSE + 1] {
        assert!(!is_context_capsule(other));
        assert_eq!(
            ContextCapsule::decode(&Capsule::new(other, vec![])),
            Ok(None)
        );
    }
}

#[test]
fn malformed_assignments() {
    for (capsule_type, value) in [
        (TEMPLATE_ASSIGN, &[][..]),
        (TEMPLATE_ASSIGN, &[2]),
        // No segments.
        (TEMPLATE_ASSIGN, &[2, 0]),
        // Truncated segments.
        (TEMPLATE_ASSIGN, &[2, 0, 0]),
        (TEMPLATE_ASSIGN, &[2, 0, 0, 2, b'a']),
        // Out of order, overlapping, and next to each other.
        (TEMPLATE_ASSIGN, &[2, 0, 5, 1, b'a', 0, 1, b'b']),
        (TEMPLATE_ASSIGN, &[2, 0, 0, 2, b'a', b'a', 1, 1, b'b']),
        (TEMPLATE_ASSIGN, &[2, 0, 0, 1, b'a', 1, 1, b'b']),
        (DERIVED_ASSIGN, &[2, 0]),
        // Unknown and repeated fields.
        (DERIVED_ASSIGN, &[2, 0, 10]),
        (DERIVED_ASSIGN, &[2, 0, 1, 0, 1]),
        (CHECKSUM_ASSIGN, &[2, 0, 16]),
        (CHECKSUM_ASSIGN, &[2, 0, 16, 0]),
        (CHECKSUM_ASSIGN, &[2, 0, 16, 20, 0]),
    ] {
        let capsule = Capsule::new(capsule_type, value.to_vec());
        assert!(ContextCapsule::decode(&capsule).is_err(), "{value:?}");
    }
    // Longer encodings of numbers are fine (§2).
    let long = Capsule::new(DERIVED_ASSIGN, vec![0x40, 2, 0, 0x40, 9]);
    let fcs = DerivedFields::from([DerivedField::EthernetFcs]);
    let expected = assign(2, 0, Definition::Derived(fcs));
    assert_eq!(ContextCapsule::decode(&long), Ok(Some(expected)));
    let far = StaticSegment::new(varint::MAX, vec![0]);
    assert!(Template::new(vec![far]).is_err());
}

#[test]
fn what_cannot_be_sent() {
    let none = Definition::Derived(DerivedFields::NONE);
    let whole = Definition::Checksum(ChecksumOffload {
        field_offset: 2,
        start_offset: 0,
    });
    let far = Definition::Checksum(ChecksumOffload {
        field_offset: u64::MAX,
        start_offset: 1,
    });
    for definition in [none, whole, far] {
        assert!(assign(2, 0, definition).to_capsule().is_err());
    }
    let error = Template::new(vec![]).unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid datagram context: template without segments"
    );
    let template = ipv6_template();
    assert_eq!((template.min_len(), template.static_len()), (62, 48));
}

#[test]
fn derived_fields_have_their_numbers() {
    for (code, field) in (0..).zip(DerivedField::ALL) {
        assert_eq!(field.code(), code);
        assert_eq!(DerivedField::from_code(code), Some(field));
    }
    assert_eq!(DerivedField::from_code(10), None);
    assert_eq!(DerivedField::from_code(u64::MAX), None);
    assert_eq!(DerivedFields::ETHERNET.iter().count(), 10);
    assert_eq!(DerivedFields::IP.iter().count(), 9);
    assert!(!DerivedFields::IP.contains(DerivedField::EthernetFcs));
}
