use alloc::string::ToString;
use alloc::vec::Vec;

use super::*;
use crate::Protocol;
use crate::capsule::{Capsule, DATAGRAM, Event};
use crate::header::{HeaderName, HeaderValue};
use crate::method::Method;
use crate::uri::PathAndQuery;

const WELL_KNOWN: &str = "https://example.org/.well-known/masque/ethernet/";
const PATH: &str = "/.well-known/masque/ethernet/";

fn mac(s: &str) -> MacAddr {
    s.parse().unwrap()
}

fn frame(tags: &[u8], ether_type: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend(mac("02:00:00:00:00:02").octets());
    frame.extend(mac("02:00:00:00:00:01").octets());
    frame.extend(tags);
    frame.extend(ether_type.to_be_bytes());
    frame.extend(payload);
    frame
}

#[test]
fn templates_of_the_draft() {
    for (template, request) in [
        (WELL_KNOWN, PATH),
        (
            "https://proxy.example.org:4443/masque/ethernet/",
            "/masque/ethernet/",
        ),
        ("https://masque.example.org/?user=bob", "/?user=bob"),
    ] {
        let parsed = Template::parse(template).unwrap();
        let uri = parsed.expand().unwrap();
        assert_eq!(uri.to_string(), template);
        assert_eq!(uri.path_and_query().as_str(), request);
        assert_eq!(parsed.match_variables(request), Some(BTreeMap::new()));
        assert_eq!(parsed.match_variables("/other/"), None);
    }
    let authority = Authority::from_bytes(b"example.org").unwrap();
    let default = Template::default_for(&Scheme::HTTPS, &authority).unwrap();
    assert_eq!(default.as_str(), WELL_KNOWN);
    assert_eq!(default.to_string().parse(), Ok(default));
}

#[test]
fn templates_with_variables() {
    let template = Template::parse("https://example.org/l2/{site}/{?vlan}").unwrap();
    let mut variables = Variables::new();
    variables.set("site", "a/b c").set("vlan", "42");
    let uri = template.expand_with(&variables).unwrap();
    let request = "/l2/a%2Fb%20c/?vlan=42";
    assert_eq!(uri.path_and_query().as_str(), request);
    let found = template.match_variables(request).unwrap();
    assert_eq!(found["site"], "a/b c");
    assert_eq!(found["vlan"], "42");
    // Undefined ones.
    let uri = template.expand().unwrap();
    assert_eq!(uri.path_and_query().as_str(), "/l2//");
    let found = template.match_variables("/l2//").unwrap();
    assert_eq!(found["site"], "");
    assert!(!found.contains_key("vlan"));
    // Not percent-encoded right, not UTF-8, and more than the template has.
    for request in ["/l2/%2/", "/l2/%ff/", "/l2/a/?vlan=1&x=1", "/l2/a/b/"] {
        assert_eq!(template.match_variables(request), None, "{request}");
    }
}

#[test]
fn templates_that_break_the_rules() {
    for template in [
        "/.well-known/masque/ethernet/",
        "https://example.org",
        "https:///ethernet/",
        "https://{host}/ethernet/",
        "https://example.org/{+vlan}",
        "https://example.org/{#vlan}",
        "https://example.org/x{.vlan}",
        "https://example.org{/vlan}",
        "https://example.org/x{;vlan}",
        "https://example.org/{vlan:3}",
        "https://example.org/{vlan*}",
        "https://example.org/ethernet#part",
        "https://example.org/\u{e9}",
        "https://example.org/a b",
    ] {
        assert!(Template::parse(template).is_err(), "{template}");
    }
}

/// The requests of figures 1 and 3.
fn requests() -> [RequestHead; 2] {
    let path = PathAndQuery::from_bytes(PATH.as_bytes()).unwrap();
    let mut http1 = RequestHead::new(Method::GET, path.clone());
    http1.version = Version::Http11;
    for (name, value) in [
        (HeaderName::HOST, "example.org"),
        (HeaderName::CONNECTION, "Upgrade"),
        (HeaderName::UPGRADE, "connect-ethernet"),
        (HeaderName::CAPSULE_PROTOCOL, "?1"),
    ] {
        http1
            .headers
            .append(name, HeaderValue::from_bytes(value.as_bytes()).unwrap());
    }
    let mut http2 = RequestHead::new(Method::CONNECT, path);
    http2.version = Version::Http2;
    http2.protocol = Some(Protocol::CONNECT_ETHERNET);
    http2.scheme = Some(Scheme::HTTPS);
    http2.authority = Some(Authority::from_bytes(b"example.org").unwrap());
    [http1, http2]
}

#[test]
fn requests_are_checked() {
    let template = Template::parse(WELL_KNOWN).unwrap();
    let error = |head: &RequestHead| check_request(head, &template).unwrap_err();
    for head in requests() {
        assert!(is_connect_ethernet(&head));
        assert_eq!(check_request(&head, &template), Ok(BTreeMap::new()));

        let mut other = head.clone();
        other.path = Some(PathAndQuery::from_bytes(b"/").unwrap());
        assert_eq!(error(&other), RequestError::NoMatch);
        assert_eq!(error(&other).status(), StatusCode::NOT_FOUND);

        let mut content = head.clone();
        let length = HeaderValue::from_static("1");
        content.headers.append(HeaderName::CONTENT_LENGTH, length);
        assert_eq!(error(&content), RequestError::Malformed);
        assert_eq!(error(&content).status(), StatusCode::BAD_REQUEST);

        let mut method = head;
        method.method = Method::POST;
        assert_eq!(error(&method), RequestError::Malformed);
    }
    let [http1, http2] = requests();
    for name in [HeaderName::HOST, HeaderName::CONNECTION] {
        let mut head = http1.clone();
        head.headers.remove(name);
        assert_eq!(error(&head), RequestError::Malformed);
    }
    let mut head = http1;
    head.headers.remove(HeaderName::UPGRADE);
    assert_eq!(error(&head), RequestError::NotConnectEthernet);
    let mut head = http2.clone();
    head.protocol = Some(Protocol::CONNECT_IP);
    assert_eq!(error(&head), RequestError::NotConnectEthernet);
    let mut head = http2;
    head.authority = None;
    assert_eq!(error(&head), RequestError::Malformed);
}

#[test]
fn responses_are_checked() {
    let mut switching = ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS);
    for (name, value) in [
        (HeaderName::CONNECTION, "Upgrade"),
        (HeaderName::UPGRADE, "connect-ethernet"),
    ] {
        switching
            .headers
            .append(name, HeaderValue::from_static(value));
    }
    assert!(check_response(&switching, Version::Http11));
    assert!(!check_response(&switching, Version::Http2));
    let mut other = switching.clone();
    other.headers.remove(HeaderName::UPGRADE);
    let token = HeaderValue::from_static("connect-ip");
    other.headers.append(HeaderName::UPGRADE, token);
    assert!(!check_response(&other, Version::Http11));
    let ok = ResponseHead::new(StatusCode::OK);
    assert!(check_response(&ok, Version::Http2));
    assert!(!check_response(&ok, Version::Http11));
    let redirect = ResponseHead::new(StatusCode::FOUND);
    assert!(!check_response(&redirect, Version::Http2));
}

#[test]
fn datagrams() {
    let sent = frame(&[], 0x0800, b"packet");
    let mut datagram = Vec::new();
    encode_frame(&sent, &mut datagram);
    assert_eq!(datagram[0], 0);
    assert_eq!(decode_datagram(&datagram), Some(Datagram::Ethernet(&sent)));
    // Context IDs need not have their shortest form (§2).
    let long = [&[0x40, 0], &sent[..]].concat();
    assert_eq!(decode_datagram(&long), Some(Datagram::Ethernet(&sent)));
    assert_eq!(
        decode_datagram(&[2, 9]),
        Some(Datagram::Other {
            context_id: 2,
            payload: &[9]
        })
    );
    assert_eq!(decode_datagram(&[0]), Some(Datagram::Ethernet(&[])));
    assert_eq!(decode_datagram(&[]), None);
    assert_eq!(decode_datagram(&[0x40]), None);
}

#[test]
fn frames() {
    let info = parse_frame(&frame(&[], 0x86dd, &[0; 46])).unwrap();
    assert_eq!(info.destination, mac("02:00:00:00:00:02"));
    assert_eq!(info.source, mac("02:00:00:00:00:01"));
    assert_eq!(info.vlan, None);
    assert_eq!(info.ether_type, 0x86dd);
    assert_eq!((info.header_len, info.payload_len), (HEADER_LEN, 46));

    // VLAN 42 with priority 5, which may be dropped.
    let customer = [0x81, 0x00, 0xb0, 0x2a];
    let info = parse_frame(&frame(&customer, 0x0800, &[0; 9])).unwrap();
    let tag = VlanTag {
        service: false,
        priority: 5,
        drop_eligible: true,
        id: 42,
    };
    assert_eq!((info.vlan, info.ether_type), (Some(tag), 0x0800));
    assert_eq!((info.header_len, info.payload_len), (18, 9));

    // A provider's tag in front of it; a third one is payload.
    let service = [0x88, 0xa8, 0x0f, 0xff];
    let tags = [service, customer].concat();
    let info = parse_frame(&frame(&tags, 0x8100, &[0; 4])).unwrap();
    let tag = VlanTag {
        service: true,
        priority: 0,
        drop_eligible: false,
        id: 4095,
    };
    assert_eq!((info.vlan, info.ether_type), (Some(tag), 0x8100));
    assert_eq!((info.header_len, info.payload_len), (22, 4));

    // Every frame that ends in its header fails, and no other.
    let whole = frame(&tags, 0x0800, b"");
    for len in 0..whole.len() {
        assert_eq!(parse_frame(&whole[..len]), Err(InvalidFrame), "{len}");
    }
    assert_eq!(parse_frame(&whole).unwrap().payload_len, 0);
}

#[test]
fn mac_addresses() {
    let address = mac("02:00:5E:10:00:ff");
    assert_eq!(address.octets(), [2, 0, 0x5e, 0x10, 0, 0xff]);
    assert_eq!(address.to_string(), "02:00:5e:10:00:ff");
    assert_eq!(mac("02-00-5e-10-00-ff"), address);
    assert!(address.is_local() && !address.is_multicast());
    assert!(MacAddr::BROADCAST.is_multicast());
    // The bridge group address of the Spanning Tree Protocol.
    let bridges = mac("01:80:c2:00:00:00");
    assert!(bridges.is_multicast() && !bridges.is_local());
    for text in [
        "",
        "02",
        "02:00:5e:10:00",
        "02:00:5e:10:00:",
        "02:00:5e:10:00:ff:",
        "02:00:5e:10:00-ff",
        "02.00.5e.10.00.ff",
        "02:00:5e:10:00:fg",
        "02:00:5e:10:00:+f",
        "0200.5e10.00ff",
        "02:00:5e:10:0\u{e9}:f",
    ] {
        assert_eq!(text.parse::<MacAddr>(), Err(InvalidMacAddr), "{text}");
    }
}

#[test]
fn source_filters() {
    let [a, b, c] = [1, 2, 3].map(|n| MacAddr::new([2, 0, 0, 0, 0, n]));
    let mut any = SourceFilter::any();
    assert_eq!(any, SourceFilter::default());
    assert!([a, b, c].iter().all(|m| any.allows(*m)));

    let mut first = SourceFilter::first(2);
    let allowed = [b, a, c, b, a, c].map(|m| first.allows(m));
    assert_eq!(allowed, [true, true, false, true, true, false]);
    assert!(!SourceFilter::first(0).allows(a));

    let mut only = SourceFilter::only([a, c]);
    assert_eq!(
        [a, b, c, b].map(|m| only.allows(m)),
        [true, false, true, false]
    );

    // Groups send nothing, whatever the filter says, and take no place.
    let group = MacAddr::new([3, 0, 0, 0, 0, 1]);
    let mut listed = SourceFilter::only([group]);
    let mut one = SourceFilter::first(1);
    for filter in [&mut any, &mut listed, &mut one] {
        assert!(!filter.allows(group));
        assert!(!filter.allows(MacAddr::BROADCAST));
    }
    assert!(one.allows(a));
}

#[test]
fn links() {
    let mut link = Link::new().mtu(100).sources(SourceFilter::first(1));
    let small = frame(&[], 0x0800, &[7; 100]);
    let capsule = link.send(&small).unwrap();
    assert_eq!(capsule.capsule_type, DATAGRAM);
    let info = parse_frame(&small).unwrap();
    assert_eq!(
        link.receive(Event::Capsule(capsule)),
        Received::Frame(small.clone(), info)
    );
    // Tags do not count for the MTU, and the longer Context ID goes too.
    let tagged = frame(&[0x81, 0, 0, 1], 0x0800, &[7; 100]);
    let datagram = Capsule::datagram([&[0x40, 0], &tagged[..]].concat());
    assert!(matches!(
        link.receive(Event::Capsule(datagram)),
        Received::Frame(frame, _) if frame == tagged
    ));
    assert_eq!(link.dropped(), DropCounts::default());

    let mut dropped = |event| match link.receive(event) {
        Received::Dropped(reason) => reason,
        other => panic!("{other:?}"),
    };
    let sent = |frame: &[u8]| Event::Capsule(Link::new().send(frame).unwrap());
    let large = frame(&[], 0x0800, &[7; 101]);
    assert_eq!(dropped(sent(&large)), DropReason::Oversized);
    let skipped = Event::Skipped {
        capsule_type: DATAGRAM,
        length: 1 << 40,
    };
    assert_eq!(dropped(skipped), DropReason::Oversized);
    let mut other = small.clone();
    other[11] = 9;
    assert_eq!(dropped(sent(&other)), DropReason::Source);
    let short = Capsule::datagram([&[0], &small[..13]].concat());
    assert_eq!(dropped(Event::Capsule(short)), DropReason::Malformed);
    let empty = Capsule::datagram([0].to_vec());
    assert_eq!(dropped(Event::Capsule(empty)), DropReason::Malformed);

    // Other contexts and capsules, and no context at all.
    for event in [
        Event::Capsule(Capsule::datagram([2, 1].to_vec())),
        Event::Capsule(Capsule::datagram(Vec::new())),
        Event::Capsule(Capsule::new(0x1234, small.clone())),
        Event::Skipped {
            capsule_type: 0x1234,
            length: 1 << 40,
        },
    ] {
        assert_eq!(link.receive(event), Received::Ignored);
    }
    let counts = link.dropped();
    assert_eq!(
        (counts.malformed, counts.oversized, counts.source),
        (2, 2, 1)
    );
    assert_eq!(link.send(&small[..13]), Err(InvalidFrame));
}

#[test]
fn oversized_frames_teach_no_address() {
    let mut link = Link::new().mtu(10).sources(SourceFilter::first(1));
    let mut large = frame(&[], 0x0800, &[0; 11]);
    large[11] = 9;
    let event = Event::Capsule(link.send(&large).unwrap());
    assert_eq!(
        link.receive(event),
        Received::Dropped(DropReason::Oversized)
    );
    let event = Event::Capsule(link.send(&frame(&[], 0x0800, b"")).unwrap());
    assert!(matches!(link.receive(event), Received::Frame(..)));
}
