use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv6Addr};

use super::*;
use crate::capsule::Capsule;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn prefix(s: &str) -> IpPrefix {
    let (addr, len) = s.split_once('/').unwrap();
    IpPrefix::new(ip(addr), len.parse().unwrap()).unwrap()
}

fn assigned(request_id: u64, s: &str) -> AssignedAddress {
    AssignedAddress {
        request_id,
        prefix: prefix(s),
    }
}

/// A packet with hop limit 64 and `payload`.
fn packet(source: &str, destination: &str, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match (ip(source), ip(destination)) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let len = u16::try_from(20 + payload.len()).unwrap();
            out.extend_from_slice(&[0x45, 0]);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&[0, 0, 0x40, 0, 64, protocol, 0, 0]);
            out.extend_from_slice(&from.octets());
            out.extend_from_slice(&to.octets());
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            out.extend_from_slice(&[0x60, 0, 0, 0]);
            out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
            out.extend_from_slice(&[protocol, 64]);
            out.extend_from_slice(&from.octets());
            out.extend_from_slice(&to.octets());
        }
        _ => panic!("mixed versions"),
    }
    out.extend_from_slice(payload);
    out
}

/// The ones' complement sum of `data`, 0xffff over a valid checksum.
fn sum(data: &[u8]) -> u32 {
    let mut sum = 0;
    for pair in data.chunks(2) {
        sum += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum
}

/// Checks the checksums of an ICMP message and returns its type, code and
/// what follows the checksum.
fn icmp(packet: &[u8]) -> (u8, u8, &[u8]) {
    let info = parse_packet(packet).unwrap();
    let message = if info.source.is_ipv4() {
        assert_eq!(info.protocol, 1);
        assert_eq!(sum(&packet[..20]), 0xffff);
        assert_eq!(sum(&packet[20..]), 0xffff);
        &packet[20..]
    } else {
        assert_eq!(info.protocol, 58);
        let mut pseudo = packet[8..40].to_vec();
        pseudo.extend_from_slice(&[0, 0, packet[4], packet[5], 0, 0, 0, 58]);
        pseudo.extend_from_slice(&packet[40..]);
        assert_eq!(sum(&pseudo), 0xffff);
        &packet[40..]
    };
    (message[0], message[1], &message[4..])
}

/// The two ends of the VPN of §8.1: the client has 192.0.2.11 and may
/// send UDP to 203.0.113.0/24 and everything to 198.51.100.0/24.
fn vpn() -> (Link, Link) {
    let (mut client, mut proxy) = (Link::new(Role::Client), Link::new(Role::Proxy));
    let assign = proxy.assign(&[assigned(0, "192.0.2.11/32")]).unwrap();
    let routes = RouteSet::from_ranges(vec![
        IpAddressRange {
            start: ip("198.51.100.0"),
            end: ip("198.51.100.255"),
            protocol: 0,
        },
        IpAddressRange {
            start: ip("203.0.113.0"),
            end: ip("203.0.113.255"),
            protocol: 17,
        },
    ])
    .unwrap();
    let advertise = proxy.advertise(routes.clone()).unwrap();
    let received = client.receive(&assign).unwrap();
    assert_eq!(
        received,
        Some(IpCapsule::AddressAssign(vec![assigned(0, "192.0.2.11/32")]))
    );
    assert_eq!(
        client.receive(&advertise).unwrap(),
        Some(routes.clone().into())
    );
    assert_eq!(client.peer_routes(), &routes);
    assert_eq!(proxy.peer_addresses(), client.local_addresses());
    (client, proxy)
}

/// What the sender's and the receiver's checks say, without the info.
fn pass(from: &Link, to: &Link, packet: &[u8]) -> (Result<(), Rejection>, Result<(), Rejection>) {
    (
        from.check_outgoing(packet).map(|_| ()),
        to.check_incoming(packet).map(|_| ()),
    )
}

#[test]
fn both_ends_agree_on_packets() {
    let (client, proxy) = vpn();
    let both = |r: Result<(), Rejection>| (r, r);
    for (source, destination, protocol, expected) in [
        ("192.0.2.11", "198.51.100.1", 6, Ok(())),
        ("192.0.2.11", "203.0.113.1", 17, Ok(())),
        ("192.0.2.11", "203.0.113.1", 1, Ok(())),
        ("192.0.2.11", "203.0.113.1", 6, Err(Rejection::Protocol)),
        ("192.0.2.11", "10.0.0.1", 6, Err(Rejection::Destination)),
        ("192.0.2.12", "198.51.100.1", 6, Err(Rejection::Source)),
        // A client does not send ICMP for others.
        ("192.0.2.12", "198.51.100.1", 1, Err(Rejection::Source)),
        (
            "192.0.2.11",
            "169.254.169.254",
            6,
            Err(Rejection::LinkLocal),
        ),
        ("192.0.2.11", "224.0.0.1", 1, Err(Rejection::LinkLocal)),
        ("fe80::1", "2001:db8::1", 6, Err(Rejection::LinkLocal)),
        ("fe80::1", "ff02::1", 17, Err(Rejection::LinkLocal)),
        ("fe80::1", "ff02::1", 58, Ok(())),
        ("2001:db8::1", "2001:db8::2", 6, Err(Rejection::Source)),
    ] {
        let packet = packet(source, destination, protocol, &[8; 8]);
        assert_eq!(
            pass(&client, &proxy, &packet),
            both(expected),
            "{source} {destination}"
        );
    }
    for (source, destination, protocol, expected) in [
        ("198.51.100.1", "192.0.2.11", 6, Ok(())),
        ("203.0.113.1", "192.0.2.11", 17, Ok(())),
        ("203.0.113.1", "192.0.2.11", 6, Err(Rejection::Source)),
        ("10.0.0.1", "192.0.2.11", 6, Err(Rejection::Source)),
        // Routers on the path report errors (§7.2.1).
        ("10.0.0.1", "192.0.2.11", 1, Ok(())),
        ("198.51.100.1", "192.0.2.12", 6, Err(Rejection::Destination)),
        ("10.0.0.1", "192.0.2.12", 1, Err(Rejection::Destination)),
    ] {
        let packet = packet(source, destination, protocol, &[8; 8]);
        assert_eq!(
            pass(&proxy, &client, &packet),
            both(expected),
            "{source} {destination}"
        );
    }
    assert!(matches!(
        client.check_outgoing(b"x"),
        Err(Rejection::Malformed(_))
    ));
}

#[test]
fn addresses_by_other_means() {
    let (mut client, mut proxy) = (Link::new(Role::Client), Link::new(Role::Proxy));
    let out = packet("192.0.2.200", "203.0.113.9", 6, &[]);
    let back = packet("203.0.113.9", "192.0.2.200", 6, &[]);
    // Nothing passes before the proxy routed anything.
    assert_eq!(client.check_outgoing(&out), Err(Rejection::Destination));
    assert_eq!(client.check_incoming(&back), Err(Rejection::Source));
    assert_eq!(proxy.check_incoming(&out), Err(Rejection::Source));
    let everywhere = RouteSet::from_prefixes([prefix("0.0.0.0/0")]);
    let capsule = proxy.advertise(everywhere).unwrap();
    client.receive(&capsule).unwrap();
    assert!(client.check_outgoing(&out).is_ok());
    assert!(client.check_incoming(&back).is_ok());
    // The proxy still wants to know the address.
    assert_eq!(proxy.check_incoming(&out), Err(Rejection::Source));
    // An empty assignment takes every address away.
    client.receive(&proxy.assign(&[]).unwrap()).unwrap();
    assert_eq!(client.check_outgoing(&out), Err(Rejection::Source));
    assert_eq!(client.check_incoming(&back), Err(Rejection::Destination));
}

#[test]
fn networks_behind_the_client() {
    // The site-to-site VPN of §8.2.
    let (mut client, mut proxy) = (Link::new(Role::Client), Link::new(Role::Proxy));
    let branch = RouteSet::from_prefixes([prefix("192.0.2.0/24")]);
    let corporate = RouteSet::from_prefixes([prefix("203.0.113.0/24")]);
    let advertised = client.advertise(branch.clone()).unwrap();
    proxy.receive(&advertised).unwrap();
    // A client cannot give itself source addresses: the proxy accepts
    // its routes first, and again when they change.
    let forged = packet("192.0.2.1", "203.0.113.9", 6, &[]);
    assert_eq!(proxy.check_incoming(&forged), Err(Rejection::Source));
    proxy.accept_routes(branch.clone());
    proxy.receive(&advertised).unwrap();
    assert!(proxy.peer_routes().is_empty());
    proxy.accept_routes(branch);
    let own = [assigned(0, "192.0.2.200/32")];
    proxy.receive(&client.assign(&own).unwrap()).unwrap();
    proxy.accept_addresses(&own);
    client
        .receive(&proxy.advertise(corporate).unwrap())
        .unwrap();
    client
        .receive(&proxy.assign(&[assigned(0, "203.0.113.100/32")]).unwrap())
        .unwrap();
    let ok = (Ok(()), Ok(()));
    for (from, to, a, b) in [
        (&client, &proxy, "192.0.2.1", "203.0.113.9"),
        (&proxy, &client, "203.0.113.9", "192.0.2.1"),
        // The proxy's own address in the branch network.
        (&proxy, &client, "192.0.2.200", "192.0.2.1"),
        (&client, &proxy, "192.0.2.1", "192.0.2.200"),
        (&client, &proxy, "203.0.113.100", "203.0.113.9"),
    ] {
        assert_eq!(pass(from, to, &packet(a, b, 6, &[])), ok, "{a} {b}");
    }
}

#[test]
fn clients_cannot_open_destinations() {
    let (mut client, mut proxy) = (Link::new(Role::Client), Link::new(Role::Proxy));
    let own = [
        assigned(0, "192.0.2.11/32"),
        assigned(0, "2001:db8::11/128"),
    ];
    client.receive(&proxy.assign(&own).unwrap()).unwrap();
    let web = IpAddressRange {
        start: ip("203.0.113.0"),
        end: ip("203.0.113.255"),
        protocol: 6,
    };
    proxy
        .advertise(RouteSet::from_ranges(alloc::vec![web]).unwrap())
        .unwrap();
    let everything = [assigned(0, "0.0.0.0/0"), assigned(0, "::/0")];
    let assign = client.assign(&everything).unwrap();
    for accepted in [&[][..], &[assigned(0, "10.0.0.1/32")]] {
        proxy.accept_addresses(accepted);
        // Each assignment withdraws what was accepted.
        proxy.receive(&assign).unwrap();
        assert!(proxy.local_addresses().is_empty());
        for (from, to, protocol, rejection) in [
            ("192.0.2.11", "10.0.0.1", 6, Rejection::Destination),
            ("192.0.2.11", "127.0.0.1", 6, Rejection::Destination),
            ("192.0.2.11", "203.0.113.1", 17, Rejection::Protocol),
            (
                "2001:db8::11",
                "::ffff:127.0.0.1",
                6,
                Rejection::Destination,
            ),
        ] {
            let packet = packet(from, to, protocol, &[]);
            assert_eq!(proxy.check_incoming(&packet), Err(rejection), "{to}");
        }
    }
}

#[test]
fn source_routes_do_not_pass() {
    let (mut client, mut proxy) = vpn();
    let own = [
        assigned(0, "192.0.2.11/32"),
        assigned(0, "2001:db8::11/128"),
    ];
    client.receive(&proxy.assign(&own).unwrap()).unwrap();
    let routes = RouteSet::from_prefixes([prefix("198.51.100.0/24"), prefix("2001:db8:1::/48")]);
    let advertise = proxy.advertise(routes).unwrap();
    client.receive(&advertise).unwrap();
    let refused = (Err(Rejection::SourceRoute), Err(Rejection::SourceRoute));
    // An IPv6 Routing header, for TCP: next header, length, type and
    // segments left.
    let (from, to) = ("2001:db8::11", "2001:db8:1::1");
    let route = |kind, left| {
        let mut payload = alloc::vec![6, 2, kind, left, 0, 0, 0, 0];
        payload.extend([0xfd; 16]);
        packet(from, to, 43, &payload)
    };
    for kind in [0, 2, 4, 253] {
        assert_eq!(pass(&client, &proxy, &route(kind, 1)), refused);
        assert_eq!(pass(&client, &proxy, &route(kind, 0)), (Ok(()), Ok(())));
    }
    // Options of IPv4.
    let options = |options: [u8; 8]| {
        let mut packet = packet("192.0.2.11", "198.51.100.1", 6, &options);
        packet[0] = 0x47;
        packet
    };
    for (bytes, refusal) in [
        ([1, 131, 7, 4, 10, 0, 0, 1], true),
        ([137, 7, 4, 10, 0, 0, 1, 0], true),
        // Router Alert first, and options that end before the route.
        ([148, 4, 0, 0, 131, 3, 4, 0], true),
        ([148, 4, 0, 0, 0, 131, 3, 4], false),
        ([1, 1, 1, 1, 1, 1, 1, 1], false),
        // Lengths that cannot be.
        ([148, 1, 0, 0, 0, 0, 0, 0], true),
        ([148, 9, 0, 0, 0, 0, 0, 0], true),
        ([1, 1, 1, 1, 1, 1, 1, 148], true),
    ] {
        let expected = if refusal { refused } else { (Ok(()), Ok(())) };
        assert_eq!(
            pass(&client, &proxy, &options(bytes)),
            expected,
            "{bytes:?}"
        );
    }
}

#[test]
fn requests_and_refusals() {
    let (mut client, mut proxy) = (Link::new(Role::Client), Link::new(Role::Proxy));
    assert!(client.request(&[]).is_err());
    let (_, first) = client.request(&[prefix("0.0.0.0/32")]).unwrap();
    let (capsule, second) = client
        .request(&[prefix("::/128"), prefix("::/64")])
        .unwrap();
    assert_eq!(
        (
            first[0].request_id,
            second[0].request_id,
            second[1].request_id
        ),
        (1, 2, 3)
    );
    assert_eq!(
        proxy.receive(&capsule),
        Ok(Some(IpCapsule::AddressRequest(second.clone())))
    );
    let refusal = AssignedAddress::refusal(3, &second[1].prefix);
    assert_eq!(refusal, assigned(3, "::/128"));
    assert!(refusal.is_refusal() && !assigned(0, "::/0").is_refusal());
    let granted = assigned(2, "2001:db8::2/128");
    let capsule = proxy.assign(&[granted, refusal]).unwrap();
    // The refusal arrives, but is no address of either end's.
    assert_eq!(
        client.receive(&capsule),
        Ok(Some(IpCapsule::AddressAssign(vec![granted, refusal])))
    );
    assert_eq!(client.local_addresses(), [granted]);
    assert_eq!(proxy.peer_addresses(), [granted]);
}

#[test]
fn capsules_that_abort() {
    let mut link = Link::new(Role::Client);
    let unknown = Capsule::new(0x1234, vec![1]);
    assert_eq!(link.receive(&unknown), Ok(None));
    assert!(
        link.receive(&Capsule::new(ADDRESS_ASSIGN, vec![1]))
            .is_err()
    );
    assert!(
        link.receive(&Capsule::new(ADDRESS_REQUEST, vec![]))
            .is_err()
    );
    // A route for UDP inside one for all protocols (§4.7.3).
    let mut value = vec![4, 10, 0, 0, 0, 10, 255, 255, 255, 0];
    value.extend_from_slice(&[4, 10, 1, 0, 0, 10, 1, 0, 0, 17]);
    assert!(
        link.receive(&Capsule::new(ROUTE_ADVERTISEMENT, value))
            .is_err()
    );
    assert!(link.peer_routes().is_empty());
}

#[test]
fn icmp_errors() {
    let v4 = packet("192.0.2.11", "203.0.113.1", 17, &[7; 1000]);
    let v6 = packet("2001:db8::11", "2001:db8::1", 17, &[7; 2000]);
    let too_big = IcmpError::TooBig { mtu: 1400 };
    for (error, four, six) in [
        (IcmpError::NoRoute, (3, 0), (1, 0)),
        (IcmpError::Prohibited, (3, 13), (1, 1)),
        (IcmpError::AddressUnreachable, (3, 1), (1, 3)),
        (IcmpError::SourcePolicy, (3, 13), (1, 5)),
        (IcmpError::TimeExceeded, (11, 0), (3, 0)),
        (too_big, (3, 4), (2, 0)),
    ] {
        let mtu = if error == too_big { 1400u16 } else { 0 };
        for (packet, router, expected, limit) in [
            (&v4, "192.0.2.1", four, 576),
            (&v6, "2001:db8::fe", six, 1280),
        ] {
            let message = icmp_error(error, ip(router), packet).unwrap();
            assert_eq!(message.len(), limit);
            let info = parse_packet(&message).unwrap();
            assert_eq!(info.source, ip(router));
            assert_eq!(info.destination, parse_packet(packet).unwrap().source);
            let (kind, code, rest) = icmp(&message);
            assert_eq!((kind, code), expected, "{error:?}");
            assert_eq!(rest[..2], [0, 0]);
            assert_eq!(rest[2..4], mtu.to_be_bytes());
            assert_eq!(rest[4..], packet[..rest.len() - 4]);
        }
    }
    // Short packets are quoted whole.
    let short = packet("192.0.2.11", "203.0.113.1", 17, &[1, 2, 3]);
    let message = icmp_error(IcmpError::NoRoute, ip("192.0.2.1"), &short).unwrap();
    assert_eq!(icmp(&message).2[4..], short);
}

#[test]
fn no_icmp_errors_about_these() {
    let four = ip("192.0.2.1");
    let six = ip("2001:db8::fe");
    let error = |source, packet: &[u8]| icmp_error(IcmpError::NoRoute, source, packet);
    let (a, b) = ("192.0.2.11", "203.0.113.1");
    let (c, d) = ("2001:db8::11", "2001:db8::1");
    // Errors and redirects; echoes are fine.
    for (kind, sent) in [
        (3, false),
        (4, false),
        (5, false),
        (11, false),
        (12, false),
        (8, true),
    ] {
        assert_eq!(
            error(four, &packet(a, b, 1, &[kind; 8])).is_some(),
            sent,
            "{kind}"
        );
    }
    for (kind, sent) in [
        (1, false),
        (2, false),
        (127, false),
        (137, false),
        (128, true),
    ] {
        assert_eq!(
            error(six, &packet(c, d, 58, &[kind; 8])).is_some(),
            sent,
            "{kind}"
        );
    }
    assert!(error(four, &packet(a, b, 1, &[])).is_none());
    // Not a single host's address.
    for (source, destination) in [
        ("0.0.0.0", b),
        ("255.255.255.255", b),
        ("224.0.0.1", b),
        ("127.0.0.1", b),
        ("0.0.0.1", b),
        ("240.0.0.1", b),
        (a, "224.0.0.1"),
        (a, "255.255.255.255"),
    ] {
        assert!(error(four, &packet(source, destination, 17, &[0; 8])).is_none());
    }
    assert!(error(six, &packet("::", d, 17, &[0; 8])).is_none());
    assert!(error(six, &packet(c, "ff02::1", 17, &[0; 8])).is_none());
    // The other IP version, and what is not a packet.
    assert!(error(six, &packet(a, b, 17, &[0; 8])).is_none());
    assert!(error(four, &[0x45; 10]).is_none());
    // Later fragments of IPv4, and of ICMPv6, which could be an error's.
    let mut fragment = packet(a, b, 17, &[0; 8]);
    fragment[7] = 1;
    assert!(error(four, &fragment).is_none());
    let fragment = |of| packet(c, d, 44, &[of, 0, 0, 8, 0, 0, 0, 0, 1, 2]);
    assert!(error(six, &fragment(58)).is_none());
    assert!(error(six, &fragment(17)).is_some());
    // The MTU is reported for IPv6 multicast (RFC 4443 §2.4 (e.3)).
    let too_big = IcmpError::TooBig { mtu: 1280 };
    let multicast = packet(c, "ff0e::1", 17, &[0; 8]);
    assert!(error(six, &multicast).is_none());
    assert!(icmp_error(too_big, six, &multicast).is_some());
    assert!(icmp_error(too_big, four, &packet(a, "224.0.1.1", 17, &[0; 8])).is_none());
    // An IPv4 packet that may be fragmented is not too big.
    let mut may_fragment = packet(a, b, 17, &[0; 8]);
    may_fragment[6] = 0;
    assert!(icmp_error(IcmpError::TooBig { mtu: 20 }, four, &may_fragment).is_none());
}

#[test]
fn mtu_probes_are_answered() {
    let router: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let probe = mtu_probe(router, 0x1234, 7);
    assert_eq!(probe.len(), 1280);
    assert_eq!(icmp(&probe).0, 128);
    let client = ip("2001:db8::11");
    let reply = echo_reply(&probe, client).unwrap();
    assert_eq!(icmp(&reply).0, 129);
    assert_eq!(parse_packet(&reply).unwrap().source, client);
    assert_eq!(icmp(&reply).2, icmp(&probe).2);
    assert!(is_mtu_probe_reply(&reply, router, 0x1234));
    assert!(!is_mtu_probe_reply(&reply, router, 0x1235));
    assert!(!is_mtu_probe_reply(
        &reply,
        "2001:db8::2".parse().unwrap(),
        0x1234
    ));
    assert!(!is_mtu_probe_reply(&probe, router, 0x1234));
    let mut damaged = reply.clone();
    damaged[1000] ^= 1;
    assert!(!is_mtu_probe_reply(&damaged, router, 0x1234));
    // A reply is no request.
    assert!(echo_reply(&reply, IpAddr::V6(router)).is_none());
}

#[test]
fn link_local_routers_get_answers() {
    let (client, proxy) = vpn();
    let probe = mtu_probe("fe80::1".parse().unwrap(), 1, 0);
    assert_eq!(pass(&proxy, &client, &probe), (Ok(()), Ok(())));
    let reply = echo_reply(&probe, ip("2001:db8::11")).unwrap();
    assert_eq!(pass(&client, &proxy, &reply), (Ok(()), Ok(())));
    // Nothing else goes there.
    let refused = (Err(Rejection::LinkLocal), Err(Rejection::LinkLocal));
    for (to, protocol, kind) in [
        ("fe80::1", 58, 128),
        ("fe80::1", 17, 129),
        ("fe80::1", 58, 1),
        ("255.255.255.255", 17, 0),
    ] {
        let from = if to.contains(':') {
            "2001:db8::11"
        } else {
            "192.0.2.11"
        };
        let packet = packet(from, to, protocol, &[kind; 8]);
        assert_eq!(
            pass(&client, &proxy, &packet),
            refused,
            "{to} {protocol} {kind}"
        );
    }
}

#[test]
fn echoes_of_ipv4() {
    let mut message = vec![8, 0, 0, 0, 1, 2, 3, 4, 5];
    let checksum = !u16::try_from(sum(&message)).unwrap();
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
    let request = packet("192.0.2.11", "192.0.2.1", 1, &message);
    let reply = echo_reply(&request, ip("192.0.2.1")).unwrap();
    assert_eq!(icmp(&reply), (0, 0, &[1u8, 2, 3, 4, 5][..]));
    // For another address, damaged, truncated or fragmented.
    assert!(echo_reply(&request, ip("192.0.2.2")).is_none());
    let mut damaged = request.clone();
    damaged[28] ^= 1;
    assert!(echo_reply(&damaged, ip("192.0.2.1")).is_none());
    let mut fragment = request.clone();
    fragment[6] = 0x20;
    assert!(echo_reply(&fragment, ip("192.0.2.1")).is_none());
    let short = packet("192.0.2.11", "192.0.2.1", 1, &[8, 0, 0xf7, 0xff]);
    assert!(echo_reply(&short, ip("192.0.2.1")).is_none());
}

#[test]
fn rejections_as_icmp() {
    for (rejection, error) in [
        (Rejection::Source, Some(IcmpError::SourcePolicy)),
        (Rejection::Destination, Some(IcmpError::NoRoute)),
        (Rejection::Protocol, Some(IcmpError::Prohibited)),
        (Rejection::HopLimit, Some(IcmpError::TimeExceeded)),
        (Rejection::LinkLocal, None),
    ] {
        assert_eq!(rejection.icmp(), error);
    }
}
