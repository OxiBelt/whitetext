//! `connect_ip_link`: both ends of an IP tunnel (RFC 9484 §4.7, §7.2) and
//! the ICMP messages about its packets.
//!
//! The input is a program. A client and a proxy [`Link`] exchange the
//! capsules that assign addresses and advertise routes, and check packets
//! against them. Both ends must agree on what they exchanged; what the
//! proxy lets through, the client does too, and the other way round once
//! the proxy accepted all routes and addresses of the client; the proxy
//! never takes a packet from an address that is not the client's, nor to one
//! that it did not accept or advertise; and no packet with a source route
//! passes. ICMP errors and echoes must be packets with valid checksums that
//! fit, and no error may be about an error.

use core::net::{IpAddr, Ipv6Addr};

use whitetext_core::connect_ip::{
    AssignedAddress, IcmpError, IpAddressRange, IpCapsule, IpPrefix, Link, PacketInfo, Rejection,
    Role, RouteSet, echo_reply, icmp_error, is_mtu_probe_reply, mtu_probe, parse_packet,
};

use crate::connect_ip_routes::{address, prefix, ranges};
use crate::input::Input;

/// How many operations a program has at most.
const OPS: usize = 64;

/// The `connect_ip_link` fuzz target.
pub fn connect_ip_link(data: &[u8]) {
    let mut input = Input::new(data);
    let mut client = Link::new(Role::Client);
    let mut proxy = Link::new(Role::Proxy);
    // Whether the proxy accepted all routes that the client advertised, and
    // all addresses that it assigned.
    let mut all_routes = true;
    let mut all_addresses = true;
    for _ in 0..OPS {
        if input.is_empty() {
            break;
        }
        let all_accepted = all_routes && all_addresses;
        match input.choose(10) {
            0 => assign(&mut input, &mut proxy, &mut client),
            1 => {
                assign(&mut input, &mut client, &mut proxy);
                // None of them count yet.
                assert!(proxy.local_addresses().is_empty());
                all_addresses = false;
            }
            2 => {
                advertise(&mut input, &mut proxy, &mut client);
                let advertised = proxy.local_routes().unwrap();
                assert_eq!(client.peer_routes(), advertised);
            }
            3 => {
                advertise(&mut input, &mut client, &mut proxy);
                // None of them count yet.
                assert!(proxy.peer_routes().is_empty());
                all_routes = false;
            }
            4 => {
                let mut accepted = client.peer_addresses().to_vec();
                all_addresses = input.bool();
                if !all_addresses {
                    let kept = prefix(&mut input);
                    accepted.retain(|a| kept.contains(a.prefix.addr()));
                }
                proxy.accept_addresses(&accepted);
                assert_eq!(proxy.local_addresses(), accepted);
            }
            5 => {
                let advertised = client.local_routes().cloned().unwrap_or_default();
                all_routes = input.bool();
                let accepted = if all_routes {
                    advertised
                } else {
                    advertised.within(&prefix(&mut input))
                };
                proxy.accept_routes(accepted);
            }
            6 => request(&mut input, &mut client, &mut proxy),
            7 => {
                let packet = input.field();
                pass(packet, &client, &proxy, all_accepted, false);
                icmp(&mut input, packet);
            }
            _ => {
                let (packet, routed) = packet(&mut input);
                pass(&packet, &client, &proxy, all_accepted, routed);
                icmp(&mut input, &packet);
            }
        }
    }
}

fn assign(input: &mut Input<'_>, from: &mut Link, to: &mut Link) {
    let count = input.choose(4);
    let addresses: Vec<_> = (0..count)
        .map(|_| AssignedAddress {
            request_id: input.byte().into(),
            prefix: prefix(input),
        })
        .collect();
    let capsule = from.assign(&addresses).unwrap();
    let received = to.receive(&capsule).unwrap();
    assert_eq!(received, Some(IpCapsule::AddressAssign(addresses.clone())));
    let refusals = addresses.iter().filter(|a| a.is_refusal()).count();
    assert_eq!(from.peer_addresses().len(), addresses.len() - refusals);
    if to.role() == Role::Client {
        assert_eq!(from.peer_addresses(), to.local_addresses());
    }
}

fn advertise(input: &mut Input<'_>, from: &mut Link, to: &mut Link) {
    let ranges = ranges(input);
    let Ok(routes) = RouteSet::from_ranges(ranges.clone()) else {
        // The peer refuses what an endpoint must not send.
        if let Ok(capsule) = IpCapsule::RouteAdvertisement(ranges).to_capsule() {
            let before = to.peer_routes().clone();
            assert!(to.receive(&capsule).is_err());
            assert_eq!(*to.peer_routes(), before);
        }
        // Advertises none instead.
        let capsule = from.advertise(RouteSet::new()).unwrap();
        to.receive(&capsule).unwrap();
        return;
    };
    let capsule = from.advertise(routes).unwrap();
    let received = to.receive(&capsule).unwrap();
    assert_eq!(received, Some(IpCapsule::RouteAdvertisement(ranges)));
}

fn request(input: &mut Input<'_>, client: &mut Link, proxy: &mut Link) {
    let count = input.choose(4);
    let prefixes: Vec<_> = (0..count).map(|_| prefix(input)).collect();
    let result = client.request(&prefixes);
    assert_eq!(result.is_ok(), !prefixes.is_empty());
    let Ok((capsule, requests)) = result else {
        return;
    };
    let received = proxy.receive(&capsule).unwrap();
    assert_eq!(received, Some(IpCapsule::AddressRequest(requests.clone())));
    // Request IDs are never used again.
    let (_, more) = client.request(&prefixes).unwrap();
    let last = requests.iter().map(|r| r.request_id).max().unwrap();
    assert!(more.iter().all(|r| r.request_id > last));
    for requested in requests {
        let refusal = AssignedAddress::refusal(requested.request_id, &requested.prefix);
        assert!(refusal.is_refusal());
        let v4 = requested.prefix.addr().is_ipv4();
        assert_eq!(refusal.prefix.addr().is_ipv4(), v4);
    }
}

/// An IP packet between addresses that routes and prefixes may have, and
/// whether it was given a source route.
fn packet(input: &mut Input<'_>) -> (Vec<u8>, bool) {
    let special = |input: &mut Input<'_>, addr: IpAddr| match input.byte() {
        0..=3 => IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
        4 => IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        5 => IpAddr::from([169, 254, 0, 1]),
        6 => IpAddr::from([224, 0, 0, 1]),
        7 => IpAddr::from([255, 255, 255, 255]),
        _ => addr,
    };
    let source = address(input);
    let source = special(input, source);
    let destination = address(input);
    let destination = special(input, destination);
    let protocol = input.byte();
    let flags = input.byte();
    let payload = input.short_field();
    let routed = input.byte() % 4 == 1;
    let packet = match (source, destination) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            // No operation, and an empty loose source route.
            let options: &[u8] = if routed { &[1, 131, 3, 4] } else { &[] };
            let len = u16::try_from(20 + options.len() + payload.len()).unwrap();
            let len = len.to_be_bytes();
            let ihl = 0x45 + u8::from(routed);
            let head = [ihl, 0, len[0], len[1], 0, 0, flags, 0, 64, protocol, 0, 0];
            [&head, &from.octets()[..], &to.octets(), options, payload].concat()
        }
        (from, to) => {
            let v6 = |addr| match addr {
                IpAddr::V4(v4) => v4.to_ipv6_compatible(),
                IpAddr::V6(v6) => v6,
            };
            // A Routing header with one segment left.
            let routing = [protocol, 0, 0, 1, 0, 0, 0, 0];
            let (first, routing) = if routed {
                (43, &routing[..])
            } else {
                (protocol, &[][..])
            };
            let len = u16::try_from(routing.len() + payload.len()).unwrap();
            let len = len.to_be_bytes();
            let head = [0x60, 0, 0, 0, len[0], len[1], first, 64];
            [
                &head,
                &v6(from).octets()[..],
                &v6(to).octets(),
                routing,
                payload,
            ]
            .concat()
        }
    };
    (packet, routed)
}

fn is_icmp(info: &PacketInfo) -> bool {
    info.protocol == if info.source.is_ipv4() { 1 } else { 58 }
}

/// Whether one of `addresses` or `routes` has the address, read off the
/// lists.
fn has(addresses: &[AssignedAddress], routes: &[IpAddressRange], addr: IpAddr) -> bool {
    addresses.iter().any(|a| a.prefix.contains(addr))
        || routes
            .iter()
            .any(|r| r.start.is_ipv4() == addr.is_ipv4() && r.start <= addr && addr <= r.end)
}

/// Whether `addr` is of no use beyond its link: a link-local one, IPv4
/// broadcast, or a multicast one of the link or the node.
fn is_link_local(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            v4.is_link_local() || v4.octets()[..3] == [224, 0, 0] || v4.octets() == [255; 4]
        }
        IpAddr::V6(v6) => {
            v6.is_unicast_link_local() || v6.octets()[0] == 0xff && v6.octets()[1] & 15 <= 2
        }
    }
}

/// Sends `packet` both ways, which has a source route if it is `routed`.
fn pass(packet: &[u8], client: &Link, proxy: &Link, all_accepted: bool, routed: bool) {
    let Ok(info) = parse_packet(packet) else {
        for link in [client, proxy] {
            for checked in [link.check_incoming(packet), link.check_outgoing(packet)] {
                assert!(matches!(checked, Err(Rejection::Malformed(_))));
            }
        }
        return;
    };
    let up = (client.check_outgoing(packet), proxy.check_incoming(packet));
    let down = (proxy.check_outgoing(packet), client.check_incoming(packet));
    let checks = [up.0, up.1, down.0, down.1];
    for checked in checks.iter().flatten() {
        assert_eq!(*checked, info);
    }
    if routed || checks.contains(&Err(Rejection::SourceRoute)) {
        assert_eq!(checks, [Err(Rejection::SourceRoute); 4]);
        return;
    }
    if is_link_local(info.source) || is_link_local(info.destination) {
        // Only ICMPv6 to the nodes of the link passes, and echo replies to
        // one of them.
        let passes = match info.destination {
            IpAddr::V6(to) if info.protocol == 58 => {
                let to_all = to.octets()[0] == 0xff && to.octets()[1] & 15 == 2;
                if to.is_unicast_link_local() && packet[6] != 58 {
                    // Behind extension headers: alike at both ends.
                    checks[0].is_ok()
                } else {
                    to_all || to.is_unicast_link_local() && packet.get(40) == Some(&129)
                }
            }
            _ => false,
        };
        let expected = if passes {
            Ok(info)
        } else {
            Err(Rejection::LinkLocal)
        };
        assert_eq!(checks, [expected; 4]);
        return;
    }
    assert!(up.1.is_err() || up.0.is_ok(), "{up:?}");
    assert!(down.0.is_err() || down.1.is_ok(), "{down:?}");
    let known = !client.local_addresses().is_empty() || client.local_routes().is_some();
    if known && all_accepted {
        assert_eq!(up.0, up.1);
        assert_eq!(down.0, down.1);
    }
    let own_routes = proxy.local_routes().map_or(&[][..], RouteSet::ranges);
    let client_routes = proxy.peer_routes().ranges();
    let of_client = has(proxy.peer_addresses(), client_routes, info.source);
    let to_client = has(proxy.peer_addresses(), client_routes, info.destination);
    let to_proxy = has(proxy.local_addresses(), own_routes, info.destination);
    let of_proxy = has(proxy.local_addresses(), own_routes, info.source);
    // The addresses decide for ICMP; other protocols also need a route.
    if is_icmp(&info) {
        assert_eq!(up.1.is_ok(), of_client && to_proxy);
        assert_eq!(down.0.is_ok(), to_client);
    } else {
        assert!(up.1.is_err() || of_client && to_proxy);
        assert!(down.0.is_err() || of_proxy && to_client);
    }
}

/// The Internet checksum (RFC 1071) of the parts of `data`, each of an even
/// length but the last.
fn sums_to_ones(data: &[&[u8]]) -> bool {
    let words = data.iter().flat_map(|part| part.chunks(2));
    let word = |w: &[u8]| u32::from(w[0]) << 8 | u32::from(w.get(1).copied().unwrap_or(0));
    let mut sum: u32 = words.map(word).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

/// Checks a made ICMP message from `from` to `to`, and returns its body.
fn message(message: &[u8], from: IpAddr, to: IpAddr) -> &[u8] {
    let info = parse_packet(message).unwrap();
    assert_eq!((info.source, info.destination), (from, to));
    assert!(is_icmp(&info));
    if from.is_ipv4() {
        assert!(sums_to_ones(&[&message[..20]]));
        assert!(sums_to_ones(&[&message[20..]]));
        &message[20..]
    } else {
        let len = u32::try_from(message.len() - 40).unwrap().to_be_bytes();
        let pseudo = [&message[8..40], &len[..], &[0, 0, 0, 58]].concat();
        assert!(sums_to_ones(&[&pseudo, &message[40..]]));
        &message[40..]
    }
}

fn icmp(input: &mut Input<'_>, packet: &[u8]) {
    let router = address(input);
    let error = *input.pick(&[
        IcmpError::NoRoute,
        IcmpError::Prohibited,
        IcmpError::AddressUnreachable,
        IcmpError::SourcePolicy,
        IcmpError::TimeExceeded,
        IcmpError::TooBig { mtu: 1280 },
    ]);
    if let Some(reported) = icmp_error(error, router, packet) {
        let to = parse_packet(packet).unwrap().source;
        let body = message(&reported, router, to);
        assert!(reported.len() <= if to.is_ipv4() { 576 } else { 1280 });
        assert!(packet.starts_with(&body[8..]));
        assert_eq!(icmp_error(error, to, &reported), None);
        assert_eq!(echo_reply(&reported, to), None);
    }
    if let Some(reply) = echo_reply(packet, router) {
        let to = parse_packet(packet).unwrap().source;
        message(&reply, router, to);
        assert_eq!(echo_reply(&reply, to), None);
    }
    // The probe of a proxy at `router`, answered by any other host.
    let IpAddr::V6(source) = router else { return };
    let (id, sequence) = (input.u16(), input.u16());
    let probe = mtu_probe(source, id, sequence);
    assert_eq!(probe.len(), 1280);
    message(
        &probe,
        router,
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1).into(),
    );
    let own = IpPrefix::host(address(input)).addr();
    if let Some(reply) = echo_reply(&probe, own) {
        assert!(is_mtu_probe_reply(&reply, source, id));
        assert!(!is_mtu_probe_reply(&reply, source, id.wrapping_add(1)));
    } else {
        assert!(
            own.is_ipv4()
                || router == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                || router == IpAddr::V6(Ipv6Addr::LOCALHOST)
                || source.is_multicast()
        );
    }
}
