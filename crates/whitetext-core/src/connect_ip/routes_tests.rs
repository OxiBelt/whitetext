use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::net::IpAddr;

use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn prefix(s: &str) -> IpPrefix {
    let (addr, len) = s.split_once('/').unwrap();
    IpPrefix::new(ip(addr), len.parse().unwrap()).unwrap()
}

fn range(start: &str, end: &str, protocol: u8) -> IpAddressRange {
    IpAddressRange {
        start: ip(start),
        end: ip(end),
        protocol,
    }
}

fn shown(routes: &RouteSet) -> Vec<String> {
    let show = |r: &IpAddressRange| alloc::format!("{}-{} {}", r.start, r.end, r.protocol);
    routes.ranges().iter().map(show).collect()
}

#[test]
fn last_addresses() {
    for (p, last) in [
        ("0.0.0.0/0", "255.255.255.255"),
        ("192.0.2.0/24", "192.0.2.255"),
        ("192.0.2.7/32", "192.0.2.7"),
        ("::/0", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ("2001:db8::/32", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"),
        ("::1/128", "::1"),
    ] {
        assert_eq!(prefix(p).last_addr(), ip(last), "{p}");
    }
}

#[test]
fn prefixes_merge() {
    let routes = RouteSet::from_prefixes([
        prefix("2001:db8::/33"),
        prefix("192.0.2.128/25"),
        prefix("192.0.2.0/25"),
        prefix("192.0.2.64/26"),
        prefix("198.51.100.0/24"),
        prefix("2001:db8:8000::/33"),
    ]);
    assert_eq!(
        shown(&routes),
        [
            "192.0.2.0-192.0.2.255 0",
            "198.51.100.0-198.51.100.255 0",
            "2001:db8::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff 0",
        ]
    );
    // The whole of both versions: neither end overflows or runs together.
    let all = RouteSet::from_prefixes([prefix("::/0"), prefix("0.0.0.0/0"), prefix("::/0")]);
    assert_eq!(all.ranges().len(), 2);
    assert!(RouteSet::from_prefixes([]).is_empty());
}

#[test]
fn prefixes_come_out() {
    // The split tunnel of §8.1, Figure 16.
    let routes =
        RouteSet::from_prefixes([prefix("192.0.2.0/24")]).without(&prefix("192.0.2.42/32"));
    assert_eq!(
        shown(&routes),
        ["192.0.2.0-192.0.2.41 0", "192.0.2.43-192.0.2.255 0"]
    );
    // At either end, whole, and past the ends of the address space.
    let whole = RouteSet::from_prefixes([prefix("0.0.0.0/0"), prefix("::/0")]);
    assert_eq!(
        shown(&whole.without(&prefix("0.0.0.0/1")).without(&prefix("::/0"))),
        ["128.0.0.0-255.255.255.255 0"]
    );
    assert_eq!(
        shown(
            &whole
                .without(&prefix("128.0.0.0/1"))
                .without(&prefix("::/0"))
        ),
        ["0.0.0.0-127.255.255.255 0"]
    );
    let mut routes = whole.clone();
    for prefix in &UNROUTABLE {
        routes = routes.without(prefix);
    }
    for refused in [
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "169.254.169.254",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "fe80::1",
        "febf::1",
        "ff02::1",
    ] {
        assert!(!routes.contains(ip(refused), 6), "{refused}");
        assert!(whole.contains(ip(refused), 6), "{refused}");
    }
    for allowed in [
        "1.1.1.1",
        "10.0.0.1",
        "223.255.255.255",
        "::2",
        "2001:db8::1",
        "fd00::1",
    ] {
        assert!(routes.contains(ip(allowed), 6), "{allowed}");
    }
    // What is left is a valid advertisement.
    assert_eq!(RouteSet::from_ranges(routes.ranges().to_vec()), Ok(routes));
}

#[test]
fn unroutable_prefixes_are_prefixes() {
    for p in &UNROUTABLE {
        assert_eq!(IpPrefix::new(p.addr(), p.prefix_len()), Ok(*p));
    }
}

#[test]
fn scoping() {
    let routes = RouteSet::from_ranges(vec![
        range("10.0.0.0", "10.0.0.255", 0),
        range("192.0.2.0", "192.0.2.9", 6),
        range("10.0.1.0", "10.0.1.9", 17),
        range("192.0.2.0", "192.0.2.255", 17),
        range("2001:db8::", "2001:db8::ffff", 0),
    ])
    .unwrap();
    assert!(routes.contains(ip("10.0.0.7"), 132));
    assert!(routes.contains(ip("192.0.2.9"), 6));
    assert!(!routes.contains(ip("192.0.2.10"), 6));
    assert!(routes.contains(ip("192.0.2.10"), 17));
    // A packet of protocol 0 (HOPOPT) needs a route for all protocols.
    assert!(!routes.contains(ip("192.0.2.1"), 0));
    assert!(routes.contains(ip("10.0.0.1"), 0));
    // ICMP goes wherever there is a route; ICMPv6 is not IPv4's ICMP.
    assert!(routes.contains(ip("192.0.2.200"), 1));
    assert!(!routes.contains(ip("192.0.2.200"), 58));
    assert!(routes.contains(ip("2001:db8::1"), 58));
    assert!(!routes.contains(ip("2001:db9::1"), 58));
    assert!(!routes.contains(ip("198.51.100.1"), 1));
    assert_eq!(
        shown(&routes.for_protocol(17).within(&prefix("192.0.2.0/29"))),
        ["192.0.2.0-192.0.2.7 17"]
    );
    assert_eq!(
        shown(&routes.for_protocol(17).of_version(true)),
        [
            "10.0.0.0-10.0.0.255 17",
            "10.0.1.0-10.0.1.9 17",
            "192.0.2.0-192.0.2.255 17",
        ]
    );
    assert_eq!(routes.of_version(false).ranges().len(), 1);
    assert!(routes.within(&prefix("203.0.113.0/24")).is_empty());
}

#[test]
fn intersections() {
    let routes = RouteSet::from_ranges(vec![
        range("10.0.0.0", "10.0.0.9", 6),
        range("10.0.0.20", "10.0.0.29", 6),
        range("10.0.0.5", "10.0.0.24", 17),
        range("2001:db8::", "2001:db8::ffff", 0),
    ])
    .unwrap();
    assert_eq!(
        shown(&routes.any_protocol()),
        ["10.0.0.0-10.0.0.29 0", "2001:db8::-2001:db8::ffff 0"]
    );
    let other = RouteSet::from_ranges(vec![
        range("10.0.0.8", "10.0.0.8", 1),
        range("10.0.0.22", "10.0.0.23", 2),
        range("::", "2001:db8::", 0),
    ])
    .unwrap();
    let both = routes.intersection(&other);
    assert_eq!(
        shown(&both),
        [
            "10.0.0.8-10.0.0.8 6",
            "10.0.0.22-10.0.0.23 6",
            "10.0.0.8-10.0.0.8 17",
            "10.0.0.22-10.0.0.23 17",
            "2001:db8::-2001:db8:: 0",
        ]
    );
    assert_eq!(RouteSet::from_ranges(both.ranges().to_vec()), Ok(both));
    assert!(routes.intersection(&RouteSet::new()).is_empty());
}

#[test]
fn icmp_to_the_router() {
    let routes = RouteSet::from_ranges(vec![
        range("203.0.113.0", "203.0.113.9", 17),
        range("::9", "::9", 17),
    ])
    .unwrap();
    assert_eq!(routes.clone().with_icmp_to(ip("203.0.113.1")), routes);
    let with = routes.with_icmp_to(ip("192.0.2.1")).with_icmp_to(ip("::1"));
    assert_eq!(
        shown(&with),
        [
            "192.0.2.1-192.0.2.1 1",
            "203.0.113.0-203.0.113.9 17",
            "::9-::9 17",
            "::1-::1 58"
        ]
    );
    assert!(with.contains(ip("192.0.2.1"), 1) && !with.contains(ip("192.0.2.1"), 17));
    assert_eq!(RouteSet::from_ranges(with.ranges().to_vec()), Ok(with));
}

#[test]
fn ranges_for_all_protocols_must_not_overlap_others() {
    let overlap = Err(InvalidIpCapsule("route overlaps one for all protocols"));
    for other in [
        range("192.0.2.5", "192.0.2.5", 17),
        range("192.0.1.0", "192.0.2.0", 17),
        range("192.0.2.9", "192.0.3.0", 17),
        range("192.0.1.0", "192.0.3.0", 17),
    ] {
        let ranges = vec![range("192.0.2.0", "192.0.2.9", 0), other];
        assert_eq!(RouteSet::from_ranges(ranges), overlap, "{other:?}");
    }
    let apart = vec![
        range("192.0.2.0", "192.0.2.9", 0),
        range("192.0.2.10", "192.0.2.10", 17),
        range("::", "::ffff", 17),
    ];
    assert!(RouteSet::from_ranges(apart).is_ok());
    // The rules that every advertisement is checked for.
    let unordered = vec![
        range("192.0.2.9", "192.0.2.9", 0),
        range("10.0.0.1", "10.0.0.1", 0),
    ];
    assert!(RouteSet::from_ranges(unordered).is_err());
    assert!(RouteSet::from_ranges(vec![range("::2", "::1", 0)]).is_err());
}

fn leases(pool: &mut AddressPool) -> Vec<String> {
    core::iter::from_fn(|| pool.lease(None))
        .take(20)
        .map(|p| p.to_string())
        .collect()
}

#[test]
fn pools_lease_what_is_not_reserved() {
    let mut pool = AddressPool::new(prefix("192.0.2.0/29"));
    assert_eq!(
        leases(&mut pool),
        [
            "192.0.2.2/32",
            "192.0.2.3/32",
            "192.0.2.4/32",
            "192.0.2.5/32",
            "192.0.2.6/32"
        ]
    );
    pool.release(&prefix("192.0.2.4/32"));
    pool.release(&prefix("192.0.2.4/32"));
    pool.release(&prefix("198.51.100.1/32"));
    assert_eq!(leases(&mut pool), ["192.0.2.4/32"]);

    let mut pool = AddressPool::new(prefix("2001:db8::/126"));
    assert_eq!(pool.router(), Some(ip("2001:db8::1")));
    assert_eq!(leases(&mut pool), ["2001:db8::2/128", "2001:db8::3/128"]);

    // Small prefixes have only client addresses.
    let mut pool = AddressPool::new(prefix("192.0.2.4/31"));
    assert_eq!(pool.router(), None);
    assert_eq!(leases(&mut pool), ["192.0.2.4/32", "192.0.2.5/32"]);
    let mut pool = AddressPool::new(prefix("2001:db8::9/128"));
    assert_eq!(leases(&mut pool), ["2001:db8::9/128"]);
    // The largest does not overflow.
    let mut pool = AddressPool::new(prefix("::/0"));
    assert_eq!(pool.lease(None), Some(prefix("::2/128")));
    let last = prefix("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128");
    assert_eq!(pool.lease(Some(last)), Some(last));
}

#[test]
fn pools_go_round_and_take_preferences() {
    let mut pool = AddressPool::new(prefix("192.0.2.0/24"));
    let first = pool.lease(None).unwrap();
    pool.release(&first);
    assert_ne!(pool.lease(None), Some(first));
    let wanted = prefix("192.0.2.77/32");
    assert_eq!(pool.lease(Some(wanted)), Some(wanted));
    // Taken, reserved, outside and of another length: any other instead.
    for other in [
        "192.0.2.77/32",
        "192.0.2.1/32",
        "192.0.2.255/32",
        "10.0.0.1/32",
        "192.0.2.0/25",
    ] {
        let lease = pool.lease(Some(prefix(other))).unwrap();
        assert!(lease.is_host() && lease != prefix(other), "{other}");
    }
}

#[test]
fn pools_of_networks() {
    let mut pool = AddressPool::new(prefix("2001:db8::/62"))
        .with_lease_len(64)
        .unwrap();
    // The first network holds the router address.
    assert_eq!(
        leases(&mut pool),
        [
            "2001:db8:0:1::/64",
            "2001:db8:0:2::/64",
            "2001:db8:0:3::/64"
        ]
    );
    let mut pool = AddressPool::new(prefix("2001:db8::/62"))
        .with_router(ip("fd00::1"))
        .unwrap()
        .with_lease_len(62)
        .unwrap();
    assert_eq!(leases(&mut pool), ["2001:db8::/62"]);
    let pool = AddressPool::new(prefix("192.0.2.0/24"));
    assert!(pool.clone().with_lease_len(23).is_err());
    assert!(pool.clone().with_lease_len(33).is_err());
    assert!(pool.with_router(ip("::1")).is_err());
}

#[test]
fn full_pools_answer_at_once() {
    // Each of these would take seconds if it looked at every lease.
    let mut pool = AddressPool::new(prefix("10.0.0.0/14"));
    let mut count = 0;
    while pool.lease(None).is_some() {
        count += 1;
    }
    assert_eq!(count, (1 << 18) - 3);
    let router = pool.router().map(IpPrefix::host);
    for _ in 0..100_000 {
        assert_eq!(pool.lease(router), None);
    }
    // What is kept back does not come free.
    pool.release(&router.unwrap());
    pool.release(&prefix("10.0.0.0/32"));
    assert_eq!(pool.lease(None), None);
    for returned in ["10.1.2.3/32", "10.3.255.254/32", "10.0.0.2/32"] {
        pool.release(&prefix(returned));
        assert_eq!(pool.lease(None), Some(prefix(returned)));
        assert_eq!(pool.lease(None), None);
    }
}
