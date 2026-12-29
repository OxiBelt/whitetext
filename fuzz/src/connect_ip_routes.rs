//! `connect_ip_routes`: the route sets and address pools of IP proxying
//! (RFC 9484 §4.7) against simple models.
//!
//! The input is a program. Route sets are made from ranges or prefixes and
//! changed by every operation of `RouteSet`; the model holds, for each of a
//! few addresses at the ends and in the middle of both address spaces, the
//! protocols that have a route there. Each result must match the model at
//! each address and be a list of ranges that a `ROUTE_ADVERTISEMENT` may
//! have. Pools must lease each address that they have, once, and none that
//! is kept back.

use core::net::IpAddr;
use std::collections::BTreeSet;

use whitetext_core::connect_ip::{AddressPool, IpAddressRange, IpCapsule, IpPrefix, RouteSet};

use crate::input::Input;

/// How many operations a program has at most.
const OPS: usize = 16;
const PROTOCOLS: [u8; 5] = [0, 1, 6, 17, 58];

/// The `connect_ip_routes` fuzz target.
pub fn connect_ip_routes(data: &[u8]) {
    let mut input = Input::new(data);
    if input.bool() {
        pool(&mut input);
    } else {
        routes(&mut input);
    }
}

/// An address of one of the regions, by its last four bits.
pub(crate) fn address(input: &mut Input<'_>) -> IpAddr {
    let byte = input.byte();
    point(byte >> 7 == 0, (byte >> 4 & 7) % 3, byte & 15)
}

/// The address `low` of the lowest addresses, of the highest ones, or of
/// some between.
fn point(v4: bool, region: u8, low: u8) -> IpAddr {
    match (v4, region) {
        (true, 0) => [10, 0, 0, low].into(),
        (true, 1) => [0, 0, 0, low].into(),
        (true, _) => [255, 255, 255, 240 + low].into(),
        (false, 0) => (0x2001_0db8 << 96 | u128::from(low)).to_be_bytes().into(),
        (false, 1) => u128::from(low).to_be_bytes().into(),
        (false, _) => (u128::MAX - 15 + u128::from(low)).to_be_bytes().into(),
    }
}

/// Every address that [`address`] gives.
fn points() -> impl Iterator<Item = IpAddr> {
    let regions = [true, false].map(|v4| (0..3).map(move |region| (v4, region)));
    let regions = regions.into_iter().flatten();
    regions.flat_map(|(v4, region)| (0..16).map(move |low| point(v4, region, low)))
}

/// A prefix that has an address of [`address`], or nearly.
pub(crate) fn prefix(input: &mut Input<'_>) -> IpPrefix {
    let addr = address(input);
    let bits = if addr.is_ipv4() { 32 } else { 128 };
    let byte = input.byte();
    // Mostly the last bits.
    let len = if byte & 0x80 == 0 {
        bits - byte % 6
    } else {
        (byte & 0x7f).min(bits)
    };
    let cut = u32::from(bits - len);
    let addr = match addr {
        IpAddr::V4(v4) => {
            let kept = u32::MAX.checked_shl(cut).unwrap_or(0);
            IpAddr::V4((u32::from(v4) & kept).into())
        }
        IpAddr::V6(v6) => {
            let kept = u128::MAX.checked_shl(cut).unwrap_or(0);
            IpAddr::V6((u128::from(v6) & kept).into())
        }
    };
    IpPrefix::new(addr, len).unwrap()
}

/// Up to seven ranges as the input has them, which need not be in order.
pub(crate) fn ranges(input: &mut Input<'_>) -> Vec<IpAddressRange> {
    let count = input.choose(8);
    let range = |_| IpAddressRange {
        start: address(input),
        end: address(input),
        protocol: *input.pick(&PROTOCOLS),
    };
    (0..count).map(range).collect()
}

/// Whether `range` has `addr`, without regard to its protocol.
fn covers(range: &IpAddressRange, addr: IpAddr) -> bool {
    range.start.is_ipv4() == addr.is_ipv4() && range.start <= addr && addr <= range.end
}

/// Whether a `ROUTE_ADVERTISEMENT` may have `ranges` (§4.7.3).
fn may_advertise(ranges: &[IpAddressRange]) -> bool {
    let key = |r: &IpAddressRange| (!r.start.is_ipv4(), r.protocol);
    let proper = |r: &IpAddressRange| r.start.is_ipv4() == r.end.is_ipv4() && r.start <= r.end;
    let ordered = |pair: &[IpAddressRange]| {
        let (a, b) = (&pair[0], &pair[1]);
        key(a) < key(b) || key(a) == key(b) && a.end < b.start
    };
    let apart = |a: &IpAddressRange| {
        let overlaps = |b: &IpAddressRange| {
            a.start.is_ipv4() == b.start.is_ipv4() && a.start <= b.end && b.start <= a.end
        };
        a.protocol != 0 || !ranges.iter().any(|b| b.protocol != 0 && overlaps(b))
    };
    ranges.iter().all(proper) && ranges.windows(2).all(ordered) && ranges.iter().all(apart)
}

/// The routes at each of the [`points`], a bit for each of [`PROTOCOLS`].
type Model = Vec<(IpAddr, u8)>;

fn bit(protocol: u8) -> u8 {
    1 << PROTOCOLS.iter().position(|p| *p == protocol).unwrap()
}

fn icmp_of(addr: IpAddr) -> u8 {
    if addr.is_ipv4() { 1 } else { 58 }
}

fn model(f: impl Fn(IpAddr) -> u8) -> Model {
    points().map(|addr| (addr, f(addr))).collect()
}

fn check(set: &RouteSet, model: &Model) {
    assert!(may_advertise(set.ranges()), "{set:?}");
    assert_eq!(set.is_empty(), set.ranges().is_empty());
    let made = RouteSet::from_ranges(set.ranges().to_vec());
    assert_eq!(made.as_ref(), Ok(set));
    for &(addr, routes) in model {
        assert_eq!(set.contains_addr(addr), routes != 0, "{set:?} {addr}");
        for protocol in PROTOCOLS {
            let expected = if protocol == icmp_of(addr) {
                routes != 0
            } else {
                routes & (bit(0) | bit(protocol)) != 0
            };
            let found = set.contains(addr, protocol);
            assert_eq!(found, expected, "{set:?} {addr} {protocol}");
        }
    }
}

/// A set of routes and its model.
fn make(input: &mut Input<'_>) -> (RouteSet, Model) {
    if input.bool() {
        let count = input.choose(8);
        let prefixes: Vec<_> = (0..count).map(|_| prefix(input)).collect();
        let covered = |addr| prefixes.iter().any(|p| p.contains(addr));
        let model = model(|addr| u8::from(covered(addr)) * bit(0));
        return (RouteSet::from_prefixes(prefixes), model);
    }
    let ranges = ranges(input);
    let made = RouteSet::from_ranges(ranges.clone());
    assert_eq!(made.is_ok(), may_advertise(&ranges), "{ranges:?}");
    let Ok(set) = made else {
        return (RouteSet::new(), model(|_| 0));
    };
    let capsule = IpCapsule::from(set.clone()).to_capsule().unwrap();
    let decoded = IpCapsule::decode(&capsule).unwrap();
    assert_eq!(decoded, Some(IpCapsule::RouteAdvertisement(ranges.clone())));
    let at = |addr| {
        let covering = ranges.iter().filter(|r| covers(r, addr));
        covering.fold(0, |routes, r| routes | bit(r.protocol))
    };
    (set, model(at))
}

fn routes(input: &mut Input<'_>) {
    let (mut set, mut model) = make(input);
    check(&set, &model);
    for _ in 0..OPS {
        if input.is_empty() {
            break;
        }
        let keep = |model: &mut Model, kept: &dyn Fn(IpAddr) -> bool| {
            let others = model.iter_mut().filter(|(addr, _)| !kept(*addr));
            others.for_each(|(_, routes)| *routes = 0);
        };
        match input.choose(8) {
            0 => {
                let prefix = prefix(input);
                set = set.without(&prefix);
                keep(&mut model, &|addr| !prefix.contains(addr));
            }
            1 => {
                let prefix = prefix(input);
                set = set.within(&prefix);
                keep(&mut model, &|addr| prefix.contains(addr));
            }
            2 => {
                let (other, others) = make(input);
                set = set.intersection(&other);
                for ((_, routes), (_, other)) in model.iter_mut().zip(others) {
                    *routes *= u8::from(other != 0);
                }
            }
            3 => {
                set = set.any_protocol();
                for (_, routes) in &mut model {
                    *routes = u8::from(*routes != 0) * bit(0);
                }
            }
            4 => {
                let addr = address(input);
                set = set.with_icmp_to(addr);
                let (_, routes) = model.iter_mut().find(|(a, _)| *a == addr).unwrap();
                if *routes == 0 {
                    *routes = bit(icmp_of(addr));
                }
            }
            5 => {
                let protocol = *input.pick(&PROTOCOLS);
                set = set.for_protocol(protocol);
                for (_, routes) in &mut model {
                    let carried = *routes & (bit(0) | bit(protocol)) != 0;
                    *routes = u8::from(carried) * bit(protocol);
                }
            }
            6 => {
                let v4 = input.bool();
                set = set.of_version(v4);
                keep(&mut model, &|addr| addr.is_ipv4() == v4);
            }
            _ => (set, model) = make(input),
        }
        check(&set, &model);
    }
}

fn number(addr: IpAddr) -> u128 {
    match addr {
        IpAddr::V4(v4) => u32::from(v4).into(),
        IpAddr::V6(v6) => v6.into(),
    }
}

fn overlap(a: &IpPrefix, b: &IpPrefix) -> bool {
    a.contains(b.addr()) || b.contains(a.addr())
}

fn pool(input: &mut Input<'_>) {
    let prefix = prefix(input);
    let mut pool = AddressPool::new(prefix);
    let full = IpPrefix::host(prefix.addr()).prefix_len();
    let mut lease_len = full;
    if input.bool() {
        // At most 64 leases, to have them all below.
        let len = prefix.prefix_len().saturating_add(input.byte() % 8);
        let made = pool.clone().with_lease_len(len);
        assert_eq!(made.is_ok(), len <= full);
        if let Ok(made) = made {
            (pool, lease_len) = (made, len);
        }
    }
    if input.bool() {
        let router = address(input);
        let made = pool.clone().with_router(router);
        assert_eq!(made.is_ok(), router.is_ipv4() == prefix.addr().is_ipv4());
        pool = made.unwrap_or(pool);
    }
    // What the pool may lease, if that is not too much to list.
    let has_room = prefix.prefix_len() + 2 <= full;
    let may_lease = |lease: &IpPrefix| {
        let kept_back = has_room
            && lease.is_host()
            && (lease.addr() == prefix.addr()
                || lease.addr().is_ipv4() && lease.addr() == prefix.last_addr());
        lease.prefix_len() == lease_len
            && prefix.contains(lease.addr())
            && !pool_router(&pool, lease)
            && !kept_back
    };
    let all: Option<BTreeSet<u128>> = (lease_len - prefix.prefix_len() <= 7).then(|| {
        let step = 1u128.checked_shl(u32::from(full - lease_len));
        let count = 1u128 << (lease_len - prefix.prefix_len());
        let numbers = (0..count).map(|i| number(prefix.addr()) + i * step.unwrap_or(0));
        let lease = |n: &u128| {
            let addr = match prefix.addr() {
                IpAddr::V4(_) => IpAddr::V4(u32::try_from(*n).unwrap().into()),
                IpAddr::V6(_) => IpAddr::V6((*n).into()),
            };
            IpPrefix::new(addr, lease_len).unwrap()
        };
        numbers.filter(|n| may_lease(&lease(n))).collect()
    });
    let mut leases: Vec<IpPrefix> = Vec::new();
    let mut leasing = pool.clone();
    for _ in 0..8 * OPS {
        if input.is_empty() {
            break;
        }
        match input.choose(4) {
            0 if !leases.is_empty() => {
                let lease = leases.swap_remove(input.choose(leases.len()));
                leasing.release(&lease);
            }
            1 => {
                // One that it did not lease changes nothing.
                let other = self::prefix(input);
                if !leases.contains(&other) {
                    leasing.release(&other);
                }
            }
            op => {
                let preferred = (op == 2).then(|| self::prefix(input));
                let Some(lease) = leasing.lease(preferred) else {
                    // Used up.
                    assert_eq!(all.as_ref().map(BTreeSet::len), Some(leases.len()));
                    continue;
                };
                assert!(may_lease(&lease), "{lease:?}");
                assert!(!leases.iter().any(|other| overlap(other, &lease)));
                if let Some(preferred) = preferred
                    && may_lease(&preferred)
                    && !leases.contains(&preferred)
                {
                    assert_eq!(lease, preferred);
                }
                leases.push(lease);
            }
        }
    }
}

/// Whether `lease` has the router address of `pool`.
fn pool_router(pool: &AddressPool, lease: &IpPrefix) -> bool {
    pool.router().is_some_and(|router| lease.contains(router))
}
