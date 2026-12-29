//! Sets of routes: the address ranges of `ROUTE_ADVERTISEMENT` capsules
//! (§4.7.3).

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::scope::{from_u128, icmp_of, is_icmp, to_u128};
use super::{InvalidIpCapsule, IpAddressRange, IpCapsule, IpPrefix};

/// The address ranges that one end of an IP tunnel routes, in the order
/// that a `ROUTE_ADVERTISEMENT` needs (§4.7.3): by IP version, then
/// protocol, then address. No two ranges of one protocol overlap, and no
/// range for all protocols (0) overlaps one for a single protocol.
///
/// ```
/// use whitetext_core::connect_ip::{IpPrefix, RouteSet};
///
/// let office = IpPrefix::new("192.0.2.0".parse()?, 24)?;
/// let printer = IpPrefix::host("192.0.2.42".parse()?);
/// let routes = RouteSet::from_prefixes([office]).without(&printer);
/// assert_eq!(routes.ranges().len(), 2);
/// assert!(routes.contains("192.0.2.41".parse()?, 6));
/// assert!(!routes.contains("192.0.2.42".parse()?, 6));
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteSet {
    ranges: Vec<IpAddressRange>,
}

impl RouteSet {
    /// No routes.
    pub const fn new() -> Self {
        Self { ranges: Vec::new() }
    }

    /// The ranges of a `ROUTE_ADVERTISEMENT`, checked as
    /// [`IpCapsule::decode`] does, and for the overlaps of ranges for all
    /// protocols with others, which an endpoint must not send and must
    /// abort the stream for once it finds them.
    pub fn from_ranges(ranges: Vec<IpAddressRange>) -> Result<Self, InvalidIpCapsule> {
        let capsule = IpCapsule::RouteAdvertisement(ranges);
        capsule.check()?;
        let IpCapsule::RouteAdvertisement(ranges) = capsule else {
            return Ok(Self::new());
        };
        let set = Self { ranges };
        for range in set.ranges.iter().filter(|r| r.protocol != 0) {
            // The ranges for all protocols do not overlap each other, so
            // the last that starts at or before the end of `range` is the
            // one that would reach into it.
            if let Some(all) = set.last_from(range.end, 0)
                && all.end >= range.start
            {
                return Err(InvalidIpCapsule("route overlaps one for all protocols"));
            }
        }
        Ok(set)
    }

    /// The routes to every address of `prefixes`, which may overlap, for
    /// all protocols.
    pub fn from_prefixes(prefixes: impl IntoIterator<Item = IpPrefix>) -> Self {
        let ranges = prefixes.into_iter().map(|prefix| IpAddressRange {
            start: prefix.addr(),
            end: prefix.last_addr(),
            protocol: 0,
        });
        merge(ranges.collect())
    }

    /// The set without the addresses of `prefix`.
    #[must_use]
    pub fn without(&self, prefix: &IpPrefix) -> Self {
        let (first, last) = (prefix.addr(), prefix.last_addr());
        let mut ranges = Vec::with_capacity(self.ranges.len() + 1);
        for range in &self.ranges {
            if range.start.is_ipv4() != first.is_ipv4() || range.end < first || range.start > last {
                ranges.push(*range);
                continue;
            }
            // `first` is above the lowest address and `last` below the
            // highest where the range goes on past them.
            if range.start < first {
                ranges.push(IpAddressRange {
                    end: from_u128(first, to_u128(first) - 1),
                    ..*range
                });
            }
            if range.end > last {
                ranges.push(IpAddressRange {
                    start: from_u128(last, to_u128(last) + 1),
                    ..*range
                });
            }
        }
        Self { ranges }
    }

    /// The part of the set within `prefix`.
    #[must_use]
    pub fn within(&self, prefix: &IpPrefix) -> Self {
        self.intersection(&Self::from_prefixes([*prefix]))
    }

    /// The part of the set within the addresses of `other`, whatever the
    /// protocols of its ranges are.
    #[must_use]
    pub fn intersection(&self, other: &Self) -> Self {
        let others = other.any_protocol();
        let mut ranges = Vec::new();
        for range in &self.ranges {
            // The merged ranges are apart and in order, so those that
            // reach into `range` follow each other.
            let from = others.ranges.partition_point(|o| o.end < range.start);
            let reaching = others.ranges[from..].iter();
            for o in reaching.take_while(|o| o.start <= range.end) {
                ranges.push(IpAddressRange {
                    start: range.start.max(o.start),
                    end: range.end.min(o.end),
                    protocol: range.protocol,
                });
            }
        }
        Self { ranges }
    }

    /// The addresses of the set, as routes for all protocols.
    #[must_use]
    pub fn any_protocol(&self) -> Self {
        merge(self.ranges.clone())
    }

    /// The set with ICMP to `addr` added, unless it has a route there: for
    /// the address of a proxy that is outside of what it routes, so that
    /// its peer can answer it.
    #[must_use]
    pub fn with_icmp_to(mut self, addr: IpAddr) -> Self {
        if !self.contains_addr(addr) {
            let route = IpAddressRange {
                start: addr,
                end: addr,
                protocol: icmp_of(addr),
            };
            let at = self.ranges.partition_point(|r| {
                (!r.start.is_ipv4(), r.protocol, r.start) < (!addr.is_ipv4(), route.protocol, addr)
            });
            self.ranges.insert(at, route);
        }
        self
    }

    /// The part of the set that carries `protocol`, as routes for that
    /// protocol only. Protocol 0 means all protocols in a route, so it
    /// returns the ranges for all protocols.
    #[must_use]
    pub fn for_protocol(&self, protocol: u8) -> Self {
        let mut ranges: Vec<IpAddressRange> = self
            .ranges
            .iter()
            .filter(|r| r.protocol == 0 || r.protocol == protocol)
            .map(|r| IpAddressRange { protocol, ..*r })
            .collect();
        // The ranges for all protocols and those for `protocol` do not
        // overlap, but they interleave.
        ranges.sort_unstable_by_key(|r| r.start);
        Self { ranges }
    }

    /// The set without the addresses of the other IP version than `v4`
    /// says: IPv4 only if it is `true`, IPv6 only if not.
    #[must_use]
    pub fn of_version(&self, v4: bool) -> Self {
        let ranges = self.ranges.iter().filter(|r| r.start.is_ipv4() == v4);
        Self {
            ranges: ranges.copied().collect(),
        }
    }

    /// Whether a packet of `protocol` may go to `addr`: a range that holds
    /// it is for all protocols or for this one, or the protocol is the
    /// ICMP of the address's IP version, which every route carries.
    pub fn contains(&self, addr: IpAddr, protocol: u8) -> bool {
        if is_icmp(addr, protocol) {
            return self.contains_addr(addr);
        }
        self.holds(addr, 0) || protocol != 0 && self.holds(addr, protocol)
    }

    /// Whether a range of any protocol holds `addr`.
    pub fn contains_addr(&self, addr: IpAddr) -> bool {
        // One lookup for each protocol that has ranges of this version.
        let mut next = self
            .ranges
            .partition_point(|r| r.start.is_ipv4() && !addr.is_ipv4());
        while let Some(group) = self.ranges.get(next) {
            if group.start.is_ipv4() != addr.is_ipv4() {
                return false;
            }
            if self.holds(addr, group.protocol) {
                return true;
            }
            let key = (!addr.is_ipv4(), group.protocol);
            next = self
                .ranges
                .partition_point(|r| (!r.start.is_ipv4(), r.protocol) <= key);
        }
        false
    }

    /// Whether the set has no routes.
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// The ranges, in order.
    pub fn ranges(&self) -> &[IpAddressRange] {
        &self.ranges
    }

    /// Whether a range for exactly `protocol` holds `addr`.
    fn holds(&self, addr: IpAddr, protocol: u8) -> bool {
        self.last_from(addr, protocol)
            .is_some_and(|r| r.end >= addr)
    }

    /// The last range for exactly `protocol` that starts at or before
    /// `addr`, of the same IP version.
    fn last_from(&self, addr: IpAddr, protocol: u8) -> Option<&IpAddressRange> {
        let key = (!addr.is_ipv4(), protocol, addr);
        let after = self
            .ranges
            .partition_point(|r| (!r.start.is_ipv4(), r.protocol, r.start) <= key);
        let range = self.ranges.get(after.checked_sub(1)?)?;
        (range.protocol == protocol && range.start.is_ipv4() == addr.is_ipv4()).then_some(range)
    }
}

/// The union of the addresses of `ranges`, for all protocols.
fn merge(mut ranges: Vec<IpAddressRange>) -> RouteSet {
    ranges.sort_unstable_by_key(|r| (r.start, r.end));
    let mut merged: Vec<IpAddressRange> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(last) = merged.last_mut()
            && last.start.is_ipv4() == range.start.is_ipv4()
            && to_u128(range.start) <= to_u128(last.end).saturating_add(1)
        {
            last.end = last.end.max(range.end);
        } else {
            merged.push(IpAddressRange {
                protocol: 0,
                ..range
            });
        }
    }
    RouteSet { ranges: merged }
}

impl From<RouteSet> for IpCapsule {
    fn from(routes: RouteSet) -> Self {
        Self::RouteAdvertisement(routes.ranges)
    }
}

/// The prefixes that an IP proxy never routes, whatever it is configured
/// for: this network (`0.0.0.0/8`, `::`), loopback, link-local (§7.2),
/// multicast and reserved addresses, and IPv4 addresses mapped into IPv6,
/// which would reach around the rules for IPv4.
///
/// Where a NAT64 translator is behind the proxy, its prefix, such as
/// `64:ff9b::/96`, reaches IPv4 addresses too, and needs rules of its own.
pub const UNROUTABLE: [IpPrefix; 10] = [
    v4([0, 0, 0, 0], 8),
    v4([127, 0, 0, 0], 8),
    v4([169, 254, 0, 0], 16),
    v4([224, 0, 0, 0], 4),
    v4([240, 0, 0, 0], 4),
    v6([0; 8], 128),
    v6([0, 0, 0, 0, 0, 0, 0, 1], 128),
    v6([0, 0, 0, 0, 0, 0xffff, 0, 0], 96),
    v6([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
    v6([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),
];

const fn v4(a: [u8; 4], len: u8) -> IpPrefix {
    IpPrefix {
        addr: IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3])),
        len,
    }
}

const fn v6(a: [u16; 8], len: u8) -> IpPrefix {
    IpPrefix {
        addr: IpAddr::V6(Ipv6Addr::new(
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7],
        )),
        len,
    }
}
