//! The address and route capsules of IP proxying (§4.7).

use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::IpPrefix;
#[cfg(feature = "connect-ip-dns")]
use super::{DNS_ASSIGN, DnsConfiguration, Nat64Prefix, PREF64, dns, nat64};
use crate::capsule::{Capsule, varint};

/// The `ADDRESS_ASSIGN` capsule type (§4.7.1).
pub const ADDRESS_ASSIGN: u64 = 0x01;
/// The `ADDRESS_REQUEST` capsule type (§4.7.2).
pub const ADDRESS_REQUEST: u64 = 0x02;
/// The `ROUTE_ADVERTISEMENT` capsule type (§4.7.3).
pub const ROUTE_ADVERTISEMENT: u64 = 0x03;

/// An address or prefix assigned to the receiver (§4.7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AssignedAddress {
    /// The Request ID of the [`RequestedAddress`] this answers, or 0.
    pub request_id: u64,
    /// The prefix. An all-zero address with the full length (`0.0.0.0/32`,
    /// `::/128`) refuses the request of `request_id`.
    pub prefix: IpPrefix,
}

/// An address or prefix that the sender asks for (§4.7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RequestedAddress {
    /// The Request ID: never 0, and never reused by an endpoint.
    pub request_id: u64,
    /// The prefix asked for; an all-zero address asks for any address of
    /// that version with that prefix length.
    pub prefix: IpPrefix,
}

/// A range of addresses that the sender routes (§4.7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpAddressRange {
    /// The first address, of the same version as `end` and not above it.
    pub start: IpAddr,
    /// The last address.
    pub end: IpAddr,
    /// The IP protocol that may be sent to the range, 0 for all. ICMP is
    /// always allowed.
    pub protocol: u8,
}

/// A capsule of IP proxying (§4.7), or of an extension by feature.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IpCapsule {
    /// `ADDRESS_ASSIGN`: every address now assigned to the receiver; an
    /// empty list removes them all.
    AddressAssign(Vec<AssignedAddress>),
    /// `ADDRESS_REQUEST`: one or more requested addresses.
    AddressRequest(Vec<RequestedAddress>),
    /// `ROUTE_ADVERTISEMENT`: every range the sender routes, ordered by
    /// IP version, then protocol, then address, without overlaps; it
    /// supersedes earlier advertisements.
    RouteAdvertisement(Vec<IpAddressRange>),
    /// `DNS_ASSIGN`: every DNS configuration that the sender has for the
    /// receiver; an empty list withdraws them all
    /// (draft-ietf-masque-connect-ip-dns-07 §3.4).
    #[cfg(feature = "connect-ip-dns")]
    DnsAssign(Vec<DnsConfiguration>),
    /// `PREF64`: every NAT64 prefix that the sender knows of; an empty list
    /// withdraws them all (draft-ietf-masque-connect-ip-dns-07 §4.1).
    #[cfg(feature = "connect-ip-dns")]
    Pref64(Vec<Nat64Prefix>),
}

impl IpCapsule {
    /// Reads `capsule`: `Ok(None)` for another capsule type. A malformed
    /// value, an `ADDRESS_REQUEST` without addresses, with Request ID 0 or
    /// with a Request ID twice, and an unordered or overlapping
    /// `ROUTE_ADVERTISEMENT` fail: the receiver must then abort the stream
    /// (§4.7, RFC 9297 §3.3). Ranges for all protocols that overlap ranges
    /// of another protocol are left to [`RouteSet::from_ranges`], since
    /// finding them is optional (§4.7.3).
    ///
    /// [`RouteSet::from_ranges`]: super::RouteSet::from_ranges
    pub fn decode(capsule: &Capsule) -> Result<Option<Self>, InvalidIpCapsule> {
        let mut input = capsule.value.as_slice();
        let decoded = match capsule.capsule_type {
            ADDRESS_ASSIGN => {
                let mut addresses = Vec::new();
                while !input.is_empty() {
                    let request_id = read_varint(&mut input)?;
                    let prefix = read_prefix(&mut input)?;
                    addresses.push(AssignedAddress { request_id, prefix });
                }
                Self::AddressAssign(addresses)
            }
            ADDRESS_REQUEST => {
                let mut addresses = Vec::new();
                while !input.is_empty() {
                    let request_id = read_varint(&mut input)?;
                    let prefix = read_prefix(&mut input)?;
                    addresses.push(RequestedAddress { request_id, prefix });
                }
                Self::AddressRequest(addresses)
            }
            ROUTE_ADVERTISEMENT => {
                let mut ranges = Vec::new();
                while !input.is_empty() {
                    let version = read_u8(&mut input)?;
                    let start = read_addr(&mut input, version)?;
                    let end = read_addr(&mut input, version)?;
                    let protocol = read_u8(&mut input)?;
                    ranges.push(IpAddressRange {
                        start,
                        end,
                        protocol,
                    });
                }
                Self::RouteAdvertisement(ranges)
            }
            #[cfg(feature = "connect-ip-dns")]
            DNS_ASSIGN => Self::DnsAssign(dns::decode(input)?),
            #[cfg(feature = "connect-ip-dns")]
            PREF64 => Self::Pref64(nat64::decode(input)?),
            _ => return Ok(None),
        };
        decoded.check()?;
        Ok(Some(decoded))
    }

    /// The capsule, once the same checks as [`decode`](Self::decode)
    /// pass. The nameservers of a `DNS_ASSIGN` must also have service
    /// parameters that comply with each other's requirements (RFC 9460
    /// §2.4.3).
    pub fn to_capsule(&self) -> Result<Capsule, InvalidIpCapsule> {
        self.check()?;
        let mut value = Vec::new();
        let capsule_type = match self {
            Self::AddressAssign(addresses) => {
                for address in addresses {
                    write_varint(address.request_id, &mut value)?;
                    write_prefix(&address.prefix, &mut value);
                }
                ADDRESS_ASSIGN
            }
            Self::AddressRequest(addresses) => {
                for address in addresses {
                    write_varint(address.request_id, &mut value)?;
                    write_prefix(&address.prefix, &mut value);
                }
                ADDRESS_REQUEST
            }
            Self::RouteAdvertisement(ranges) => {
                for range in ranges {
                    value.push(version(range.start));
                    write_addr(range.start, &mut value);
                    write_addr(range.end, &mut value);
                    value.push(range.protocol);
                }
                ROUTE_ADVERTISEMENT
            }
            #[cfg(feature = "connect-ip-dns")]
            Self::DnsAssign(configurations) => {
                value = dns::encode(configurations)?;
                DNS_ASSIGN
            }
            #[cfg(feature = "connect-ip-dns")]
            Self::Pref64(prefixes) => {
                value = nat64::encode(prefixes);
                PREF64
            }
        };
        Ok(Capsule::new(capsule_type, value))
    }

    pub(super) fn check(&self) -> Result<(), InvalidIpCapsule> {
        match self {
            Self::AddressAssign(_) => Ok(()),
            // Checked when they are read and written.
            #[cfg(feature = "connect-ip-dns")]
            Self::DnsAssign(_) | Self::Pref64(_) => Ok(()),
            Self::AddressRequest(addresses) => {
                if addresses.is_empty() {
                    return Err(InvalidIpCapsule("ADDRESS_REQUEST without addresses"));
                }
                if addresses.iter().any(|a| a.request_id == 0) {
                    return Err(InvalidIpCapsule("Request ID 0"));
                }
                // Request IDs are never reused (§4.7.2), so one capsule
                // cannot hold an ID twice.
                let mut ids: Vec<u64> = addresses.iter().map(|a| a.request_id).collect();
                ids.sort_unstable();
                if ids.windows(2).any(|pair| pair[0] == pair[1]) {
                    return Err(InvalidIpCapsule("Request ID used twice"));
                }
                Ok(())
            }
            Self::RouteAdvertisement(ranges) => {
                for range in ranges {
                    if version(range.start) != version(range.end) || range.start > range.end {
                        return Err(InvalidIpCapsule("invalid address range"));
                    }
                }
                for pair in ranges.windows(2) {
                    let [a, b] = pair else { continue };
                    let ordered = match version(a.start).cmp(&version(b.start)) {
                        core::cmp::Ordering::Less => true,
                        core::cmp::Ordering::Greater => false,
                        core::cmp::Ordering::Equal => match a.protocol.cmp(&b.protocol) {
                            core::cmp::Ordering::Less => true,
                            core::cmp::Ordering::Greater => false,
                            core::cmp::Ordering::Equal => a.end < b.start,
                        },
                    };
                    if !ordered {
                        return Err(InvalidIpCapsule("unordered or overlapping ranges"));
                    }
                }
                Ok(())
            }
        }
    }
}

/// The IP version field of `addr`.
fn version(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 6,
    }
}

fn read_u8(input: &mut &[u8]) -> Result<u8, InvalidIpCapsule> {
    let (&byte, rest) = input.split_first().ok_or(TRUNCATED)?;
    *input = rest;
    Ok(byte)
}

pub(super) fn read_varint(input: &mut &[u8]) -> Result<u64, InvalidIpCapsule> {
    let (value, len) = varint::decode(input).ok_or(TRUNCATED)?;
    *input = &input[len..];
    Ok(value)
}

fn read_addr(input: &mut &[u8], version: u8) -> Result<IpAddr, InvalidIpCapsule> {
    match version {
        4 => {
            let (bytes, rest) = input.split_first_chunk::<4>().ok_or(TRUNCATED)?;
            *input = rest;
            Ok(IpAddr::V4(Ipv4Addr::from(*bytes)))
        }
        6 => {
            let (bytes, rest) = input.split_first_chunk::<16>().ok_or(TRUNCATED)?;
            *input = rest;
            Ok(IpAddr::V6(Ipv6Addr::from(*bytes)))
        }
        _ => Err(InvalidIpCapsule("IP version not 4 or 6")),
    }
}

fn read_prefix(input: &mut &[u8]) -> Result<IpPrefix, InvalidIpCapsule> {
    let version = read_u8(input)?;
    let addr = read_addr(input, version)?;
    let len = read_u8(input)?;
    IpPrefix::new(addr, len).map_err(|_| InvalidIpCapsule("invalid IP prefix"))
}

fn write_varint(value: u64, out: &mut Vec<u8>) -> Result<(), InvalidIpCapsule> {
    if !varint::encode(value, out) {
        return Err(InvalidIpCapsule("Request ID too large"));
    }
    Ok(())
}

fn write_addr(addr: IpAddr, out: &mut Vec<u8>) {
    match addr {
        IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
    }
}

fn write_prefix(prefix: &IpPrefix, out: &mut Vec<u8>) {
    out.push(version(prefix.addr()));
    write_addr(prefix.addr(), out);
    out.push(prefix.prefix_len());
}

pub(super) const TRUNCATED: InvalidIpCapsule = InvalidIpCapsule("truncated capsule");

/// Why an IP proxying capsule is malformed (§4.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidIpCapsule(pub(super) &'static str);

impl InvalidIpCapsule {
    /// A capsule longer than its receiver takes, which a receiver cannot
    /// act on and must not ignore: the peer would count on what it said.
    pub const TOO_LONG: Self = Self("capsule too long");
    /// A Request ID of an address that the peer still has, which it must
    /// not use again (§4.7.2).
    pub const REUSED_REQUEST_ID: Self = Self("Request ID used again");
    /// A `DNS_ASSIGN` of an end that has not advertised its routes, which
    /// have to come first (draft-ietf-masque-connect-ip-dns-07 §5): its peer
    /// could not tell which nameservers are in the tunnel.
    #[cfg(feature = "connect-ip-dns")]
    pub const DNS_BEFORE_ROUTES: Self = Self("DNS_ASSIGN before ROUTE_ADVERTISEMENT");

    /// What is wrong.
    pub fn reason(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for InvalidIpCapsule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid IP proxying capsule: {}", self.0)
    }
}

impl core::error::Error for InvalidIpCapsule {}
