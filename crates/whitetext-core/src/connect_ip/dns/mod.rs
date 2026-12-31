//! DNS configuration of IP tunnels (draft-ietf-masque-connect-ip-dns-07 §3).
//!
//! Section numbers in this module are those of the draft.

mod domain;
mod svc_params;
#[cfg(test)]
mod tests;

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub use domain::{DomainName, InvalidDomainName};
pub use svc_params::{InvalidSvcParam, SvcParams};

use super::InvalidIpCapsule;
use super::capsules::{TRUNCATED, read_varint};
use crate::capsule::varint;
use crate::uri_template::UriTemplate;

/// The `DNS_ASSIGN` capsule type (§6), a provisional value that will change
/// when the draft becomes an RFC.
pub const DNS_ASSIGN: u64 = 0x1ACE_79EC;

/// Nameservers and the names that they resolve (§3.3).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DnsConfiguration {
    /// The nameservers, at least one, in any order: see
    /// [`usable_nameservers`](Self::usable_nameservers).
    pub nameservers: Vec<Nameserver>,
    /// The domains whose names, and those of their subdomains, the
    /// nameservers resolve; the empty name is the DNS root and stands for
    /// all names (§3.5).
    pub internal_domains: Vec<DomainName>,
    /// The domains to look for names in that are not fully qualified, in
    /// order.
    pub search_domains: Vec<DomainName>,
}

impl DnsConfiguration {
    /// The one of `configurations`, which came in one `DNS_ASSIGN`, that is
    /// responsible for `name`: the one with the internal domain that has
    /// the most labels in common with it, the first of several. `None` when
    /// the name is in no internal domain, so that the tunnel's nameservers
    /// are not meant for it.
    pub fn select<'a>(configurations: &'a [Self], name: &DomainName) -> Option<&'a Self> {
        let mut selected = None;
        for configuration in configurations {
            let domains = configuration.internal_domains.iter();
            let matching = domains.filter(|domain| domain.contains(name));
            // All are suffixes of the name, so the longest has most labels.
            let Some(len) = matching.map(|domain| domain.as_str().len()).max() else {
                continue;
            };
            if selected.is_none_or(|(longest, _)| len > longest) {
                selected = Some((len, configuration));
            }
        }
        selected.map(|(_, configuration)| configuration)
    }

    /// The nameservers that [are usable](Nameserver::is_usable), those to
    /// prefer first. Shuffle those of the same
    /// [`priority`](Nameserver::priority) to spread the load (RFC 9460
    /// §2.4.1).
    pub fn usable_nameservers(&self) -> Vec<&Nameserver> {
        let mut usable: Vec<_> = self.nameservers.iter().filter(|n| n.is_usable()).collect();
        usable.sort_by_key(|nameserver| nameserver.priority);
        usable
    }
}

/// A nameserver and how to reach it (§3.2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Nameserver {
    /// Its priority among the nameservers of the configuration, never 0: the
    /// lowest is to be preferred.
    pub priority: u16,
    /// Its IPv4 addresses.
    pub ipv4: Vec<Ipv4Addr>,
    /// Its IPv6 addresses.
    pub ipv6: Vec<Ipv6Addr>,
    /// The name that it authenticates as, over encrypted transports; empty
    /// if it has none of these.
    pub authentication_domain: DomainName,
    /// Its transports and port.
    pub params: SvcParams,
}

impl Nameserver {
    /// A nameserver for unencrypted DNS over UDP and TCP at `addresses`, at
    /// least one, with priority 1.
    pub fn unencrypted(addresses: impl IntoIterator<Item = IpAddr>) -> Self {
        let mut nameserver = Self {
            priority: 1,
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            authentication_domain: DomainName::EMPTY,
            params: SvcParams::new(),
        };
        for address in addresses {
            match address {
                IpAddr::V4(v4) => nameserver.ipv4.push(v4),
                IpAddr::V6(v6) => nameserver.ipv6.push(v6),
            }
        }
        nameserver
    }

    /// A nameserver with only the encrypted transports `alpn`, with
    /// priority 1 and no addresses: clients resolve `name`. For DNS over
    /// HTTPS, also set `dohpath` in [`params`](Self::params).
    pub fn encrypted<T: AsRef<[u8]>>(
        name: DomainName,
        alpn: impl IntoIterator<Item = T>,
    ) -> Result<Self, InvalidSvcParam> {
        Ok(Self {
            authentication_domain: name,
            params: SvcParams::new().with_alpn(alpn)?.with_no_default_alpn(),
            ..Self::unencrypted([])
        })
    }

    /// The addresses, IPv6 first. They need not be in the tunnel's routes:
    /// a client that is to keep its queries in the tunnel checks that they
    /// are (§5).
    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        let ipv6 = self.ipv6.iter().map(|v6| IpAddr::V6(*v6));
        ipv6.chain(self.ipv4.iter().map(|v4| IpAddr::V4(*v4)))
    }

    /// Whether it takes unencrypted DNS over UDP and TCP (§3.2).
    pub fn is_unencrypted(&self) -> bool {
        !self.params.no_default_alpn()
    }

    /// Whether a client can use it: its parameters comply with each other's
    /// requirements, and `mandatory` lists none that [`SvcParams`] does not
    /// know. A client must not use it otherwise (RFC 9460 §2.4.3, §8), but
    /// may use others of the configuration.
    ///
    /// Whether the client has one of its transports is not checked: those
    /// are [`is_unencrypted`](Self::is_unencrypted) and the protocols of
    /// [`SvcParams::alpn`].
    pub fn is_usable(&self) -> bool {
        self.params.check_consistent().is_ok() && self.params.is_compatible()
    }

    /// The URI Template of its DNS over HTTPS service (RFC 8484 §4.1.1),
    /// with the variable `dns`, if it has one and [is
    /// usable](Self::is_usable).
    ///
    /// When the IP proxy itself is the authority of this template, a client
    /// should send its queries there directly, not through the tunnel, and
    /// on the same connection if it can (§3.5): with the client that opened
    /// the tunnel. For another authority, it checks that the queries go
    /// through the tunnel, to the [`addresses`](Self::addresses), or else
    /// others see them (§5).
    ///
    /// The template is the peer's, and may name the variable many times:
    /// expand it with [`expand_with_limit`](UriTemplate::expand_with_limit).
    pub fn doh_template(&self) -> Option<UriTemplate> {
        if !self.params.has_http() || !self.is_usable() {
            return None;
        }
        let host = self.authentication_domain.as_str();
        svc_params::doh_template(host, self.params.port(), self.params.dohpath()?)
    }

    /// Checks what makes a capsule malformed.
    fn check(&self) -> Result<(), InvalidIpCapsule> {
        let name = &self.authentication_domain;
        if self.priority == 0 {
            return Err(InvalidIpCapsule("nameserver of priority 0"));
        }
        if self.is_unencrypted() && self.ipv4.is_empty() && self.ipv6.is_empty() {
            return Err(InvalidIpCapsule("unencrypted nameserver without address"));
        }
        if name.is_empty() {
            let encrypted = self.params.get(SvcParams::ALPN).is_some();
            if encrypted || self.params.no_default_alpn() {
                return Err(InvalidIpCapsule("encrypted nameserver without name"));
            }
        } else if !name.is_host_name() {
            return Err(InvalidIpCapsule("invalid nameserver name"));
        }
        Ok(())
    }

    fn decode(input: &mut &[u8]) -> Result<Self, InvalidIpCapsule> {
        let priority = u16::from_be_bytes(read_array(input)?);
        let ipv4 = read_list(input, |input| read_array::<4>(input).map(Ipv4Addr::from))?;
        let ipv6 = read_list(input, |input| read_array::<16>(input).map(Ipv6Addr::from))?;
        let authentication_domain = read_domain(input)?;
        let params = SvcParams::decode(read_bytes(input)?)?;
        let nameserver = Self {
            priority,
            ipv4,
            ipv6,
            authentication_domain,
            params,
        };
        nameserver.check()?;
        Ok(nameserver)
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), InvalidIpCapsule> {
        self.check()?;
        self.params.check_consistent()?;
        out.extend_from_slice(&self.priority.to_be_bytes());
        write_len(self.ipv4.len(), out)?;
        out.extend(self.ipv4.iter().flat_map(Ipv4Addr::octets));
        write_len(self.ipv6.len(), out)?;
        out.extend(self.ipv6.iter().flat_map(Ipv6Addr::octets));
        write_bytes(self.authentication_domain.as_str().as_bytes(), out)?;
        let mut params = Vec::new();
        self.params.encode(&mut params)?;
        write_bytes(&params, out)
    }
}

/// Reads the value of a `DNS_ASSIGN` capsule.
pub(super) fn decode(mut input: &[u8]) -> Result<Vec<DnsConfiguration>, InvalidIpCapsule> {
    let mut configurations = Vec::new();
    while !input.is_empty() {
        let nameservers = read_list(&mut input, Nameserver::decode)?;
        if nameservers.is_empty() {
            return Err(WITHOUT_NAMESERVER);
        }
        configurations.push(DnsConfiguration {
            nameservers,
            internal_domains: read_list(&mut input, read_domain)?,
            search_domains: read_list(&mut input, read_domain)?,
        });
    }
    Ok(configurations)
}

/// The value of a `DNS_ASSIGN` capsule.
pub(super) fn encode(configurations: &[DnsConfiguration]) -> Result<Vec<u8>, InvalidIpCapsule> {
    let mut out = Vec::new();
    for configuration in configurations {
        if configuration.nameservers.is_empty() {
            return Err(WITHOUT_NAMESERVER);
        }
        write_len(configuration.nameservers.len(), &mut out)?;
        for nameserver in &configuration.nameservers {
            nameserver.encode(&mut out)?;
        }
        for domains in [
            &configuration.internal_domains,
            &configuration.search_domains,
        ] {
            write_len(domains.len(), &mut out)?;
            for domain in domains {
                write_bytes(domain.as_str().as_bytes(), &mut out)?;
            }
        }
    }
    Ok(out)
}

const WITHOUT_NAMESERVER: InvalidIpCapsule =
    InvalidIpCapsule("DNS configuration without nameserver");

impl From<InvalidSvcParam> for InvalidIpCapsule {
    fn from(error: InvalidSvcParam) -> Self {
        Self(error.0)
    }
}

/// Reads a count and as many items, each at least a byte long, so that a
/// large count fails at the end of the input.
fn read_list<T>(
    input: &mut &[u8],
    read: impl Fn(&mut &[u8]) -> Result<T, InvalidIpCapsule>,
) -> Result<Vec<T>, InvalidIpCapsule> {
    let mut items = Vec::new();
    for _ in 0..read_varint(input)? {
        items.push(read(input)?);
    }
    Ok(items)
}

fn read_array<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], InvalidIpCapsule> {
    let (bytes, rest) = input.split_first_chunk().ok_or(TRUNCATED)?;
    *input = rest;
    Ok(*bytes)
}

/// Reads a length and as many bytes.
fn read_bytes<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], InvalidIpCapsule> {
    let len = usize::try_from(read_varint(input)?).map_err(|_| TRUNCATED)?;
    let (bytes, rest) = input.split_at_checked(len).ok_or(TRUNCATED)?;
    *input = rest;
    Ok(bytes)
}

fn read_domain(input: &mut &[u8]) -> Result<DomainName, InvalidIpCapsule> {
    core::str::from_utf8(read_bytes(input)?)
        .ok()
        .and_then(|name| DomainName::new(name).ok())
        .ok_or(InvalidIpCapsule("invalid domain name"))
}

fn write_len(len: usize, out: &mut Vec<u8>) -> Result<(), InvalidIpCapsule> {
    match u64::try_from(len) {
        Ok(len) if varint::encode(len, out) => Ok(()),
        _ => Err(InvalidIpCapsule::TOO_LONG),
    }
}

fn write_bytes(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), InvalidIpCapsule> {
    write_len(bytes.len(), out)?;
    out.extend_from_slice(bytes);
    Ok(())
}
