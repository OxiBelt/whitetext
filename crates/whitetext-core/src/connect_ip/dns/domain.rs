//! Domain names in DNS configurations (§3.1).

use alloc::string::String;
use core::fmt;
use core::str::FromStr;

/// The most characters of a domain name without its trailing dot (RFC 1035
/// §2.3.4).
const MAX_NAME: usize = 253;
/// The most characters of a label.
const MAX_LABEL: usize = 63;

/// A fully qualified domain name without its trailing dot (§3.1), in lower
/// case, or the empty name, whose meaning depends on its place.
///
/// Its labels hold ASCII letters, digits, `-`, `_` and `/`, which RFC 2317
/// uses in reverse zones; internationalized labels are A-labels.
///
/// This is stricter than the draft, which takes any name in the common
/// display format: names with other characters or with escapes, which DNS
/// allows but hosts and search domains do not have, are not supported, and
/// a capsule with one is malformed. So a name is safe to write into the
/// configuration files of resolvers, and no internal domain is lost without
/// notice, which would have its names looked up outside the tunnel.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainName(String);

impl DomainName {
    /// The empty name: the DNS root as an internal domain (§3.5), and no
    /// name as the authentication domain name of a nameserver (§3.2).
    pub const EMPTY: Self = Self(String::new());

    /// Checks a name and turns it into lower case. The empty name is valid;
    /// one with a trailing dot is not (§3.1), so take the dot off a name to
    /// [look up](super::DnsConfiguration::select) first. That a name is not
    /// valid here does not mean that it is not one for the tunnel.
    pub fn new(name: &str) -> Result<Self, InvalidDomainName> {
        let is_valid = |label: &str| {
            (1..=MAX_LABEL).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/'))
        };
        if !name.is_empty() && (name.len() > MAX_NAME || !name.split('.').all(is_valid)) {
            return Err(InvalidDomainName);
        }
        Ok(Self(name.to_ascii_lowercase()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is [`EMPTY`](Self::EMPTY).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `name` is this domain or one of its subdomains, which
    /// internal domains include (§3.5). The empty name, as the DNS root,
    /// contains every name.
    pub fn contains(&self, name: &Self) -> bool {
        self.is_empty()
            || name
                .0
                .strip_suffix(&self.0)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    }

    /// Whether the name can be that of a host in a URI.
    pub(super) fn is_host_name(&self) -> bool {
        !self.is_empty() && !self.0.contains('/')
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for DomainName {
    type Err = InvalidDomainName;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// Not a domain name that [`DomainName`] supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidDomainName;

impl fmt::Display for InvalidDomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid domain name")
    }
}

impl core::error::Error for InvalidDomainName {}
