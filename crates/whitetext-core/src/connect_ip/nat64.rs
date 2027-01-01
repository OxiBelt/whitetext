//! NAT64 prefixes of IP tunnels (draft-ietf-masque-connect-ip-dns-07 §4).

use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{InvalidIpCapsule, InvalidPrefix, IpPrefix};

/// The `PREF64` capsule type (§6 of the draft), a provisional value that
/// will change when the draft becomes an RFC.
pub const PREF64: u64 = 0x274C_0FBC;

/// The octet that stays zero in addresses with an embedded IPv4 address
/// (RFC 6052 §2.2).
const U_OCTET: usize = 8;

/// The prefix of the IPv6 addresses with which a NAT64 translator stands
/// for IPv4 addresses (RFC 6052): 32, 40, 48, 56, 64 or 96 bits long.
///
/// ```
/// use whitetext_core::connect_ip::Nat64Prefix;
///
/// let prefix = Nat64Prefix::WELL_KNOWN;
/// let embedded = prefix.synthesize("192.0.2.33".parse()?);
/// assert_eq!(embedded, "64:ff9b::192.0.2.33".parse::<core::net::Ipv6Addr>()?);
/// assert_eq!(prefix.extract(embedded), Some("192.0.2.33".parse()?));
/// # Ok::<(), core::net::AddrParseError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Nat64Prefix {
    addr: Ipv6Addr,
    len: u8,
}

impl Nat64Prefix {
    /// The Well-Known Prefix, `64:ff9b::/96`. It must not stand for private
    /// IPv4 addresses, nor for others that are not global (RFC 6052 §3.1).
    pub const WELL_KNOWN: Self = Self {
        addr: Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0),
        len: 96,
    };

    /// The prefix of `addr` with `len` bits, which must be one of the valid
    /// lengths; the bits past it must be zero. In a prefix of 96 bits, bits
    /// 64 to 71 must be zero too (RFC 6052 §2.2). A peer's prefix with
    /// other bits there is still read, as the draft calls only the lengths
    /// malformed.
    pub fn new(addr: Ipv6Addr, len: u8) -> Result<Self, InvalidPrefix> {
        if !is_length(len) {
            return Err(InvalidPrefix);
        }
        IpPrefix::new(IpAddr::V6(addr), len)?;
        if len == 96 && addr.octets()[U_OCTET] != 0 {
            return Err(InvalidPrefix);
        }
        Ok(Self { addr, len })
    }

    /// The address of the prefix, with the bits past the length zero.
    pub fn addr(&self) -> Ipv6Addr {
        self.addr
    }

    /// The prefix length in bits.
    pub fn prefix_len(&self) -> u8 {
        self.len
    }

    /// The addresses with this prefix, such as for a route to the
    /// translator.
    pub fn prefix(&self) -> IpPrefix {
        IpPrefix {
            addr: IpAddr::V6(self.addr),
            len: self.len,
        }
    }

    /// The IPv6 address that stands for `v4` (RFC 6052 §2.3).
    pub fn synthesize(&self, v4: Ipv4Addr) -> Ipv6Addr {
        let mut octets = self.addr.octets();
        for (at, octet) in self.positions().zip(v4.octets()) {
            octets[at] = octet;
        }
        octets.into()
    }

    /// The IPv4 address that `v6` stands for, if it has this prefix (RFC
    /// 6052 §2.3).
    pub fn extract(&self, v6: Ipv6Addr) -> Option<Ipv4Addr> {
        if !self.prefix().contains(IpAddr::V6(v6)) {
            return None;
        }
        let octets = v6.octets();
        let mut v4 = [0; 4];
        for (at, octet) in self.positions().zip(&mut v4) {
            *octet = octets[at];
        }
        Some(v4.into())
    }

    /// Where the octets of the IPv4 address are.
    fn positions(&self) -> impl Iterator<Item = usize> + use<> {
        let start = usize::from(self.len / 8);
        (start..16).filter(|at| *at != U_OCTET).take(4)
    }
}

impl fmt::Display for Nat64Prefix {
    /// `address/length`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.prefix().fmt(f)
    }
}

fn is_length(len: u8) -> bool {
    matches!(len, 32 | 40 | 48 | 56 | 64 | 96)
}

/// Reads the value of a `PREF64` capsule. Bits past the length of a prefix
/// mean nothing and are dropped (§4.1 of the draft).
pub(super) fn decode(value: &[u8]) -> Result<Vec<Nat64Prefix>, InvalidIpCapsule> {
    let (prefixes, rest) = value.as_chunks::<13>();
    if !rest.is_empty() {
        return Err(InvalidIpCapsule("truncated NAT64 prefix"));
    }
    let read = |bytes: &[u8; 13]| {
        let len = bytes[0];
        if !is_length(len) {
            return Err(InvalidIpCapsule("invalid NAT64 prefix length"));
        }
        let kept = usize::from(len / 8);
        let mut octets = [0; 16];
        octets[..kept].copy_from_slice(&bytes[1..=kept]);
        let addr = octets.into();
        Ok(Nat64Prefix { addr, len })
    };
    prefixes.iter().map(read).collect()
}

/// The value of a `PREF64` capsule.
pub(super) fn encode(prefixes: &[Nat64Prefix]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefixes.len() * 13);
    for prefix in prefixes {
        out.push(prefix.len);
        out.extend_from_slice(&prefix.addr.octets()[..12]);
    }
    out
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn prefix(addr: &str, len: u8) -> Result<Nat64Prefix, InvalidPrefix> {
        Nat64Prefix::new(addr.parse().unwrap(), len)
    }

    #[test]
    fn examples_of_rfc_6052() {
        // §2.4.
        let v4 = "192.0.2.33".parse().unwrap();
        for (addr, len, expected) in [
            ("2001:db8::", 32, "2001:db8:c000:221::"),
            ("2001:db8:100::", 40, "2001:db8:1c0:2:21::"),
            ("2001:db8:122::", 48, "2001:db8:122:c000:2:2100::"),
            ("2001:db8:122:300::", 56, "2001:db8:122:3c0:0:221::"),
            ("2001:db8:122:344::", 64, "2001:db8:122:344:c0:2:2100::"),
            ("2001:db8:122:344::", 96, "2001:db8:122:344::192.0.2.33"),
            ("64:ff9b::", 96, "64:ff9b::192.0.2.33"),
        ] {
            let prefix = prefix(addr, len).unwrap();
            let expected: Ipv6Addr = expected.parse().unwrap();
            assert_eq!(prefix.synthesize(v4), expected, "{prefix}");
            assert_eq!(prefix.extract(expected), Some(v4), "{prefix}");
            assert_eq!(prefix.extract(Ipv6Addr::LOCALHOST), None);
            assert_eq!(decode(&encode(&[prefix])), Ok(vec![prefix]));
        }
        // The suffix does not count.
        let suffixed = "2001:db8:c000:221::1".parse().unwrap();
        assert_eq!(
            prefix("2001:db8::", 32).unwrap().extract(suffixed),
            Some(v4)
        );
    }

    #[test]
    fn invalid_prefixes() {
        for len in (0..=u8::MAX).filter(|len| ![32, 40, 48, 56, 64, 96].contains(len)) {
            assert_eq!(prefix("::", len), Err(InvalidPrefix));
            let mut value = vec![0; 13];
            value[0] = len;
            assert!(decode(&value).is_err());
        }
        assert_eq!(prefix("2001:db8:0:1::", 48), Err(InvalidPrefix));
        // Bits 64 to 71, which a peer may have set.
        assert_eq!(prefix("2001:db8:0:0:100::", 96), Err(InvalidPrefix));
        assert!(prefix("2001:db8:0:0:ff::", 96).is_ok());
        let read = decode(&[96, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 1, 0, 0, 0]).unwrap();
        assert_eq!(
            read[0].addr(),
            "2001:db8:0:0:100::".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn capsule_values() {
        // §4.3 of the draft.
        let example = [96, 0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(decode(&example), Ok(vec![Nat64Prefix::WELL_KNOWN]));
        assert_eq!(encode(&[Nat64Prefix::WELL_KNOWN]), example);
        assert_eq!(decode(&[]), Ok(Vec::new()));
        for len in [1, 12, 14, 25] {
            assert!(decode(&[96; 26][..len]).is_err());
        }
        // Bits past the length.
        let sloppy = [32, 0x20, 1, 0xd, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(decode(&sloppy), Ok(vec![prefix("2001:db8::", 32).unwrap()]));
    }
}
