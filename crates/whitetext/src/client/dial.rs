//! TCP connections, and which addresses they may go to.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tokio::net::{TcpStream, lookup_host};

use super::Builder;

/// Opens the TCP connections of a client.
#[derive(Clone, Default)]
pub(super) struct Dial {
    allow: Option<Arc<dyn Fn(IpAddr) -> bool + Send + Sync>>,
}

impl fmt::Debug for Dial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dial")
            .field("limited", &self.allow.is_some())
            .finish()
    }
}

impl Dial {
    /// Connects to the first address of `host` that is allowed and accepts
    /// the connection.
    pub(super) async fn connect(&self, host: (&str, u16)) -> io::Result<TcpStream> {
        if self.allow.is_none() {
            return TcpStream::connect(host).await;
        }
        let addresses: Vec<_> = lookup_host(host).await?.collect();
        self.connect_to(&addresses).await
    }

    /// Connects to the first of `addresses` that is allowed and accepts the
    /// connection.
    pub(super) async fn connect_to(&self, addresses: &[SocketAddr]) -> io::Result<TcpStream> {
        if self.allow.is_none() {
            return TcpStream::connect(addresses).await;
        }
        TcpStream::connect(&*self.allowed(addresses)?).await
    }

    /// Those of `addresses` that are allowed. Fails if there are some but
    /// none is.
    pub(super) fn allowed(&self, addresses: &[SocketAddr]) -> io::Result<Vec<SocketAddr>> {
        let Some(allow) = &self.allow else {
            return Ok(addresses.to_vec());
        };
        // An IPv4 address is the same one if it is written as an IPv6 one.
        let is_allowed = |address: &&SocketAddr| allow(address.ip().to_canonical());
        let allowed: Vec<_> = addresses.iter().filter(is_allowed).copied().collect();
        if allowed.is_empty() && !addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the client may not connect to the addresses of the host",
            ));
        }
        Ok(allowed)
    }
}

impl Builder {
    /// Connects only to addresses that `allow` returns true for (by default
    /// to all). It is asked for each address that a host has, right before
    /// the connection, so that a name whose address changes in between does
    /// not get around it. IPv4 addresses in IPv6 ones (`::ffff:a.b.c.d`) are
    /// passed as IPv4.
    ///
    /// A client that gets URLs from others, also through redirects, can be
    /// made to send requests into the network that it runs in (server-side
    /// request forgery). [`is_public_address`] keeps it out of there.
    ///
    /// A request to a host without an allowed address fails with
    /// [`ErrorKind::Io`](crate::ErrorKind) and
    /// [`PermissionDenied`](std::io::ErrorKind::PermissionDenied).
    ///
    /// ```
    /// use whitetext::client::{Client, is_public_address};
    ///
    /// let client = Client::builder().allow_addresses(is_public_address).build();
    /// ```
    pub fn allow_addresses(
        mut self,
        allow: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.config.dial.allow = Some(Arc::new(allow));
        self
    }
}

/// Whether `address` is one of a host on the public Internet, and not of
/// this machine, a private or link-local network, a multicast group or
/// another special purpose (the IANA special-purpose address registries, RFC
/// 6890).
///
/// Addresses of transition mechanisms are not public, since they can lead
/// anywhere, except those of NAT64 (`64:ff9b::/96`, RFC 6052) with a public
/// IPv4 address. A public address can still be one of the network that the
/// caller is in: only the caller knows these.
///
/// ```
/// use whitetext::client::is_public_address;
///
/// assert!(is_public_address("192.0.33.8".parse()?));
/// assert!(!is_public_address("169.254.169.254".parse()?));
/// assert!(!is_public_address("::1".parse()?));
/// # Ok::<(), std::net::AddrParseError>(())
/// ```
pub fn is_public_address(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => is_public_v6(address),
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let special = match address.octets() {
        // This network, private use, loopback, link-local, multicast and
        // reserved.
        [0 | 10 | 127 | 224..=255, ..] | [169, 254, ..] | [192, 168, ..] => true,
        [172, b, ..] => (16..32).contains(&b),
        // Shared between a provider and its customers (RFC 6598).
        [100, b, ..] => (64..128).contains(&b),
        // Protocol assignments, documentation and 6to4 relays.
        [192, 0, 0 | 2, _] | [198, 51, 100, _] | [203, 0, 113, _] | [192, 88, 99, _] => true,
        // Benchmarks (RFC 2544).
        [198, 18 | 19, ..] => true,
        _ => false,
    };
    !special
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    match address.segments() {
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
            is_public_v4(Ipv4Addr::from(u32::from(high) << 16 | u32::from(low)))
        }
        // Protocol assignments with Teredo, documentation and 6to4.
        [0x2001, 0..0x200 | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..0x1000, ..] => false,
        // The rest of the global unicast addresses.
        [first, ..] => first & 0xe000 == 0x2000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_addresses() {
        let is_public = |text: &str| is_public_address(text.parse().unwrap());
        for text in [
            "1.1.1.1",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "198.17.0.1",
            "198.20.0.1",
            "223.255.255.255",
            "2606:4700::1111",
            "2001:200::1",
            "2001:4860:4860::8888",
            "::ffff:1.1.1.1",
            "64:ff9b::1.1.1.1",
        ] {
            assert!(is_public(text), "{text}");
        }
        for text in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:1ff::1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "3fff::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_public(text), "{text}");
        }
    }

    #[test]
    fn filters_addresses() {
        let addresses = ["[::ffff:127.0.0.1]:80", "1.1.1.1:80"].map(|a| a.parse().unwrap());
        let dial = Builder::default()
            .allow_addresses(is_public_address)
            .config
            .dial;
        assert_eq!(dial.allowed(&addresses).unwrap(), addresses[1..]);
        let error = dial.allowed(&addresses[..1]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(dial.allowed(&[]).unwrap().is_empty());
        assert_eq!(Dial::default().allowed(&addresses).unwrap(), addresses);
    }
}
