//! HTTP over TLS without I/O (RFC 9110 §4.2.2, RFC 9112 §9.7, RFC 9113
//! §3.2): which protocol a connection speaks, by Application-Layer
//! Protocol Negotiation (ALPN, RFC 7301), and the name a client checks the
//! server's certificate against.
//!
//! These are the decisions around a TLS library, not the library: they
//! work with any that takes and returns ALPN protocol identifiers. The
//! requirements of HTTP/2 on the TLS connection (RFC 9113 §9.2) are in the
//! `tls` module of `whitetext-h2`.
//!
//! ```
//! use whitetext_core::Authority;
//! use whitetext_core::tls::{ApplicationProtocol, ServerIdentity};
//!
//! // A client that speaks both offers `h2` first.
//! let offer = ApplicationProtocol::PREFERENCE.map(ApplicationProtocol::id);
//! assert_eq!(offer, [b"h2".as_slice(), b"http/1.1"]);
//! // The server chose nothing: HTTP/1.1.
//! assert_eq!(
//!     ApplicationProtocol::negotiated(None),
//!     Ok(ApplicationProtocol::Http11)
//! );
//!
//! let authority = Authority::from_bytes(b"Example.com:8443")?;
//! let identity = ServerIdentity::of(&authority)?;
//! assert_eq!(identity, ServerIdentity::Dns("example.com".into()));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use alloc::string::String;
use core::fmt;
use core::net::IpAddr;

use crate::uri::{Authority, Host};
use crate::version::Version;

/// An HTTP version that runs over TLS on TCP, as ALPN names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ApplicationProtocol {
    /// HTTP/2 over TLS, `h2` (RFC 9113 §3.1).
    Http2,
    /// HTTP/1.1, `http/1.1` (RFC 7301 §6).
    Http11,
}

impl ApplicationProtocol {
    /// Every protocol, the preferred one first: the order a client offers
    /// them in, and a server chooses in.
    pub const PREFERENCE: [Self; 2] = [Self::Http2, Self::Http11];

    /// The ALPN protocol identifier.
    pub const fn id(self) -> &'static [u8] {
        match self {
            Self::Http2 => b"h2",
            Self::Http11 => b"http/1.1",
        }
    }

    /// The protocol with this ALPN identifier, compared byte for byte.
    /// `h2c` is not one: it must not be negotiated over TLS (RFC 9113
    /// §3.1).
    pub fn from_id(id: &[u8]) -> Option<Self> {
        Self::PREFERENCE.into_iter().find(|p| p.id() == id)
    }

    /// The protocol of a connection whose handshake selected `alpn`.
    /// Without a selection it is HTTP/1.1: HTTP/2 over TLS needs ALPN (RFC
    /// 9113 §3.2). Another protocol is an error, and the connection cannot
    /// be used for HTTP.
    pub fn negotiated(alpn: Option<&[u8]>) -> Result<Self, NotHttp> {
        match alpn {
            None => Ok(Self::Http11),
            Some(id) => Self::from_id(id).ok_or(NotHttp),
        }
    }

    /// The version of the messages on the connection.
    pub fn version(self) -> Version {
        match self {
            Self::Http2 => Version::Http2,
            Self::Http11 => Version::Http11,
        }
    }
}

/// ALPN selected a protocol that is neither `h2` nor `http/1.1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotHttp;

impl fmt::Display for NotHttp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ALPN selected a protocol other than h2 and http/1.1")
    }
}

impl core::error::Error for NotHttp {}

/// Who the server of an `https` URI must prove to be: the reference
/// identity that a client matches its certificate against (RFC 9110
/// §4.3.4).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ServerIdentity {
    /// A domain name in lowercase, without a final dot: also what the
    /// client sends as the server name (SNI, RFC 6066 §3, which wants no
    /// final dot).
    Dns(String),
    /// An IP address, matched against `iPAddress` names only (RFC 9110
    /// §4.3.5) and never sent as the server name.
    Ip(IpAddr),
}

impl ServerIdentity {
    /// The identity of the server that `authority` names. The port is not
    /// part of it: a certificate speaks for a host.
    ///
    /// Fails for a host no certificate can name: an empty or
    /// percent-encoded name, one with characters other than letters,
    /// digits, `-`, `_` and `.`, with a label that is empty or longer than
    /// 63 bytes, longer than 253 bytes, or whose last label is a number,
    /// which resolvers may read as an IPv4 address (`127.1`, `0x7f`).
    pub fn of(authority: &Authority) -> Result<Self, InvalidIdentity> {
        match Host::parse(authority.host().as_bytes()) {
            Ok(Host::Ipv4(ip)) => Ok(Self::Ip(ip.into())),
            Ok(Host::Ipv6(ip)) => Ok(Self::Ip(ip.into())),
            Ok(Host::Name(name)) => {
                let name = name.strip_suffix('.').unwrap_or(&name);
                if is_domain_name(name) {
                    Ok(Self::Dns(name.to_ascii_lowercase()))
                } else {
                    Err(InvalidIdentity)
                }
            }
            _ => Err(InvalidIdentity),
        }
    }
}

impl fmt::Display for ServerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(name) => f.write_str(name),
            Self::Ip(ip) => ip.fmt(f),
        }
    }
}

/// The host of an authority is not one that a certificate can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidIdentity;

impl fmt::Display for InvalidIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the host is not a name a certificate can hold")
    }
}

impl core::error::Error for InvalidIdentity {}

fn is_domain_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        && !name.rsplit('.').next().is_some_and(is_number)
}

/// Whether `label` is decimal or, after `0x`, hexadecimal digits.
fn is_number(label: &str) -> bool {
    match label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => label.bytes().all(|b| b.is_ascii_digit()),
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    fn of(authority: &str) -> Result<ServerIdentity, InvalidIdentity> {
        ServerIdentity::of(&Authority::from_bytes(authority.as_bytes()).unwrap())
    }

    #[test]
    fn protocols() {
        for protocol in ApplicationProtocol::PREFERENCE {
            assert_eq!(ApplicationProtocol::from_id(protocol.id()), Some(protocol));
            assert_eq!(
                ApplicationProtocol::negotiated(Some(protocol.id())),
                Ok(protocol)
            );
        }
        assert_eq!(ApplicationProtocol::Http2.version(), Version::Http2);
        assert_eq!(ApplicationProtocol::Http11.version(), Version::Http11);
        // `h2c` must not be used over TLS, and identifiers are exact.
        for id in [&b"h2c"[..], b"H2", b"http/1.0", b"h3", b""] {
            assert_eq!(ApplicationProtocol::negotiated(Some(id)), Err(NotHttp));
        }
    }

    #[test]
    fn identities() {
        let dns = |name: &str| Ok(ServerIdentity::Dns(name.into()));
        assert_eq!(of("EXAMPLE.com"), dns("example.com"));
        assert_eq!(of("example.com.:8443"), dns("example.com"));
        assert_eq!(of("a_b.example"), dns("a_b.example"));
        assert_eq!(of("xn--nxasmq6b"), dns("xn--nxasmq6b"));
        assert_eq!(of("1.example"), dns("1.example"));
        let ip = |ip: &str| Ok(ServerIdentity::Ip(ip.parse().unwrap()));
        assert_eq!(of("192.0.2.1:443"), ip("192.0.2.1"));
        assert_eq!(of("[2001:DB8::1]"), ip("2001:db8::1"));
        assert_eq!(of("[::1]").unwrap().to_string(), "::1");
    }

    #[test]
    fn hosts_no_certificate_names() {
        let long_label = "a".repeat(64);
        let long_name = ["a"; 128].join(".");
        for host in [
            "a..b",
            ".a",
            "a..",
            "ex%61mple.com",
            "a!b",
            "[v1.x]",
            "127.1",
            "1.2.3.256",
            "0x7f",
            "a.0x",
            "2130706433",
            &long_label,
            &long_name,
        ] {
            assert_eq!(of(host), Err(InvalidIdentity), "{host}");
        }
    }
}
