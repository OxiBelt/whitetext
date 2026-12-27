//! `core_tls`: HTTP over TLS without I/O, `whitetext_core::tls` and
//! `whitetext_h2::tls`.
//!
//! Input: four bytes, a TLS version and a cipher suite, then text that is
//! read as an ALPN identifier and as an authority.
//!
//! Only `h2` and `http/1.1` are HTTP protocols. An authority that has a
//! server identity gives a host that a certificate can name: an IP
//! address, or a domain name in lowercase of valid labels, without a final
//! dot, that is not a number at its end. Written as an authority, with any
//! port, the identity gives itself back, and the case and final dot of the
//! host do not matter. HTTP/2 is refused below TLS 1.2, and by suite only
//! in TLS 1.2.

use whitetext_core::Authority;
use whitetext_core::tls::{ApplicationProtocol, NotHttp, ServerIdentity};
use whitetext_h2::tls::{InadequateSecurity, TLS12, check, is_prohibited};

/// The `core_tls` fuzz target.
pub fn core_tls(data: &[u8]) {
    let Some((&[v0, v1, s0, s1], text)) = data.split_first_chunk() else {
        return;
    };
    security(u16::from_be_bytes([v0, v1]), u16::from_be_bytes([s0, s1]));
    let expected = match text {
        b"h2" => Ok(ApplicationProtocol::Http2),
        b"http/1.1" => Ok(ApplicationProtocol::Http11),
        _ => Err(NotHttp),
    };
    assert_eq!(ApplicationProtocol::negotiated(Some(text)), expected);
    if let Ok(authority) = Authority::from_bytes(text) {
        identity(&authority);
    }
}

fn security(version: u16, suite: u16) {
    let expected = if version < TLS12 {
        Err(InadequateSecurity::Version(version))
    } else if version == TLS12 && is_prohibited(suite) {
        Err(InadequateSecurity::CipherSuite(suite))
    } else {
        Ok(())
    };
    assert_eq!(check(version, suite), expected);
}

fn identity(authority: &Authority) {
    let Ok(identity) = ServerIdentity::of(authority) else {
        return;
    };
    let host = match &identity {
        ServerIdentity::Dns(name) => {
            assert!((1..=253).contains(&name.len()) && !name.ends_with('.'));
            assert!(!name.bytes().any(|b| b.is_ascii_uppercase()));
            assert!(name.split('.').all(|l| (1..=63).contains(&l.len())));
            let last = name.rsplit('.').next().unwrap();
            assert!(last.bytes().any(|b| !b.is_ascii_digit()));
            assert!(name.parse::<core::net::IpAddr>().is_err());
            let dot = format!("{}.:443", name.to_uppercase());
            assert_eq!(of(&dot), identity);
            name.clone()
        }
        ServerIdentity::Ip(ip) if ip.is_ipv6() => format!("[{ip}]"),
        ServerIdentity::Ip(ip) => ip.to_string(),
    };
    assert_eq!(of(&host), identity);
    assert_eq!(of(&format!("{host}:8443")), identity);
}

fn of(authority: &str) -> ServerIdentity {
    let authority = Authority::from_bytes(authority.as_bytes()).unwrap();
    ServerIdentity::of(&authority).unwrap()
}

/// Seed inputs.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    [
        (0x0303_c02f_u32, "h2"),
        (0x0303_002f, "http/1.1"),
        (0x0304_1301, "Example.com.:8443"),
        (0x0302_c013, "192.0.2.1:443"),
        (0x0303_00ff, "[2001:db8::1]"),
        (0x0303_cca8, "a.0x7f"),
        (0x0303_c0a9, "127.1"),
    ]
    .iter()
    .map(|(params, text)| [&params.to_be_bytes(), text.as_bytes()].concat())
    .collect()
}
