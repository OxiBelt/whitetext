//! Hosts that are secure contexts without TLS.

use std::net::IpAddr;

/// Whether `host` (from a URI, IPv6 in brackets) is a loopback host.
pub(super) fn is_loopback(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let inner = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    inner.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::is_loopback;

    #[test]
    fn loopback_hosts() {
        for host in ["localhost", "LOCALHOST", "127.0.0.1", "127.1.2.3", "[::1]"] {
            assert!(is_loopback(host), "{host}");
        }
        for host in [
            "example.com",
            "localhost.example",
            "[::2]",
            "10.0.0.1",
            "localhostx",
            "a.localhost",
            "localhost.",
        ] {
            assert!(!is_loopback(host), "{host}");
        }
    }
}
