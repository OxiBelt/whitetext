//! What HTTP/2 requires of the TLS connection under it (RFC 9113 §9.2),
//! checked on what the handshake negotiated.
//!
//! [`check`] takes the version and cipher suite code points, so it works
//! with any TLS library. A connection that fails it is ended with
//! [`Connection::abort`](crate::Connection::abort) and
//! [`ErrorCode::INADEQUATE_SECURITY`](crate::frame::ErrorCode::INADEQUATE_SECURITY).
//!
//! What the check cannot see is up to the TLS configuration: no
//! compression and no renegotiation in TLS 1.2 (§9.2.1), no post-handshake
//! client authentication in TLS 1.3 (§9.2.3), and the server name sent to
//! servers known by one (§9.2).
//!
//! ```
//! use whitetext_h2::tls::{InadequateSecurity, TLS12, TLS13, check};
//!
//! // TLS_AES_128_GCM_SHA256.
//! assert_eq!(check(TLS13, 0x1301), Ok(()));
//! // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, mandatory in TLS 1.2.
//! assert_eq!(check(TLS12, 0xc02f), Ok(()));
//! // TLS_RSA_WITH_AES_128_CBC_SHA.
//! assert_eq!(check(TLS12, 0x002f), Err(InadequateSecurity::CipherSuite(0x002f)));
//! ```

use std::fmt;

/// The `ProtocolVersion` of TLS 1.2 (RFC 5246 §6.2.1).
pub const TLS12: u16 = 0x0303;
/// The `ProtocolVersion` of TLS 1.3 (RFC 8446 §4.2.1).
pub const TLS13: u16 = 0x0304;

/// Why a TLS connection cannot carry HTTP/2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InadequateSecurity {
    /// This version, older than TLS 1.2 (RFC 9113 §9.2).
    Version(u16),
    /// This TLS 1.2 cipher suite, prohibited by RFC 9113 Appendix A.
    CipherSuite(u16),
}

impl fmt::Display for InadequateSecurity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version(version) => {
                write!(f, "TLS version {version:#06x} is too old for HTTP/2")
            }
            Self::CipherSuite(suite) => {
                write!(f, "cipher suite {suite:#06x} is prohibited in HTTP/2")
            }
        }
    }
}

impl std::error::Error for InadequateSecurity {}

/// Whether a TLS connection with the negotiated `version` and
/// `cipher_suite`, as TLS encodes them, may carry HTTP/2 (RFC 9113 §9.2).
///
/// TLS 1.2 is refused with the suites of Appendix A only, since an
/// endpoint must not refuse any other (§9.2.2); the list is not for TLS
/// 1.3 (§9.2.3).
pub fn check(version: u16, cipher_suite: u16) -> Result<(), InadequateSecurity> {
    if version < TLS12 {
        return Err(InadequateSecurity::Version(version));
    }
    if version == TLS12 && is_prohibited(cipher_suite) {
        return Err(InadequateSecurity::CipherSuite(cipher_suite));
    }
    Ok(())
}

/// Whether RFC 9113 Appendix A prohibits this TLS 1.2 cipher suite.
pub fn is_prohibited(cipher_suite: u16) -> bool {
    PROHIBITED
        .iter()
        .any(|&(first, last)| (first..=last).contains(&cipher_suite))
}

/// The 276 suites of RFC 9113 Appendix A as inclusive ranges of their code
/// points in the IANA registry.
#[rustfmt::skip]
const PROHIBITED: [(u16, u16); 24] = [
    (0x0000, 0x001b), (0x001e, 0x0046), (0x0067, 0x006d), (0x0084, 0x009d),
    (0x00a0, 0x00a1), (0x00a4, 0x00a9), (0x00ac, 0x00c5), (0x00ff, 0x00ff),
    (0xc001, 0xc02a), (0xc02d, 0xc02e), (0xc031, 0xc051), (0xc054, 0xc055),
    (0xc058, 0xc05b), (0xc05e, 0xc05f), (0xc062, 0xc06b), (0xc06e, 0xc07b),
    (0xc07e, 0xc07f), (0xc082, 0xc085), (0xc088, 0xc089), (0xc08c, 0xc08f),
    (0xc092, 0xc09d), (0xc0a0, 0xc0a1), (0xc0a4, 0xc0a5), (0xc0a8, 0xc0a9),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_has_every_suite_of_the_appendix() {
        let count: u32 = PROHIBITED
            .iter()
            .map(|&(first, last)| u32::from(last - first) + 1)
            .sum();
        assert_eq!(count, 276);
        assert!(PROHIBITED.windows(2).all(|w| w[0].1 < w[1].0));
    }

    #[test]
    fn suites() {
        for (suite, name) in [
            (0x0000, "TLS_NULL_WITH_NULL_NULL"),
            (0x000a, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
            (0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA"),
            (0x009c, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
            (0x00a6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256"),
            (0x00ff, "TLS_EMPTY_RENEGOTIATION_INFO_SCSV"),
            (0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
            (0xc027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
            (0xc031, "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256"),
            (0xc09c, "TLS_RSA_WITH_AES_128_CCM"),
            (0xc0a8, "TLS_PSK_WITH_AES_128_CCM_8"),
        ] {
            assert!(is_prohibited(suite), "{name}");
        }
        for (suite, name) in [
            (0x009e, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
            (0x00aa, "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256"),
            (0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
            (0xc02c, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
            (0xc02f, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
            (0xc030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
            (0xc09e, "TLS_DHE_RSA_WITH_AES_128_CCM"),
            (0xc0ac, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM"),
            (0xcca8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
            (0xccac, "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256"),
            (0xd001, "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256"),
        ] {
            assert!(!is_prohibited(suite), "{name}");
        }
    }

    #[test]
    fn versions() {
        for version in [0x0300, 0x0301, 0x0302] {
            let error = Err(InadequateSecurity::Version(version));
            assert_eq!(check(version, 0xc02f), error);
        }
        // The list is for TLS 1.2 alone.
        assert_eq!(check(TLS13, 0x00ff), Ok(()));
        assert_eq!(check(TLS13, 0x1303), Ok(()));
    }
}
