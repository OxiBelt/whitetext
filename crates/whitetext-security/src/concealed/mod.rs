//! The `Concealed` HTTP authentication scheme (RFC 9729).
//!
//! The client signs with a key that the server knows, and what it signs
//! comes from the TLS connection: keying material that both ends export
//! from it (RFC 8446 §7.5, RFC 5705). So the server never sends a
//! challenge, and one that does not want to tell that a resource is there
//! answers a request without valid credentials as if it were not (§6.4).
//!
//! 1. The client builds the exporter context of a request from its key and
//!    the request's [`Target`] ([`ClientKey::context`]), exports
//!    [`EXPORT_LEN`] octets from the connection with the label
//!    [`EXPORTER_LABEL`], and signs a part of them
//!    ([`ClientKey::credentials`]).
//! 2. The server that ends the TLS connection, the *frontend*, reads the
//!    credentials ([`Proof::from_credentials`]) and exports the same octets
//!    ([`Proof::context`]).
//! 3. The server that knows the keys, the *backend*, looks up the key ID
//!    ([`Proof::key_id`]) and checks the proof against the key and the
//!    export ([`Proof::verify`]). If it is another server, the frontend
//!    sends it the [`Export`] in `Concealed-Auth-Export`
//!    ([`Export::replace`], [`Export::from_headers`]).
//!
//! This module does not see the connection: the caller exports the keying
//! material, and does so only over TLS 1.3, or TLS 1.2 with the extended
//! master secret (§7).
//!
//! ```
//! # #[cfg(feature = "rustcrypto")] {
//! use whitetext_core::{Method, RequestHead};
//! use whitetext_security::concealed::{Algorithm, ClientKey, EXPORT_LEN, Export, Proof, Target};
//! use whitetext_security::crypto::rustcrypto::provider;
//! use whitetext_security::crypto::{PrivateKeyFormat, SignatureAlgorithm};
//! # // A TLS connection exports octets that depend on the context.
//! # let exporter = |context: &[u8]| {
//! #     let hash = provider().hash(whitetext_security::crypto::HashAlgorithm::Sha384);
//! #     let mut out = [0; EXPORT_LEN];
//! #     out.copy_from_slice(hash.unwrap().hash(context).as_bytes());
//! #     out
//! # };
//!
//! // The client. `exporter` stands for the TLS connection.
//! let ed25519 = provider().signature(SignatureAlgorithm::Ed25519)?;
//! let key = ed25519.signing_key(PrivateKeyFormat::Raw, &[7; 32])?;
//! let key = ClientKey::new("basement", Algorithm::Ed25519, key)?;
//! let request = RequestHead::from_uri(Method::GET, "https://example.com/".parse()?);
//! let target = Target::of(&request).ok_or("no target")?;
//! let export = Export::new(exporter(&key.context(&target, None)));
//! let credentials = key.credentials(&export, None)?;
//!
//! // The server, which keeps the public key of the client.
//! let public = key.public_key()?;
//! let proof = Proof::from_credentials(&credentials)?;
//! assert_eq!(proof.key_id(), b"basement");
//! let export = Export::new(exporter(&proof.context(&target)));
//! proof.verify(&public, &export)?;
//! # }
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! # Failures
//!
//! A server that cannot read the credentials, does not know the key or
//! finds the proof wrong treats the request as one without `Authorization`
//! (§6.1, §6.3); the [`Error`] is for its logs. To keep a resource from
//! being probed, it gives the very response of a resource that does not
//! exist, and takes care that the time it needs does not tell (§6.4).
//!
//! # Freshness
//!
//! A proof is as old as the TLS connection at most, and the same for every
//! request on it with the same key, target and realm (§8). Who reads the
//! header fields of one request can send its credentials in others of the
//! same connection, but not on another connection.
//!
//! # Keys
//!
//! A key must not be used with any other protocol (§8), nor with more than
//! one signature algorithm, and one key for each origin keeps origins from
//! linking their users. The algorithms are those of TLS that RFC 9729
//! gives a public key encoding for and the crate has: [`Algorithm`].
//! P-521, Ed448 and the Brainpool curves are missing.

use alloc::vec::Vec;
use core::fmt;

use whitetext_core::header::HeaderName;
use whitetext_core::{Authority, Method, RequestHead, Scheme};

use crate::crypto::CryptoError;

mod ecdsa;
mod export;
mod key;
mod proof;
#[cfg(test)]
mod tests;

pub use export::Export;
pub use key::{Algorithm, ClientKey, PublicKey};
pub use proof::Proof;

/// The authentication scheme name.
pub const SCHEME: &str = "Concealed";

/// The label of the TLS keying material exporter (§3).
pub const EXPORTER_LABEL: &str = "EXPORTER-HTTP-Concealed-Authentication";

/// The number of octets that the client and the server export (§3.2).
pub const EXPORT_LEN: usize = 48;

/// `concealed-auth-export` (§6.2).
pub const CONCEALED_AUTH_EXPORT: HeaderName = HeaderName::from_static("concealed-auth-export");

/// The longest key ID or realm, in octets.
pub const MAX_FIELD_LEN: usize = 1024;
/// The longest public key, in octets: more than that of an 8192-bit RSA
/// key.
pub const MAX_PUBLIC_KEY_LEN: usize = 2048;
/// The longest signature, in octets: that of an 8192-bit RSA key.
pub const MAX_SIGNATURE_LEN: usize = 1024;

/// The octets of an export that are signed (§3.2).
const SIGNATURE_INPUT_LEN: usize = 32;
/// The octets of an export that are sent (§3.2).
const VERIFICATION_LEN: usize = EXPORT_LEN - SIGNATURE_INPUT_LEN;

/// The scheme, host and port that a proof is for (§3.1).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    scheme: Scheme,
    host: Vec<u8>,
    port: u16,
}

impl Target {
    /// The target of a URI with `scheme` and `authority`: the host as it
    /// is there, an IPv6 address in its brackets, and the port, or the
    /// default port of the scheme. `None` if the host is empty, or if there
    /// is no port and the scheme has no default one.
    pub fn new(scheme: &Scheme, authority: &Authority) -> Option<Self> {
        let port = authority.port().or_else(|| scheme.default_port())?;
        let host = authority.host().as_bytes().to_vec();
        (!host.is_empty()).then(|| Self {
            scheme: scheme.clone(),
            host,
            port,
        })
    }

    /// The target of a request. Both ends take the host from the request as
    /// it is sent, so a client that changes the case of the host does so
    /// before.
    ///
    /// `None` for a request that has no scheme or no authority, such as one
    /// read from HTTP/1.1 to which the caller has not added the scheme, and
    /// for a `CONNECT` request that is not an extended one: it has no
    /// scheme, and RFC 9729 does not say what to sign for it.
    pub fn of(request: &RequestHead) -> Option<Self> {
        if request.method == Method::CONNECT && request.protocol.is_none() {
            return None;
        }
        Self::new(request.scheme.as_ref()?, request.authority.as_ref()?)
    }
}

/// The context of the exporter (§3.1).
fn context(
    signature_scheme: u16,
    key_id: &[u8],
    public_key: &[u8],
    target: &Target,
    realm: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&signature_scheme.to_be_bytes());
    push(&mut out, key_id);
    push(&mut out, public_key);
    push(&mut out, target.scheme.as_str().as_bytes());
    push(&mut out, &target.host);
    out.extend_from_slice(&target.port.to_be_bytes());
    push(&mut out, realm);
    out
}

/// Appends `value` after its length as a QUIC variable-length integer in
/// the fewest octets (RFC 9000 §16).
fn push(out: &mut Vec<u8>, value: &[u8]) {
    let len = value.len() as u64;
    match len {
        0..0x40 => out.push(len as u8),
        0x40..0x4000 => out.extend_from_slice(&(len as u16 | 0x4000).to_be_bytes()),
        0x4000..0x4000_0000 => out.extend_from_slice(&(len as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(len | 0xc000_0000_0000_0000).to_be_bytes()),
    }
    out.extend_from_slice(value);
}

/// An error of the `Concealed` scheme.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The credentials are not those of the `Concealed` scheme.
    NotConcealed,
    /// A parameter is missing or does not follow §4, or
    /// `Concealed-Auth-Export` does not follow §6.2.
    Malformed,
    /// A value is longer than its limit.
    TooLong,
    /// A key is not one of the algorithm, or not encoded as §3.1.1 says.
    InvalidKey,
    /// The proof is for another algorithm or public key than the one of
    /// the key ID.
    KeyMismatch,
    /// The proof is for another connection, target or realm.
    ExportMismatch,
    /// The signature does not verify with the key.
    BadSignature,
    /// A cryptographic operation failed.
    Crypto(CryptoError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Concealed: ")?;
        match self {
            Self::NotConcealed => f.write_str("not the Concealed scheme"),
            Self::Malformed => f.write_str("malformed value"),
            Self::TooLong => f.write_str("value too long"),
            Self::InvalidKey => f.write_str("invalid key for the algorithm"),
            Self::KeyMismatch => f.write_str("not the key of the key ID"),
            Self::ExportMismatch => f.write_str("not the keying material of the connection"),
            Self::BadSignature => f.write_str("invalid signature"),
            Self::Crypto(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for Error {}

impl From<CryptoError> for Error {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::InvalidKey => Self::InvalidKey,
            CryptoError::BadSignature => Self::BadSignature,
            e => Self::Crypto(e),
        }
    }
}
