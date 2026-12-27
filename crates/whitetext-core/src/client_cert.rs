//! The `Client-Cert` and `Client-Cert-Chain` request fields (RFC 9440):
//! the client certificate of a mutually authenticated TLS connection, for
//! the server behind the reverse proxy that terminates it.
//!
//! A TLS terminating reverse proxy (TTRP) replaces whatever the client sent
//! in the fields by the certificate of its connection, if it has one
//! (§2.4), and the origin server reads it back:
//!
//! ```
//! use whitetext_core::client_cert::{self, ClientCert};
//! use whitetext_core::{HeaderMap, HeaderName, HeaderValue};
//!
//! // Not a certificate, but DER: an empty SEQUENCE.
//! let certificate = vec![0x30, 0x00];
//! let mut headers = HeaderMap::new();
//! headers.append(HeaderName::CLIENT_CERT, HeaderValue::from_static(":forged:"));
//!
//! // The proxy.
//! client_cert::replace(&mut headers, Some(&ClientCert::new(certificate.clone())?));
//! assert_eq!(headers.get("client-cert").unwrap(), ":MAA=:");
//!
//! // The origin server, which trusts the proxy.
//! let cert = ClientCert::from_headers(&headers)?.expect("a certificate");
//! assert_eq!(cert.certificate(), certificate);
//!
//! // Without a certificate, nothing of the fields reaches the server.
//! client_cert::replace(&mut headers, None);
//! assert!(headers.is_empty());
//! # Ok::<(), whitetext_core::client_cert::InvalidClientCert>(())
//! ```
//!
//! # Trust
//!
//! Anyone can write the fields, and nothing in them tells a forged value
//! from the proxy's (§4). A proxy must replace or remove them in every
//! request it forwards, with [`replace`] or [`remove`], and a server must
//! read them only from a proxy that does so, over a connection that nobody
//! else can use. Forward proxies must not add the fields, and clients must
//! not send them (§2.4).
//!
//! This module checks that a value is a DER SEQUENCE, as every certificate
//! is, not that it is a certificate, nor whether it is valid: the proxy
//! validated it by its own policy.
//!
//! # Responses
//!
//! A response that depends on the certificate must not be cached for other
//! clients: [`vary`] says so in the response of the origin server, and
//! [`hide_vary`] keeps the user agent, which does not know the field, from
//! caching it (§2.4).

use alloc::vec::Vec;
use core::fmt;

use crate::sf::{BareItem, Item, List};
use crate::{HeaderMap, HeaderName, HeaderValue, field};

/// The client certificate of a TLS connection, and optionally the chain it
/// was validated with (RFC 9440 §2).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ClientCert {
    certificate: Vec<u8>,
    chain: Vec<Vec<u8>>,
}

impl ClientCert {
    /// The end-entity certificate `certificate`, in DER, without a chain.
    ///
    /// Fails if it is not one DER SEQUENCE.
    pub fn new(certificate: impl Into<Vec<u8>>) -> Result<Self, InvalidClientCert> {
        let certificate = certificate.into();
        if !is_der_sequence(&certificate) {
            return Err(InvalidClientCert);
        }
        Ok(Self {
            certificate,
            chain: Vec::new(),
        })
    }

    /// With the chain `chain`, each certificate in DER, in the order of
    /// TLS: each one certifies the one before it, the first the end-entity
    /// certificate, which is not in the chain itself. The root may be left
    /// out if the server has it (§2.3). An empty chain is the same as none.
    ///
    /// Fails if one is not a DER SEQUENCE.
    pub fn with_chain<I>(mut self, chain: I) -> Result<Self, InvalidClientCert>
    where
        I: IntoIterator,
        I::Item: Into<Vec<u8>>,
    {
        self.chain = chain.into_iter().map(Into::into).collect();
        if !self.chain.iter().all(|c| is_der_sequence(c)) {
            return Err(InvalidClientCert);
        }
        Ok(self)
    }

    /// The certificate that `headers` carry, `None` without the fields.
    ///
    /// Fails, so that a request with one is refused rather than taken for
    /// one without a certificate, if `Client-Cert` is not a single Byte
    /// Sequence (§2.2), if `Client-Cert-Chain` is not a List of Byte
    /// Sequences or comes without `Client-Cert` (§2.3), or if one of them
    /// is not a DER SEQUENCE. Parameters, which RFC 9440 has none of, are
    /// ignored.
    ///
    /// Only for requests from a trusted proxy: see the
    /// [module](self#trust).
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>, InvalidClientCert> {
        let mut lines = headers.get_all(HeaderName::CLIENT_CERT);
        let Some(line) = lines.next() else {
            return if headers.contains(HeaderName::CLIENT_CERT_CHAIN) {
                Err(InvalidClientCert)
            } else {
                Ok(None)
            };
        };
        if lines.next().is_some() {
            return Err(InvalidClientCert);
        }
        let item = Item::parse(line.as_bytes()).map_err(|_| InvalidClientCert)?;
        let chain = List::parse_lines(headers.get_all(HeaderName::CLIENT_CERT_CHAIN))
            .map_err(|_| InvalidClientCert)?;
        let chain = chain
            .iter()
            .map(|entry| entry.as_item().ok_or(InvalidClientCert).and_then(bytes))
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(bytes(&item)?)?.with_chain(chain).map(Some)
    }

    /// The end-entity certificate, in DER.
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// The chain of the certificate, in DER and in the order of TLS;
    /// empty if the proxy did not send one.
    pub fn chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// The `Client-Cert` value. It is marked sensitive, so that HTTP/2
    /// sends it as a literal that is never indexed: values of many clients
    /// on one connection would only fill the dynamic table (§3.1).
    pub fn certificate_value(&self) -> HeaderValue {
        byte_sequence(&self.certificate)
    }

    /// The `Client-Cert-Chain` values, one field line for each certificate
    /// (§2.3). They may be indexed, since clients share their chains.
    pub fn chain_values(&self) -> impl Iterator<Item = HeaderValue> {
        self.chain.iter().map(|certificate| {
            let mut value = byte_sequence(certificate);
            value.set_sensitive(false);
            value
        })
    }
}

/// The subject is personal data: the lengths only.
impl fmt::Debug for ClientCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCert")
            .field("certificate_len", &self.certificate.len())
            .field("chain_len", &self.chain.len())
            .finish()
    }
}

/// Puts `cert` into `headers`, those of a request that a reverse proxy
/// forwards, in place of what the client sent; with `None`, for a
/// connection without a client certificate, only removes that (§2.4).
pub fn replace(headers: &mut HeaderMap, cert: Option<&ClientCert>) {
    remove(headers);
    let Some(cert) = cert else {
        return;
    };
    headers.append(HeaderName::CLIENT_CERT, cert.certificate_value());
    for value in cert.chain_values() {
        headers.append(HeaderName::CLIENT_CERT_CHAIN, value);
    }
}

/// Removes the fields from `headers` and tells whether there were any. A
/// proxy may also refuse a request that has them with 400 (§2.4).
///
/// Names that differ only by `_` for `-`, such as `Client_Cert`, count as
/// the fields: gateways to CGI and similar interfaces map both to one
/// variable, through which a client could forge the field.
pub fn remove(headers: &mut HeaderMap) -> bool {
    let before = headers.len();
    headers.retain(|name, _| {
        !is_like(name, &HeaderName::CLIENT_CERT) && !is_like(name, &HeaderName::CLIENT_CERT_CHAIN)
    });
    headers.len() != before
}

/// Whether `name` is `field` when `_` counts as `-`.
fn is_like(name: &HeaderName, field: &HeaderName) -> bool {
    let (name, field) = (name.as_str().as_bytes(), field.as_str().as_bytes());
    name.len() == field.len()
        && name
            .iter()
            .zip(field)
            .all(|(&n, &f)| n == f || (n == b'_' && f == b'-'))
}

/// Says in `headers`, those of an origin server's response that depends on
/// the client certificate, that it is for requests with the same
/// `Client-Cert` only: adds the field to `Vary`, unless it is there or
/// `Vary` is `*` (§2.4). A server that lets nobody cache the response, with
/// `Cache-Control: no-store`, does not need it.
pub fn vary(headers: &mut HeaderMap) {
    let covered = varies(headers).any(|name| name == b"*" || is(name, &HeaderName::CLIENT_CERT));
    if !covered {
        headers.append(HeaderName::VARY, HeaderValue::from_static("client-cert"));
    }
}

/// Makes `Vary` be `*` in `headers`, those of a response that a reverse
/// proxy sends to the client, if it names one of the fields: the client
/// did not send them, and would serve the response from its cache whatever
/// its certificate (§2.4).
pub fn hide_vary(headers: &mut HeaderMap) {
    let named = varies(headers)
        .any(|name| is(name, &HeaderName::CLIENT_CERT) || is(name, &HeaderName::CLIENT_CERT_CHAIN));
    if named {
        headers.insert(HeaderName::VARY, HeaderValue::from_static("*"));
    }
}

/// The members of `Vary`.
fn varies(headers: &HeaderMap) -> impl Iterator<Item = &[u8]> {
    headers
        .get_all(HeaderName::VARY)
        .flat_map(|value| field::list(value.as_bytes()))
}

fn is(name: &[u8], field: &HeaderName) -> bool {
    name.eq_ignore_ascii_case(field.as_str().as_bytes())
}

/// The Byte Sequence of `item`.
fn bytes(item: &Item) -> Result<Vec<u8>, InvalidClientCert> {
    item.bare_item
        .as_byte_sequence()
        .map(<[u8]>::to_vec)
        .ok_or(InvalidClientCert)
}

/// `bytes` as a Byte Sequence, marked sensitive.
fn byte_sequence(bytes: &[u8]) -> HeaderValue {
    // Colons and base64 make a field value.
    let mut value = Item::new(BareItem::ByteSequence(bytes.to_vec()))
        .to_header_value()
        .unwrap_or_else(|_| HeaderValue::from_static("::"));
    value.set_sensitive(true);
    value
}

/// Whether `bytes` is one DER SEQUENCE (X.690 §8.1, §10.1): its tag, its
/// length in the fewest octets, and as many octets as that.
fn is_der_sequence(bytes: &[u8]) -> bool {
    let [0x30, first, rest @ ..] = bytes else {
        return false;
    };
    let count = match first {
        0..=0x7f => return rest.len() == usize::from(*first),
        0x81..=0x84 => usize::from(first - 0x80),
        _ => return false,
    };
    let Some((length, content)) = rest.split_at_checked(count) else {
        return false;
    };
    let length = length.iter().fold(0u64, |n, &b| n << 8 | u64::from(b));
    // One octet less, or the short form, could not hold it.
    let shortest = if count == 1 {
        length > 0x7f
    } else {
        length >> (8 * (count - 1)) != 0
    };
    shortest && content.len() as u64 == length
}

/// The fields do not carry a client certificate as RFC 9440 says, or a
/// certificate is not DER.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidClientCert;

impl fmt::Display for InvalidClientCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid client certificate field")
    }
}

impl core::error::Error for InvalidClientCert {}

#[cfg(test)]
#[path = "client_cert_tests.rs"]
mod tests;
