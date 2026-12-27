//! The keying material and the field that carries it between servers.

use alloc::vec::Vec;
use core::fmt;

use whitetext_core::HeaderMap;
use whitetext_core::header::{HeaderName, HeaderValue};
use whitetext_core::sf::{BareItem, Item};
use zeroize::Zeroize;

use super::{CONCEALED_AUTH_EXPORT, EXPORT_LEN, Error, SIGNATURE_INPUT_LEN};

/// The octets exported from a TLS connection for one key, target and realm
/// (§3.2). They are cleared when dropped.
#[derive(Clone)]
pub struct Export([u8; EXPORT_LEN]);

impl Export {
    /// The output of the exporter with the label
    /// [`EXPORTER_LABEL`](super::EXPORTER_LABEL).
    pub fn new(output: [u8; EXPORT_LEN]) -> Self {
        Self(output)
    }

    /// The octets.
    pub fn as_bytes(&self) -> &[u8; EXPORT_LEN] {
        &self.0
    }

    /// The octets that are sent in `v` (§3.2).
    pub(super) fn verification(&self) -> &[u8] {
        &self.0[SIGNATURE_INPUT_LEN..]
    }

    /// What the client signs (§3.3).
    pub(super) fn signed_content(&self) -> Vec<u8> {
        let mut out = alloc::vec![b' '; 64];
        out.extend_from_slice(b"HTTP Concealed Authentication\0");
        out.extend_from_slice(&self.0[..SIGNATURE_INPUT_LEN]);
        out
    }

    /// Puts `export` into `headers`, those of a request that a frontend
    /// forwards to its backend, in place of what the client sent; with
    /// `None`, for a request without `Concealed` credentials, only removes
    /// that (§6.2).
    pub fn replace(headers: &mut HeaderMap, export: Option<&Self>) {
        Self::remove(headers);
        if let Some(export) = export {
            headers.append(CONCEALED_AUTH_EXPORT, export.to_header_value());
        }
    }

    /// Removes the field from `headers` and tells whether it was there.
    ///
    /// Names that differ only by `_` for `-` count as the field, since
    /// gateways to CGI and similar interfaces map both to one variable.
    pub fn remove(headers: &mut HeaderMap) -> bool {
        let before = headers.len();
        headers.retain(|name, _| !is_like_export(name));
        headers.len() != before
    }

    /// The export that `headers` carry, `None` without the field. It is
    /// one Byte Sequence of [`EXPORT_LEN`] octets without parameters
    /// (§6.2).
    ///
    /// Only for requests from a frontend that is trusted: who writes the
    /// field can replay a proof (§6.2).
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>, Error> {
        let mut lines = headers.get_all(CONCEALED_AUTH_EXPORT);
        let Some(line) = lines.next() else {
            return Ok(None);
        };
        if lines.next().is_some() {
            return Err(Error::Malformed);
        }
        let item = Item::parse(line.as_bytes()).map_err(|_| Error::Malformed)?;
        if !item.params.is_empty() {
            return Err(Error::Malformed);
        }
        let bytes = item.bare_item.as_byte_sequence().ok_or(Error::Malformed)?;
        let bytes = bytes.try_into().map_err(|_| Error::Malformed)?;
        Ok(Some(Self(bytes)))
    }

    /// The `Concealed-Auth-Export` value (§6.2), marked sensitive so that
    /// HTTP/2 never indexes it.
    pub fn to_header_value(&self) -> HeaderValue {
        // Colons and base64 make a field value.
        let mut value = Item::new(BareItem::ByteSequence(self.0.to_vec()))
            .to_header_value()
            .unwrap_or_else(|_| HeaderValue::from_static("::"));
        value.set_sensitive(true);
        value
    }
}

/// Whether `name` is the field when `_` counts as `-`.
fn is_like_export(name: &HeaderName) -> bool {
    let field = CONCEALED_AUTH_EXPORT;
    let (name, field) = (name.as_str().as_bytes(), field.as_str().as_bytes());
    name.len() == field.len()
        && name
            .iter()
            .zip(field)
            .all(|(&n, &f)| n == f || (n == b'_' && f == b'-'))
}

/// Keying material is secret.
impl fmt::Debug for Export {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Export(<redacted>)")
    }
}

impl Drop for Export {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
