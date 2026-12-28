//! What the client sends.

use alloc::vec::Vec;
use core::fmt;

use whitetext_core::auth::{AuthData, AuthParam, Credentials};
use whitetext_core::encoding::BASE64URL_NOPAD;

use super::{
    Error, Export, MAX_FIELD_LEN, MAX_PUBLIC_KEY_LEN, MAX_SIGNATURE_LEN, PublicKey, SCHEME, Target,
    VERIFICATION_LEN, context,
};
use crate::crypto::constant_time_eq;

/// The credentials of a client, not yet verified.
#[derive(Clone, PartialEq, Eq)]
pub struct Proof {
    pub(super) key_id: Vec<u8>,
    pub(super) public_key: Vec<u8>,
    pub(super) signature_scheme: u16,
    pub(super) verification: [u8; VERIFICATION_LEN],
    pub(super) signature: Vec<u8>,
    pub(super) realm: Vec<u8>,
}

impl Proof {
    /// Reads the parameters of `Concealed` credentials (§4).
    ///
    /// Fails if one is missing, quoted (other than `realm`) or not in its
    /// syntax, or longer than its limit. Parameters that RFC 9729 does not
    /// have are ignored. The signature scheme can be one that the crate
    /// does not have: a frontend passes it on.
    pub fn from_credentials(credentials: &Credentials) -> Result<Self, Error> {
        if !credentials.scheme_is(SCHEME) {
            return Err(Error::NotConcealed);
        }
        let AuthData::Params(params) = credentials.data() else {
            return Err(Error::Malformed);
        };
        let verification = bytes(params, "v", VERIFICATION_LEN)?;
        let realm = credentials.realm().unwrap_or_default();
        if realm.len() > MAX_FIELD_LEN {
            return Err(Error::TooLong);
        }
        Ok(Self {
            key_id: bytes(params, "k", MAX_FIELD_LEN)?,
            public_key: bytes(params, "a", MAX_PUBLIC_KEY_LEN)?,
            signature_scheme: integer(token(params, "s")?)?,
            verification: verification.try_into().map_err(|_| Error::Malformed)?,
            signature: bytes(params, "p", MAX_SIGNATURE_LEN)?,
            realm: realm.to_vec(),
        })
    }

    /// The key ID (`k`), to look up the client's key with.
    pub fn key_id(&self) -> &[u8] {
        &self.key_id
    }

    /// The realm; empty if the client did not send one.
    pub fn realm(&self) -> &[u8] {
        &self.realm
    }

    /// The number of the signature algorithm in the TLS registry (`s`).
    pub fn signature_scheme(&self) -> u16 {
        self.signature_scheme
    }

    /// The context to export the keying material with (§3.1), for a request
    /// to `target`.
    pub fn context(&self, target: &Target) -> Vec<u8> {
        context(
            self.signature_scheme,
            &self.key_id,
            &self.public_key,
            target,
            &self.realm,
        )
    }

    /// Checks that the client has the private key of `key`, the one that
    /// the server knows for the [`key_id`](Self::key_id), and is at the
    /// other end of the connection that `export` is from (§6.3).
    ///
    /// The signature is checked even if something else is wrong already,
    /// so that the time tells little about what is. Whether there is a key
    /// for the key ID at all is for the caller to hide.
    pub fn verify(&self, key: &PublicKey, export: &Export) -> Result<(), Error> {
        let signature = key.verify(&export.signed_content(), &self.signature);
        let same_key = constant_time_eq(&self.public_key, key.as_bytes());
        let same_export = constant_time_eq(&self.verification, export.verification());
        if !same_key || self.signature_scheme != key.algorithm().code() {
            Err(Error::KeyMismatch)
        } else if !same_export {
            Err(Error::ExportMismatch)
        } else {
            signature
        }
    }
}

/// Who reads a proof can use it on the same connection, and key IDs may be
/// hard to guess for a reason.
impl fmt::Debug for Proof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proof")
            .field("key_id_len", &self.key_id.len())
            .field("signature_scheme", &self.signature_scheme)
            .finish_non_exhaustive()
    }
}

/// The value of the parameter `name`, which must not be quoted.
fn token<'a>(params: &'a [AuthParam], name: &str) -> Result<&'a [u8], Error> {
    params
        .iter()
        .find(|param| param.name() == name)
        .filter(|param| !param.is_quoted())
        .map(AuthParam::value)
        .ok_or(Error::Malformed)
}

/// The octets of the parameter `name`, at most `max`.
fn bytes(params: &[AuthParam], name: &str, max: usize) -> Result<Vec<u8>, Error> {
    let value = token(params, name)?;
    if value.len() > (max * 4).div_ceil(3) {
        return Err(Error::TooLong);
    }
    BASE64URL_NOPAD.decode(value).map_err(|_| Error::Malformed)
}

/// An integer up to 65535 without leading zeros. The ABNF of RFC 9729 has no
/// numbers of one digit but zero; its text does.
fn integer(value: &[u8]) -> Result<u16, Error> {
    let plain = value.iter().all(u8::is_ascii_digit) && (value == b"0" || !value.starts_with(b"0"));
    core::str::from_utf8(value)
        .ok()
        .filter(|_| plain)
        .and_then(|value| value.parse().ok())
        .ok_or(Error::Malformed)
}
