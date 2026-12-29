//! The keys that sign and verify.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use whitetext_security::crypto::{HmacKey, SigningKey, VerifyingKey};
use whitetext_security::signatures::{Algorithm, KeyLookup, SignKey, VerifyKey};

/// A key that signs messages: a private key of a signature algorithm of
/// RFC 9421 §3.3, or an HMAC-SHA256 key that the verifier has too.
#[derive(Clone)]
pub struct SignatureKey(Kind<dyn SigningKey>);

enum Kind<K: ?Sized> {
    Asymmetric(Arc<K>),
    Hmac(Arc<HmacKey>),
}

impl<K: ?Sized> Clone for Kind<K> {
    fn clone(&self) -> Self {
        match self {
            Self::Asymmetric(key) => Self::Asymmetric(Arc::clone(key)),
            Self::Hmac(key) => Self::Hmac(Arc::clone(key)),
        }
    }
}

impl SignatureKey {
    pub(super) fn as_sign_key(&self) -> SignKey<'_> {
        match &self.0 {
            Kind::Asymmetric(key) => SignKey::Asymmetric(&**key),
            Kind::Hmac(key) => SignKey::Hmac(key),
        }
    }
}

impl From<Box<dyn SigningKey>> for SignatureKey {
    fn from(key: Box<dyn SigningKey>) -> Self {
        Self(Kind::Asymmetric(Arc::from(key)))
    }
}

impl From<HmacKey> for SignatureKey {
    fn from(key: HmacKey) -> Self {
        Self(Kind::Hmac(Arc::new(key)))
    }
}

impl fmt::Debug for SignatureKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SignatureKey")
            .field(&self.as_sign_key().algorithm().ok())
            .finish()
    }
}

/// The keys that a verifier trusts, by the `keyid` of signatures.
///
/// For keys that come from elsewhere, such as a database that changes while
/// the program runs, implement
/// [`KeyLookup`](crate::security::signatures::KeyLookup) instead.
#[derive(Clone, Default)]
pub struct VerifyKeys {
    keys: HashMap<String, Kind<dyn VerifyingKey>>,
}

impl VerifyKeys {
    /// No keys.
    pub fn new() -> Self {
        Self::default()
    }

    /// Trusts the public `key` for signatures with `keyid`, in the place of
    /// the one that had it before.
    pub fn with_key(mut self, keyid: impl Into<String>, key: Box<dyn VerifyingKey>) -> Self {
        self.keys
            .insert(keyid.into(), Kind::Asymmetric(Arc::from(key)));
        self
    }

    /// Trusts the shared `key` for `hmac-sha256` signatures with `keyid`.
    pub fn with_hmac(mut self, keyid: impl Into<String>, key: HmacKey) -> Self {
        self.keys.insert(keyid.into(), Kind::Hmac(Arc::new(key)));
        self
    }
}

impl KeyLookup for VerifyKeys {
    fn lookup(&self, keyid: Option<&str>, _: Option<Algorithm>) -> Option<VerifyKey<'_>> {
        Some(match self.keys.get(keyid?)? {
            Kind::Asymmetric(key) => VerifyKey::Asymmetric(&**key),
            Kind::Hmac(key) => VerifyKey::Hmac(key),
        })
    }
}

impl fmt::Debug for VerifyKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.keys.keys()).finish()
    }
}
