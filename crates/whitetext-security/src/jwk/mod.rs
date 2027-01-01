//! Public keys as JSON Web Keys (RFC 7517), and their thumbprints (RFC
//! 7638).
//!
//! A [`Jwk`] is the public key of a signature algorithm: an Ed25519 key
//! (`OKP`, RFC 8037 §2), an elliptic curve key over P-256 or P-384 (`EC`, RFC
//! 7518 §6.2) or an RSA key (`RSA`, §6.3). It comes from a
//! [`VerifyingKey`] of the crypto provider ([`Jwk::from_key`]) or from JSON
//! ([`Jwk::parse`]), and becomes a key of the provider again with
//! [`Jwk::verifying_key`]. [`Jwk::thumbprint`] names it by a digest of the key
//! itself. A [`JwkSet`] is a list of them, as servers publish it.
//!
//! What a key says about its use is read and checked: `use` must be `sig` and
//! `key_ops` contain `verify` if they are there, `alg` limits the algorithms
//! ([`Jwk::algorithms`]), and `nbf` and `exp`, which other specifications
//! register, bound its validity ([`Jwk::is_valid_at`]). Other members, such
//! as `x5c`, are ignored: the caller decides whom it trusts a key from.
//!
//! Private keys and shared secrets are refused, not only without their
//! secrets but altogether: a key whose private part was published is
//! compromised.
//!
//! ```
//! # #[cfg(feature = "rustcrypto")] {
//! use whitetext_security::crypto::SignatureAlgorithm;
//! use whitetext_security::crypto::rustcrypto::provider;
//! use whitetext_security::jwk::Jwk;
//!
//! // The example of RFC 8037 Appendix A.
//! let key = Jwk::parse(br#"{"kty": "OKP", "crv": "Ed25519",
//!     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#)?;
//! assert_eq!(key.algorithms(), [SignatureAlgorithm::Ed25519]);
//! let thumbprint = key.thumbprint(provider())?;
//! assert_eq!(thumbprint, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
//! let key = key.verifying_key(provider(), SignatureAlgorithm::Ed25519)?;
//! # }
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::encoding::BASE64URL_NOPAD;
use whitetext_core::json::{Object, ParseError, Value};

use crate::crypto::{
    CryptoError, CryptoProvider, HashAlgorithm, PublicKeyFormat, SignatureAlgorithm, VerifyingKey,
};

mod der;
mod set;
#[cfg(test)]
mod tests;

pub use set::{JwkSet, SetError};

/// The largest RSA modulus that is read, in bytes: 8192 bits.
const MAX_MODULUS: usize = 1024;
/// The largest RSA exponent that is read, in bytes.
const MAX_EXPONENT: usize = 8;

/// The members of private keys (RFC 7518 §6.2.2, §6.3.2, §6.4, RFC 8037 §2).
const PRIVATE: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// Why a JSON text or value is not a key that this module can use.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JwkError {
    /// The text is not JSON.
    Json(ParseError),
    /// A member is missing or malformed.
    Member(&'static str),
    /// The key type or the curve is not one of this module, or `use` or
    /// `key_ops` say that the key is not for verifying signatures.
    Unsupported,
    /// The key has private members or is a shared secret.
    PrivateKey,
}

impl fmt::Display for JwkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(error) => write!(f, "JSON Web Key: {error}"),
            Self::Member(name) => write!(f, "JSON Web Key without a valid {name:?}"),
            Self::Unsupported => f.write_str("unsupported JSON Web Key"),
            Self::PrivateKey => f.write_str("JSON Web Key with a private or shared key"),
        }
    }
}

impl core::error::Error for JwkError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ParseError> for JwkError {
    fn from(error: ParseError) -> Self {
        Self::Json(error)
    }
}

/// The curve of an elliptic curve key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
}

impl Curve {
    const fn name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
        }
    }

    /// The length of a coordinate, in bytes.
    const fn len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
        }
    }
}

/// The key itself, whose encoding has one form only: thumbprints rely on it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Material {
    Ed25519([u8; 32]),
    /// The coordinates, one after the other.
    Ec(Curve, Vec<u8>),
    /// The modulus and the exponent, without leading zeros.
    Rsa(Vec<u8>, Vec<u8>),
}

/// The public key of a signature algorithm, with what it says about its use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Jwk {
    material: Material,
    kid: Option<String>,
    alg: Option<String>,
    not_before: Option<i64>,
    expires: Option<i64>,
}

impl Jwk {
    /// The JSON Web Key of `key`, without `kid` and `alg`.
    ///
    /// Fails with [`CryptoError::Unsupported`] for a key of an algorithm
    /// without a key type here, and with [`CryptoError::InvalidKey`] if the
    /// provider encodes it in an unexpected way.
    pub fn from_key(key: &dyn VerifyingKey) -> Result<Self, CryptoError> {
        let point = |curve: Curve| {
            let bytes = key.to_bytes(PublicKeyFormat::Raw)?;
            match bytes.split_first() {
                Some((4, point)) if point.len() == 2 * curve.len() => {
                    Ok(Material::Ec(curve, point.to_vec()))
                }
                _ => Err(CryptoError::InvalidKey),
            }
        };
        let material = match key.algorithm() {
            SignatureAlgorithm::Ed25519 => {
                let bytes = key.to_bytes(PublicKeyFormat::Raw)?;
                Material::Ed25519(bytes.try_into().map_err(|_| CryptoError::InvalidKey)?)
            }
            SignatureAlgorithm::EcdsaP256Sha256 => point(Curve::P256)?,
            SignatureAlgorithm::EcdsaP384Sha384 => point(Curve::P384)?,
            SignatureAlgorithm::RsaPssSha256
            | SignatureAlgorithm::RsaPssSha384
            | SignatureAlgorithm::RsaPssSha512
            | SignatureAlgorithm::RsaPkcs1v15Sha256
            | SignatureAlgorithm::RsaPkcs1v15Sha1 => {
                let der = key.to_bytes(PublicKeyFormat::Pkcs1Der)?;
                let (n, e) = der::read_rsa(&der).ok_or(CryptoError::InvalidKey)?;
                Material::Rsa(n.to_vec(), e.to_vec())
            }
        };
        Ok(Self {
            material,
            kid: None,
            alg: None,
            not_before: None,
            expires: None,
        })
    }

    /// Sets `kid`, the name of the key.
    pub fn with_kid(mut self, kid: impl Into<String>) -> Self {
        self.kid = Some(kid.into());
        self
    }

    /// Sets `alg` to the name of `algorithm`, so that the key is used with
    /// no other. An RSA key is one of several algorithms otherwise.
    /// RSASSA-PKCS1-v1_5 with SHA-1 has no name and leaves `alg` as it is.
    pub fn with_algorithm(mut self, algorithm: SignatureAlgorithm) -> Self {
        if let Some(name) = name_of(algorithm) {
            self.alg = Some(name.into());
        }
        self
    }

    /// Sets `nbf` and `exp`, the times in seconds since the Unix epoch from
    /// and before which the key is valid.
    pub fn with_validity(mut self, not_before: Option<i64>, expires: Option<i64>) -> Self {
        self.not_before = not_before;
        self.expires = expires;
        self
    }

    /// The key of a JSON text.
    pub fn parse(text: &[u8]) -> Result<Self, JwkError> {
        Self::from_value(&Value::parse(text)?)
    }

    /// The key of a JSON value.
    ///
    /// The encodings are those that RFC 7518 §6 and RFC 8037 §2 require:
    /// coordinates of full length, integers without leading zeros, and no
    /// padding. Two values with the same key thus have the same thumbprint.
    pub fn from_value(value: &Value) -> Result<Self, JwkError> {
        let object = value.as_object().ok_or(JwkError::Member("kty"))?;
        let kty = string(object, "kty")?.ok_or(JwkError::Member("kty"))?;
        if PRIVATE.iter().any(|name| object.contains_key(name)) {
            return Err(JwkError::PrivateKey);
        }
        if string(object, "use")?.is_some_and(|name| name != "sig") {
            return Err(JwkError::Unsupported);
        }
        if let Some(operations) = object.get("key_ops") {
            let operations = operations.as_array().ok_or(JwkError::Member("key_ops"))?;
            if !operations
                .iter()
                .any(|name| name.as_str() == Some("verify"))
            {
                return Err(JwkError::Unsupported);
            }
        }
        let material = match kty {
            "OKP" => {
                if string(object, "crv")?.ok_or(JwkError::Member("crv"))? != "Ed25519" {
                    return Err(JwkError::Unsupported);
                }
                Material::Ed25519(
                    bytes(object, "x", 32)?
                        .try_into()
                        .map_err(|_| JwkError::Member("x"))?,
                )
            }
            "EC" => {
                let curve = match string(object, "crv")?.ok_or(JwkError::Member("crv"))? {
                    "P-256" => Curve::P256,
                    "P-384" => Curve::P384,
                    _ => return Err(JwkError::Unsupported),
                };
                let mut point = Vec::with_capacity(2 * curve.len());
                for name in ["x", "y"] {
                    let coordinate = bytes(object, name, curve.len())?;
                    if coordinate.len() != curve.len() {
                        return Err(JwkError::Member(name));
                    }
                    point.extend_from_slice(&coordinate);
                }
                Material::Ec(curve, point)
            }
            "RSA" => Material::Rsa(
                integer(object, "n", MAX_MODULUS)?,
                integer(object, "e", MAX_EXPONENT)?,
            ),
            _ => return Err(JwkError::Unsupported),
        };
        Ok(Self {
            material,
            kid: string(object, "kid")?.map(Into::into),
            alg: string(object, "alg")?.map(Into::into),
            not_before: time(object, "nbf")?,
            expires: time(object, "exp")?,
        })
    }

    /// The key as a JSON value, with `use` set to `sig`.
    pub fn to_value(&self) -> Value {
        let mut object: Object = self.required().into_iter().collect();
        if let Some(kid) = &self.kid {
            object.insert("kid", kid.as_str());
        }
        if let Some(alg) = &self.alg {
            object.insert("alg", alg.as_str());
        }
        object.insert("use", "sig");
        if let Some(time) = self.not_before {
            object.insert("nbf", time);
        }
        if let Some(time) = self.expires {
            object.insert("exp", time);
        }
        object.into()
    }

    /// The members that make the key, in the order of their names (RFC 7638
    /// §3.2, RFC 8037 §2).
    fn required(&self) -> Vec<(&'static str, String)> {
        let encode = |bytes: &[u8]| BASE64URL_NOPAD.encode(bytes);
        match &self.material {
            Material::Ed25519(x) => [
                ("crv", "Ed25519".to_string()),
                ("kty", "OKP".to_string()),
                ("x", encode(x)),
            ]
            .into(),
            Material::Ec(curve, point) => {
                let (x, y) = point.split_at(curve.len());
                [
                    ("crv", curve.name().to_string()),
                    ("kty", "EC".to_string()),
                    ("x", encode(x)),
                    ("y", encode(y)),
                ]
                .into()
            }
            Material::Rsa(n, e) => [
                ("e", encode(e)),
                ("kty", "RSA".to_string()),
                ("n", encode(n)),
            ]
            .into(),
        }
    }

    /// The SHA-256 thumbprint of the key in unpadded base64url (RFC 7638
    /// §3). It depends on nothing but the key.
    pub fn thumbprint(&self, provider: &CryptoProvider) -> Result<String, CryptoError> {
        let object: Object = self.required().into_iter().collect();
        let sha256 = provider.hash(HashAlgorithm::Sha256)?;
        let digest = sha256.hash(Value::from(object).to_json().as_bytes());
        Ok(BASE64URL_NOPAD.encode(digest.as_bytes()))
    }

    /// The name of the key, `kid`. Unlike the thumbprint, it is whatever the
    /// one who published the key chose.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// `alg`, the name of the algorithm that the key is for (RFC 7517 §4.4).
    pub fn alg(&self) -> Option<&str> {
        self.alg.as_deref()
    }

    /// The time from which the key is valid, `nbf`.
    pub fn not_before(&self) -> Option<i64> {
        self.not_before
    }

    /// The time from which the key is no longer valid, `exp`.
    pub fn expires(&self) -> Option<i64> {
        self.expires
    }

    /// Whether the key is valid at the time `now`, in seconds since the Unix
    /// epoch.
    pub fn is_valid_at(&self, now: i64) -> bool {
        self.not_before.is_none_or(|time| now >= time) && self.expires.is_none_or(|time| now < time)
    }

    /// The algorithms that the key can be used with: those of its type, or
    /// the one that `alg` names. None if that is another.
    pub fn algorithms(&self) -> &'static [SignatureAlgorithm] {
        use SignatureAlgorithm as A;
        let (all, names): (&[A], &[&str]) = match &self.material {
            // RFC 9864 has the name of the curve in the place of `EdDSA`.
            Material::Ed25519(_) => (&[A::Ed25519], &["EdDSA"]),
            Material::Ec(Curve::P256, _) => (&[A::EcdsaP256Sha256], &[]),
            Material::Ec(Curve::P384, _) => (&[A::EcdsaP384Sha384], &[]),
            Material::Rsa(..) => (
                &[
                    A::RsaPssSha512,
                    A::RsaPssSha384,
                    A::RsaPssSha256,
                    A::RsaPkcs1v15Sha256,
                ],
                &[],
            ),
        };
        let Some(alg) = self.alg.as_deref() else {
            return all;
        };
        if names.contains(&alg) {
            return all;
        }
        match all.iter().position(|a| name_of(*a) == Some(alg)) {
            Some(at) => &all[at..=at],
            None => &[],
        }
    }

    /// The key of `provider` that verifies signatures of `algorithm`.
    ///
    /// Fails with [`CryptoError::Unsupported`] if the key is not for the
    /// algorithm or the provider lacks it, and with
    /// [`CryptoError::InvalidKey`] if the provider refuses the key, such as
    /// a point that is not on the curve or an RSA key that is too short.
    pub fn verifying_key(
        &self,
        provider: &CryptoProvider,
        algorithm: SignatureAlgorithm,
    ) -> Result<Box<dyn VerifyingKey>, CryptoError> {
        if !self.algorithms().contains(&algorithm) {
            return Err(CryptoError::Unsupported);
        }
        let scheme = provider.signature(algorithm)?;
        match &self.material {
            Material::Ed25519(x) => scheme.verifying_key(PublicKeyFormat::Raw, x),
            Material::Ec(_, point) => {
                let key = [&[4], point.as_slice()].concat();
                scheme.verifying_key(PublicKeyFormat::Raw, &key)
            }
            Material::Rsa(n, e) => {
                scheme.verifying_key(PublicKeyFormat::Pkcs1Der, &der::write_rsa(n, e))
            }
        }
    }
}

/// The name of an algorithm in `alg` (RFC 7518 §3.1, RFC 9864 §2.2).
const fn name_of(algorithm: SignatureAlgorithm) -> Option<&'static str> {
    Some(match algorithm {
        SignatureAlgorithm::RsaPssSha256 => "PS256",
        SignatureAlgorithm::RsaPssSha384 => "PS384",
        SignatureAlgorithm::RsaPssSha512 => "PS512",
        SignatureAlgorithm::RsaPkcs1v15Sha256 => "RS256",
        SignatureAlgorithm::RsaPkcs1v15Sha1 => return None,
        SignatureAlgorithm::EcdsaP256Sha256 => "ES256",
        SignatureAlgorithm::EcdsaP384Sha384 => "ES384",
        SignatureAlgorithm::Ed25519 => "Ed25519",
    })
}

/// The String member `name`, if there is one.
fn string<'a>(object: &'a Object, name: &'static str) -> Result<Option<&'a str>, JwkError> {
    object
        .get(name)
        .map(|value| value.as_str().ok_or(JwkError::Member(name)))
        .transpose()
}

/// The time member `name` in whole seconds, if there is one. A part of a
/// second (RFC 7519 §2) counts as all of it: with times in whole seconds,
/// that is the same for `nbf` and for `exp`.
fn time(object: &Object, name: &'static str) -> Result<Option<i64>, JwkError> {
    let Some(value) = object.get(name) else {
        return Ok(None);
    };
    if let Some(time) = value.as_i64() {
        return Ok(Some(time));
    }
    let exact = value.as_f64().ok_or(JwkError::Member(name))?;
    // Saturates.
    let whole = exact as i64;
    let has_more = (whole as f64) < exact;
    Ok(Some(whole.saturating_add(i64::from(has_more))))
}

/// The decoded member `name`, of at most `max` bytes.
fn bytes(object: &Object, name: &'static str, max: usize) -> Result<Vec<u8>, JwkError> {
    string(object, name)?
        // Before anything is allocated.
        .filter(|text| text.len() <= max.div_ceil(3) * 4)
        .and_then(|text| BASE64URL_NOPAD.decode(text.as_bytes()).ok())
        .filter(|bytes| bytes.len() <= max)
        .ok_or(JwkError::Member(name))
}

/// The decoded positive integer `name` (`Base64urlUInt`, RFC 7518 §2).
fn integer(object: &Object, name: &'static str, max: usize) -> Result<Vec<u8>, JwkError> {
    let bytes = bytes(object, name, max)?;
    match bytes.first() {
        Some(first) if *first != 0 => Ok(bytes),
        _ => Err(JwkError::Member(name)),
    }
}
