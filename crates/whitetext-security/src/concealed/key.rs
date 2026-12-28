//! The algorithms and the keys of both ends.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::auth::{AuthData, AuthParam, Credentials};
use whitetext_core::encoding::BASE64URL_NOPAD;

use super::{Error, Export, MAX_FIELD_LEN, MAX_PUBLIC_KEY_LEN, SCHEME, Target, context, ecdsa};
use crate::crypto::{
    CryptoProvider, PublicKeyFormat, SignatureAlgorithm, SigningKey, VerifyingKey,
};

/// A signature algorithm, one of the TLS `SignatureScheme` registry (§4.4).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// `ecdsa_secp256r1_sha256` (0x0403).
    EcdsaP256Sha256,
    /// `ecdsa_secp384r1_sha384` (0x0503).
    EcdsaP384Sha384,
    /// `rsa_pss_rsae_sha256` (0x0804).
    RsaPssRsaeSha256,
    /// `rsa_pss_rsae_sha384` (0x0805).
    RsaPssRsaeSha384,
    /// `rsa_pss_rsae_sha512` (0x0806).
    RsaPssRsaeSha512,
    /// `ed25519` (0x0807).
    Ed25519,
    /// `rsa_pss_pss_sha256` (0x0809), for a key that is only for
    /// RSASSA-PSS.
    RsaPssPssSha256,
    /// `rsa_pss_pss_sha384` (0x080a), for a key that is only for
    /// RSASSA-PSS.
    RsaPssPssSha384,
    /// `rsa_pss_pss_sha512` (0x080b), for a key that is only for
    /// RSASSA-PSS.
    RsaPssPssSha512,
}

impl Algorithm {
    /// The registered number, which is sent in `s`.
    pub const fn code(self) -> u16 {
        match self {
            Self::EcdsaP256Sha256 => 0x0403,
            Self::EcdsaP384Sha384 => 0x0503,
            Self::RsaPssRsaeSha256 => 0x0804,
            Self::RsaPssRsaeSha384 => 0x0805,
            Self::RsaPssRsaeSha512 => 0x0806,
            Self::Ed25519 => 0x0807,
            Self::RsaPssPssSha256 => 0x0809,
            Self::RsaPssPssSha384 => 0x080a,
            Self::RsaPssPssSha512 => 0x080b,
        }
    }

    /// The algorithm of a registered number, if the crate has it.
    pub const fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            0x0403 => Self::EcdsaP256Sha256,
            0x0503 => Self::EcdsaP384Sha384,
            0x0804 => Self::RsaPssRsaeSha256,
            0x0805 => Self::RsaPssRsaeSha384,
            0x0806 => Self::RsaPssRsaeSha512,
            0x0807 => Self::Ed25519,
            0x0809 => Self::RsaPssPssSha256,
            0x080a => Self::RsaPssPssSha384,
            0x080b => Self::RsaPssPssSha512,
            _ => return None,
        })
    }

    /// The provider's signature algorithm, to load the keys with.
    pub const fn signature_algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::EcdsaP256Sha256 => SignatureAlgorithm::EcdsaP256Sha256,
            Self::EcdsaP384Sha384 => SignatureAlgorithm::EcdsaP384Sha384,
            Self::RsaPssRsaeSha256 | Self::RsaPssPssSha256 => SignatureAlgorithm::RsaPssSha256,
            Self::RsaPssRsaeSha384 | Self::RsaPssPssSha384 => SignatureAlgorithm::RsaPssSha384,
            Self::RsaPssRsaeSha512 | Self::RsaPssPssSha512 => SignatureAlgorithm::RsaPssSha512,
            Self::Ed25519 => SignatureAlgorithm::Ed25519,
        }
    }

    /// The encoding of public keys (§3.1.1).
    const fn public_key_format(self) -> PublicKeyFormat {
        match self {
            Self::EcdsaP256Sha256 | Self::EcdsaP384Sha384 | Self::Ed25519 => PublicKeyFormat::Raw,
            _ => PublicKeyFormat::Pkcs1Der,
        }
    }

    /// The length of a signature `r || s`, for ECDSA.
    const fn ecdsa_len(self) -> Option<usize> {
        match self {
            Self::EcdsaP256Sha256 | Self::EcdsaP384Sha384 => {
                self.signature_algorithm().signature_len()
            }
            _ => None,
        }
    }
}

/// The key of a client that a server knows, with the algorithm that the
/// client signs with.
pub struct PublicKey {
    algorithm: Algorithm,
    /// As in `a` and in the context.
    encoded: Vec<u8>,
    key: Box<dyn VerifyingKey>,
}

impl PublicKey {
    /// Loads a key in the encoding of §3.1.1: the DER `RSAPublicKey` for
    /// RSASSA-PSS, the uncompressed point for ECDSA, the 32 octets for
    /// Ed25519. Other encodings of the same key, such as BER that is not
    /// DER or a compressed point, fail with [`Error::InvalidKey`].
    pub fn new(
        provider: &CryptoProvider,
        algorithm: Algorithm,
        encoded: &[u8],
    ) -> Result<Self, Error> {
        if encoded.len() > MAX_PUBLIC_KEY_LEN {
            return Err(Error::TooLong);
        }
        let key = provider
            .signature(algorithm.signature_algorithm())?
            .verifying_key(algorithm.public_key_format(), encoded)?;
        let key = Self::from_key(algorithm, key)?;
        if key.encoded != encoded {
            return Err(Error::InvalidKey);
        }
        Ok(key)
    }

    /// The key `key`, loaded from any encoding, such as an SPKI. Fails with
    /// [`Error::InvalidKey`] if it is not one of
    /// [`Algorithm::signature_algorithm`].
    pub fn from_key(algorithm: Algorithm, key: Box<dyn VerifyingKey>) -> Result<Self, Error> {
        if key.algorithm() != algorithm.signature_algorithm() {
            return Err(Error::InvalidKey);
        }
        let encoded = key.to_bytes(algorithm.public_key_format())?;
        if encoded.len() > MAX_PUBLIC_KEY_LEN {
            return Err(Error::TooLong);
        }
        Ok(Self {
            algorithm,
            encoded,
            key,
        })
    }

    /// The algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The key in the encoding of §3.1.1.
    pub fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }

    /// Checks the signature of a proof over `content`.
    pub(super) fn verify(&self, content: &[u8], signature: &[u8]) -> Result<(), Error> {
        let raw;
        let signature = match self.algorithm.ecdsa_len() {
            Some(len) => {
                raw = ecdsa::from_der(signature, len).ok_or(Error::BadSignature)?;
                &raw
            }
            None => signature,
        };
        Ok(self.key.verify(content, signature)?)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// The key of a client, with the ID that the server knows it by.
pub struct ClientKey {
    key_id: Vec<u8>,
    algorithm: Algorithm,
    public_key: Vec<u8>,
    key: Box<dyn SigningKey>,
}

impl ClientKey {
    /// The key `key`, of [`Algorithm::signature_algorithm`], with the ID
    /// `key_id`: any octets, at least one and at most [`MAX_FIELD_LEN`].
    pub fn new(
        key_id: impl Into<Vec<u8>>,
        algorithm: Algorithm,
        key: Box<dyn SigningKey>,
    ) -> Result<Self, Error> {
        let key_id = key_id.into();
        if key_id.is_empty() {
            return Err(Error::Malformed);
        }
        if key_id.len() > MAX_FIELD_LEN {
            return Err(Error::TooLong);
        }
        if key.algorithm() != algorithm.signature_algorithm() {
            return Err(Error::InvalidKey);
        }
        let public_key = PublicKey::from_key(algorithm, key.verifying_key())?.encoded;
        Ok(Self {
            key_id,
            algorithm,
            public_key,
            key,
        })
    }

    /// The key ID.
    pub fn key_id(&self) -> &[u8] {
        &self.key_id
    }

    /// The public key, which the server has to know.
    pub fn public_key(&self) -> Result<PublicKey, Error> {
        PublicKey::from_key(self.algorithm, self.key.verifying_key())
    }

    /// The context to export the keying material with (§3.1), for a request
    /// to `target`.
    ///
    /// RFC 9729 has no way for a server to tell its realm: `realm` is
    /// `None` unless the client is configured with one.
    pub fn context(&self, target: &Target, realm: Option<&[u8]>) -> Vec<u8> {
        context(
            self.algorithm.code(),
            &self.key_id,
            &self.public_key,
            target,
            realm.unwrap_or_default(),
        )
    }

    /// The credentials for the requests to one target on one connection,
    /// from the `export` for their [`context`](Self::context) and with the
    /// same `realm`.
    pub fn credentials(&self, export: &Export, realm: Option<&[u8]>) -> Result<Credentials, Error> {
        let mut signature = self.key.sign(&export.signed_content())?;
        if self.algorithm.ecdsa_len().is_some() {
            signature = ecdsa::to_der(&signature);
        }
        let code = alloc::string::ToString::to_string(&self.algorithm.code());
        let mut params = Vec::with_capacity(6);
        for (name, value) in [
            ("k", BASE64URL_NOPAD.encode(&self.key_id)),
            ("a", BASE64URL_NOPAD.encode(&self.public_key)),
            ("s", code),
            ("v", BASE64URL_NOPAD.encode(export.verification())),
            ("p", BASE64URL_NOPAD.encode(&signature)),
        ] {
            params.push(AuthParam::new(name, value).map_err(|_| Error::Malformed)?);
        }
        if let Some(realm) = realm.filter(|realm| !realm.is_empty()) {
            if realm.len() > MAX_FIELD_LEN {
                return Err(Error::TooLong);
            }
            params.push(AuthParam::quoted("realm", realm).map_err(|_| Error::Malformed)?);
        }
        Credentials::new(SCHEME, AuthData::Params(params)).map_err(|_| Error::Malformed)
    }
}

impl fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}
