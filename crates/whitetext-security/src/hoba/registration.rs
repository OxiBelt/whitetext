use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use whitetext_core::encoding::{BASE64, BASE64URL, BASE64URL_NOPAD};
use whitetext_core::urlencoded;

use super::{Algorithm, Error, MAX_FIELD_LEN, check_field, is_base64url};
use crate::crypto::{
    CryptoProvider, HashAlgorithm, Output, PublicKeyFormat, VerifyingKey, constant_time_eq,
};

/// The longest form of a [`Registration`], in octets.
pub const MAX_REGISTRATION_LEN: usize = 16 * 1024;

const BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const END: &str = "-----END PUBLIC KEY-----";
/// The length of the lines of a PEM file (RFC 7468 §2).
const LINE: usize = 64;

/// What a key identifier is (RFC 7486 §9.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KidType {
    /// 0: a hash of the public key, as in a DANE record (RFC 6698 §2.1):
    /// SHA-256 or SHA-512 of the `SubjectPublicKeyInfo`.
    #[default]
    HashedKey,
    /// 1: a URI.
    Uri,
    /// 2: any string.
    String,
}

impl KidType {
    /// The registered number.
    pub const fn number(self) -> u8 {
        match self {
            Self::HashedKey => 0,
            Self::Uri => 1,
            Self::String => 2,
        }
    }

    /// The type of a registered number.
    pub const fn from_number(number: u8) -> Option<Self> {
        match number {
            0 => Some(Self::HashedKey),
            1 => Some(Self::Uri),
            2 => Some(Self::String),
            _ => None,
        }
    }
}

/// The identifier of `key` in base64url: the SHA-256 of its
/// `SubjectPublicKeyInfo`, the kind that every implementation knows (RFC
/// 7486 §6.1, §9.4).
///
/// RFC 7486 leaves the kind of hash to DANE (RFC 6698), which has more than
/// this one, and the identifier of its example (Appendix B) is not this hash
/// of the example's key. Servers that check it (§6.1) may want another.
///
/// Fails with [`Error::Crypto`] if the provider lacks SHA-256 or the key has
/// no such form.
pub fn hashed_kid(provider: &CryptoProvider, key: &dyn VerifyingKey) -> Result<String, Error> {
    let spki = key.to_bytes(PublicKeyFormat::SpkiDer)?;
    let hash = digest(provider, HashAlgorithm::Sha256, &spki)?;
    Ok(BASE64URL_NOPAD.encode(hash.as_bytes()))
}

fn digest(
    provider: &CryptoProvider,
    algorithm: HashAlgorithm,
    data: &[u8],
) -> Result<Output, Error> {
    Ok(provider.hash(algorithm)?.hash(data))
}

/// The registration of a key (RFC 7486 §6.1): the form that a client sends
/// with `POST` to [`WELL_KNOWN_REGISTER`](super::WELL_KNOWN_REGISTER), as
/// `application/x-www-form-urlencoded` content.
///
/// Neither the form nor HOBA proves that who registers a key has it: the
/// first authentication with it does.
///
/// ```
/// # #[cfg(feature = "rustcrypto")]
/// # fn run(key: &dyn whitetext_security::crypto::SigningKey)
/// # -> Result<(), whitetext_security::hoba::Error> {
/// use whitetext_security::crypto::rustcrypto::provider;
/// use whitetext_security::hoba::{Algorithm, Registration, hashed_kid};
///
/// // The client.
/// let public = key.verifying_key();
/// let kid = hashed_kid(provider(), &*public)?;
/// let form = Registration::new(&*public)?.with_kid(Default::default(), &kid)?.encode();
///
/// // The server.
/// let registration = Registration::parse(form.as_bytes())?;
/// assert_eq!(registration.checked_kid(provider())?, kid);
/// let public = registration.key(provider(), Algorithm::RsaSha256)?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    spki: Vec<u8>,
    kid_type: KidType,
    kid: Option<String>,
    device: Option<String>,
}

impl Registration {
    /// The registration of `key`, without a key identifier: the server takes
    /// that of [`hashed_kid`].
    ///
    /// Fails with [`Error::UnsupportedAlgorithm`] unless it is a key of a
    /// HOBA algorithm.
    pub fn new(key: &dyn VerifyingKey) -> Result<Self, Error> {
        Algorithm::from_signature_algorithm(key.algorithm()).ok_or(Error::UnsupportedAlgorithm)?;
        Ok(Self {
            spki: key.to_bytes(PublicKeyFormat::SpkiDer)?,
            kid_type: KidType::HashedKey,
            kid: None,
            device: None,
        })
    }

    /// The same with the key identifier `kid`, as it is in client results:
    /// in base64url. Fails with [`Error::Malformed`] if it is not, and with
    /// [`Error::TooLong`].
    pub fn with_kid(mut self, kid_type: KidType, kid: &str) -> Result<Self, Error> {
        check_field(kid, is_base64url)?;
        self.kid_type = kid_type;
        self.kid = Some(String::from(kid));
        Ok(self)
    }

    /// The same with a name of the device, for the user to know it by. Fails
    /// with [`Error::TooLong`] past [`MAX_FIELD_LEN`] octets.
    pub fn with_device(mut self, device: impl Into<String>) -> Result<Self, Error> {
        let device = device.into();
        if device.len() > MAX_FIELD_LEN {
            return Err(Error::TooLong);
        }
        self.device = Some(device);
        Ok(self)
    }

    /// The form.
    pub fn encode(&self) -> String {
        let mut pairs = alloc::vec![("pub", self.pem())];
        if let Some(kid) = &self.kid {
            pairs.push(("kidtype", self.kid_type.number().to_string()));
            pairs.push(("kid", kid.clone()));
        }
        if let Some(device) = &self.device {
            pairs.push(("didtype", String::from("0")));
            pairs.push(("did", device.clone()));
        }
        urlencoded::serialize(&pairs)
    }

    /// Reads a form. Fields that RFC 7486 does not name are ignored.
    ///
    /// Fails with [`Error::TooLong`] past [`MAX_REGISTRATION_LEN`] octets,
    /// and with [`Error::Malformed`] if a field is missing, there twice or
    /// not valid, or its type unknown. The key itself is read by
    /// [`key`](Self::key).
    pub fn parse(form: &[u8]) -> Result<Self, Error> {
        if form.len() > MAX_REGISTRATION_LEN {
            return Err(Error::TooLong);
        }
        const NAMES: [&str; 5] = ["pub", "kidtype", "kid", "didtype", "did"];
        let mut fields = [const { None::<String> }; NAMES.len()];
        for (name, value) in urlencoded::parse(form) {
            let Some(index) = NAMES.iter().position(|known| *known == name) else {
                continue;
            };
            if fields[index].replace(value).is_some() {
                return Err(Error::Malformed);
            }
        }
        let [pem, kid_type, kid, device_type, device] = fields;
        let number = |field: Option<String>| match field {
            Some(field) if field.bytes().all(|b| b.is_ascii_digit()) => {
                field.parse().map_err(|_| Error::Malformed)
            }
            Some(_) => Err(Error::Malformed),
            None => Ok(0),
        };
        if number(device_type)? != 0 {
            return Err(Error::Malformed);
        }
        let kid_type = KidType::from_number(number(kid_type)?).ok_or(Error::Malformed)?;
        let mut registration = Self {
            spki: pem_to_der(&pem.ok_or(Error::Malformed)?)?,
            kid_type,
            kid: None,
            device: None,
        };
        match kid {
            Some(kid) => registration = registration.with_kid(kid_type, &kid)?,
            None if kid_type != KidType::HashedKey => return Err(Error::Malformed),
            None => {}
        }
        match device {
            Some(device) => registration.with_device(device),
            None => Ok(registration),
        }
    }

    /// What the key identifier is.
    pub fn kid_type(&self) -> KidType {
        self.kid_type
    }

    /// The key identifier that the client gave. A server takes the one of
    /// [`checked_kid`](Self::checked_kid).
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// The name of the device: text of the client, for show only.
    pub fn device(&self) -> Option<&str> {
        self.device.as_deref()
    }

    /// The public key, as a DER `SubjectPublicKeyInfo`.
    pub fn public_key(&self) -> &[u8] {
        &self.spki
    }

    /// The key, for signatures of `algorithm`. Fails with [`Error::Crypto`]
    /// if it is no RSA key that the provider takes, such as a short one.
    pub fn key(
        &self,
        provider: &CryptoProvider,
        algorithm: Algorithm,
    ) -> Result<Box<dyn VerifyingKey>, Error> {
        let scheme = provider.signature(algorithm.signature_algorithm())?;
        Ok(scheme.verifying_key(PublicKeyFormat::SpkiDer, &self.spki)?)
    }

    /// The identifier that client results of this key have: that of the
    /// form, or [`hashed_kid`] without one.
    ///
    /// Fails with [`Error::KidMismatch`] if it should be a hash of the key
    /// and is not (§6.1). An identifier of another type is what the client
    /// likes: a server must not let it take the place of another key.
    pub fn checked_kid(&self, provider: &CryptoProvider) -> Result<String, Error> {
        let sha256 = digest(provider, HashAlgorithm::Sha256, &self.spki)?;
        let Some(kid) = &self.kid else {
            return Ok(BASE64URL_NOPAD.encode(sha256.as_bytes()));
        };
        if self.kid_type != KidType::HashedKey {
            return Ok(kid.clone());
        }
        let encoding = if kid.ends_with('=') {
            BASE64URL
        } else {
            BASE64URL_NOPAD
        };
        let hash = encoding
            .decode(kid.as_bytes())
            .map_err(|_| Error::KidMismatch)?;
        if constant_time_eq(&hash, sha256.as_bytes()) {
            return Ok(kid.clone());
        }
        let sha512 = digest(provider, HashAlgorithm::Sha512, &self.spki)?;
        if constant_time_eq(&hash, sha512.as_bytes()) {
            return Ok(kid.clone());
        }
        Err(Error::KidMismatch)
    }

    /// The key in PEM (RFC 7468 §13).
    fn pem(&self) -> String {
        let base64 = BASE64.encode(&self.spki);
        let mut pem = String::from(BEGIN);
        for (index, c) in base64.chars().enumerate() {
            if index % LINE == 0 {
                pem.push('\n');
            }
            pem.push(c);
        }
        pem.push('\n');
        pem.push_str(END);
        pem.push('\n');
        pem
    }
}

/// Reads the public key of a PEM file, with any whitespace between its lines
/// or around it (the "lax" format of RFC 7468 §3).
fn pem_to_der(pem: &str) -> Result<Vec<u8>, Error> {
    let base64: Vec<u8> = pem
        .trim_ascii()
        .strip_prefix(BEGIN)
        .and_then(|rest| rest.strip_suffix(END))
        .ok_or(Error::Malformed)?
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if base64.is_empty() {
        return Err(Error::Malformed);
    }
    BASE64.decode(&base64).map_err(|_| Error::Malformed)
}
