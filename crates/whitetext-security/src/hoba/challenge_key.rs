use alloc::vec::Vec;
use core::fmt;

use whitetext_core::encoding::BASE64URL_NOPAD;

use super::{Error, HobaChallenge, IssuedChallenge};
use crate::crypto::{CryptoProvider, HashAlgorithm, HmacKey, Output, constant_time_eq};

/// The shortest secret of a [`ChallengeKey`], in octets.
pub const MIN_CHALLENGE_SECRET_LEN: usize = 32;

/// How far in the future a challenge may have been issued, in seconds: the
/// clocks of servers that share a key differ.
const CLOCK_SKEW: u64 = 5;

const LABEL: &[u8] = b"whitetext HOBA challenge\0";
const TIME_LEN: usize = 8;
const SALT_LEN: usize = 16;

/// Makes challenges that a server knows again without keeping them: a
/// challenge holds when it was issued, 128 random bits and an HMAC-SHA-256
/// of both, the `max-age` and the realm.
///
/// Servers that share the secret know the challenges of each other. A
/// challenge that was used once and must not be used again (a `max-age` of
/// 0) is still for the server to remember, until it expires.
///
/// ```
/// # #[cfg(feature = "rustcrypto")]
/// # {
/// use whitetext_security::crypto::rustcrypto::provider;
/// use whitetext_security::hoba::{ChallengeKey, Error};
///
/// let key = ChallengeKey::new(provider(), &[7; 32])?;
/// let issued = key.issue(1000, 0, Some(b"notes"))?;
/// let challenge = issued.challenge().challenge();
/// let restored = key.restore(challenge, 1030, 0, Some(b"notes"))?;
/// assert_eq!(restored, issued);
/// let other = key.restore(challenge, 1030, 0, Some(b"mail"));
/// assert_eq!(other, Err(Error::ChallengeMismatch));
/// # }
/// # Ok::<(), whitetext_security::hoba::Error>(())
/// ```
pub struct ChallengeKey {
    provider: &'static CryptoProvider,
    key: HmacKey,
}

impl ChallengeKey {
    /// A key from `secret`, random octets that only the servers know.
    ///
    /// Fails with [`Error::WeakSecret`] if it is shorter than
    /// [`MIN_CHALLENGE_SECRET_LEN`], and with [`Error::Crypto`] if the
    /// provider lacks SHA-256.
    pub fn new(provider: &'static CryptoProvider, secret: &[u8]) -> Result<Self, Error> {
        if secret.len() < MIN_CHALLENGE_SECRET_LEN {
            return Err(Error::WeakSecret);
        }
        let hash = provider.hash(HashAlgorithm::Sha256)?;
        Ok(Self {
            provider,
            key: HmacKey::new(hash, secret),
        })
    }

    /// A new challenge, issued at `now` in seconds since an epoch that the
    /// servers agree on.
    pub fn issue(
        &self,
        now: u64,
        max_age: u32,
        realm: Option<&[u8]>,
    ) -> Result<IssuedChallenge, Error> {
        let mut salt = [0; SALT_LEN];
        self.provider.random.fill(&mut salt)?;
        let time = now.to_be_bytes();
        let tag = self.tag(&time, &salt, max_age, realm);
        let octets = [&time, &salt[..], tag.as_bytes()].concat();
        let challenge = BASE64URL_NOPAD.encode(&octets);
        Ok(challenge_of(&challenge, max_age, realm)?.issue(now))
    }

    /// The challenge that a client result names, as it was issued by this
    /// key with this `max_age` and `realm`. Whether it is too old is for
    /// [`IssuedChallenge::verify`] to say.
    ///
    /// Fails with [`Error::ChallengeMismatch`] if this key did not issue
    /// it, or did so later than `now` by more than the clocks of servers
    /// differ.
    pub fn restore(
        &self,
        challenge: &str,
        now: u64,
        max_age: u32,
        realm: Option<&[u8]>,
    ) -> Result<IssuedChallenge, Error> {
        let octets: Vec<u8> = BASE64URL_NOPAD
            .decode(challenge.as_bytes())
            .map_err(|_| Error::ChallengeMismatch)?;
        let Some((time, rest)) = octets.split_first_chunk::<TIME_LEN>() else {
            return Err(Error::ChallengeMismatch);
        };
        let Some((salt, tag)) = rest.split_first_chunk::<SALT_LEN>() else {
            return Err(Error::ChallengeMismatch);
        };
        let expected = self.tag(time, salt, max_age, realm);
        let issued_at = u64::from_be_bytes(*time);
        if !constant_time_eq(expected.as_bytes(), tag) || issued_at.saturating_sub(now) > CLOCK_SKEW
        {
            return Err(Error::ChallengeMismatch);
        }
        let challenge = challenge_of(challenge, max_age, realm)?;
        Ok(IssuedChallenge::restore(challenge, issued_at))
    }

    fn tag(
        &self,
        time: &[u8; TIME_LEN],
        salt: &[u8; SALT_LEN],
        max_age: u32,
        realm: Option<&[u8]>,
    ) -> Output {
        // Of a fixed length each, but for the realm, which is last.
        let has_realm = [u8::from(realm.is_some())];
        let realm = realm.unwrap_or_default();
        let max_age = max_age.to_be_bytes();
        self.key
            .sign(&[LABEL, time, salt, &max_age, &has_realm, realm])
    }
}

fn challenge_of(
    challenge: &str,
    max_age: u32,
    realm: Option<&[u8]>,
) -> Result<HobaChallenge, Error> {
    let challenge = HobaChallenge::with_challenge(challenge, max_age)?;
    match realm {
        Some(realm) => challenge.with_realm(realm),
        None => Ok(challenge),
    }
}

impl fmt::Debug for ChallengeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChallengeKey(<redacted>)")
    }
}
