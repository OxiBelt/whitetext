//! The registration modes of `sec_hoba`: forms that register a key, and
//! challenges that a server knows again without keeping them.

use std::sync::OnceLock;

use whitetext_core::urlencoded;
use whitetext_security::crypto::rustcrypto::provider;
use whitetext_security::crypto::{HashAlgorithm, PublicKeyFormat};
use whitetext_security::hoba::{
    Algorithm, ChallengeKey, Error, HobaChallenge, KidType, MAX_FIELD_LEN, MAX_REGISTRATION_LEN,
    Registration, hashed_kid,
};

use super::{appendix_b_key, check_challenge, is_base64url};
use crate::input::Input;

/// A form as it is, and one made of the given fields and the key of Appendix
/// B.
pub(super) fn registration(input: &mut Input<'_>) {
    let kind = input.byte();
    if kind % 2 == 0 {
        return form(input.rest());
    }
    let key = appendix_b_key();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let kid = text(input.short_field());
    let device = text(input.short_field());
    let kid_type = KidType::from_number(kind / 2 % 3).unwrap();
    let made = Registration::new(key)
        .unwrap()
        .with_kid(kid_type, &kid)
        .and_then(|made| made.with_device(device.clone()));
    if kid.len() > MAX_FIELD_LEN || !is_base64url(&kid) || device.len() > MAX_FIELD_LEN {
        assert!(made.is_err());
        return;
    }
    let made = made.unwrap();
    let encoded = made.encode();
    if encoded.len() > MAX_REGISTRATION_LEN {
        return;
    }
    let read = Registration::parse(encoded.as_bytes()).unwrap();
    assert_eq!(read, made);
    assert_eq!((read.kid(), read.kid_type()), (Some(&*kid), kid_type));
    assert_eq!(read.device(), Some(&*device));
    let read_key = read.key(provider(), Algorithm::RsaSha256).unwrap();
    let spki = |key: &dyn whitetext_security::crypto::VerifyingKey| {
        key.to_bytes(PublicKeyFormat::SpkiDer).unwrap()
    };
    assert_eq!(spki(&*read_key), spki(key));
    // With padding or without.
    let is_hash = [HashAlgorithm::Sha256, HashAlgorithm::Sha512]
        .into_iter()
        .map(|algorithm| encoded_hash(algorithm, &spki(key)))
        .any(|hash| kid == hash || kid == hash.trim_end_matches('='));
    let expected = if kid_type != KidType::HashedKey || is_hash {
        Ok(kid)
    } else {
        Err(Error::KidMismatch)
    };
    assert_eq!(read.checked_kid(provider()), expected);
}

fn encoded_hash(algorithm: HashAlgorithm, data: &[u8]) -> String {
    let hash = provider().hash(algorithm).unwrap().hash(data);
    whitetext_core::encoding::BASE64URL.encode(hash.as_bytes())
}

fn form(data: &[u8]) {
    // What the format of forms gives is what it wrote.
    let pairs = urlencoded::parse(data);
    let written = urlencoded::serialize(&pairs);
    assert_eq!(urlencoded::parse(written.as_bytes()), pairs);
    let read = match Registration::parse(data) {
        Ok(read) => read,
        Err(Error::TooLong) => {
            let long = |(_, value): &(String, String)| value.len() > MAX_FIELD_LEN;
            assert!(data.len() > MAX_REGISTRATION_LEN || pairs.iter().any(long));
            return;
        }
        Err(e) => return assert_eq!(e, Error::Malformed),
    };
    let count = |name: &str| pairs.iter().filter(|(n, _)| n == name).count();
    assert_eq!(count("pub"), 1);
    assert_eq!(count("kid"), usize::from(read.kid().is_some()));
    assert_eq!(count("did"), usize::from(read.device().is_some()));
    assert!(!read.public_key().is_empty());
    let _ = read.key(provider(), Algorithm::RsaSha256);
    match read.checked_kid(provider()) {
        Ok(kid) => assert!(is_base64url(&kid)),
        Err(e) => assert_eq!(e, Error::KidMismatch),
    }
    let encoded = read.encode();
    if encoded.len() <= MAX_REGISTRATION_LEN {
        assert_eq!(Registration::parse(encoded.as_bytes()), Ok(read));
    }
}

/// A challenge of a key is known again for its settings, and nothing else
/// is.
pub(super) fn challenge_key(input: &mut Input<'_>) {
    static KEY: OnceLock<ChallengeKey> = OnceLock::new();
    let key = KEY.get_or_init(|| ChallengeKey::new(provider(), &[9; 32]).unwrap());
    let issued_at = u64::from(input.u32());
    let now = u64::from(input.u32());
    let max_age = input.u32();
    let realm = input.bool().then(|| input.short_field());
    let at = usize::from(input.byte());
    let to = input.byte();
    let other = input.rest();
    let Ok(issued) = key.issue(issued_at, max_age, realm) else {
        // A realm that no field can hold.
        let realm = realm.unwrap();
        let made = HobaChallenge::with_challenge("a", 0).unwrap();
        assert!(made.with_realm(realm).is_err());
        return;
    };
    let challenge = issued.challenge().challenge();
    check_challenge(challenge);
    let restore = |challenge: &str, max_age, realm| key.restore(challenge, now, max_age, realm);
    let early = issued_at.saturating_sub(now) > 5;
    match restore(challenge, max_age, realm) {
        Ok(restored) => {
            assert!(!early);
            assert_eq!(restored, issued);
        }
        Err(e) => {
            assert!(early);
            assert_eq!(e, Error::ChallengeMismatch);
        }
    }
    // Another setting, a changed character, and what the input says.
    let changed_realm = if realm.is_some() {
        None
    } else {
        Some(&b""[..])
    };
    assert!(restore(challenge, max_age, changed_realm).is_err());
    assert!(restore(challenge, max_age.wrapping_add(1), realm).is_err());
    let mut changed = challenge.as_bytes().to_vec();
    let at = at % changed.len();
    if changed[at] != to {
        changed[at] = to;
        if let Ok(changed) = std::str::from_utf8(&changed) {
            assert!(restore(changed, max_age, realm).is_err());
        }
    }
    let other = String::from_utf8_lossy(other);
    assert!(restore(&other, max_age, realm).is_err());
}

/// Seeds: forms with each field, wrong ones, and challenges in and out of
/// time.
pub(super) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let key = appendix_b_key();
    let kid = hashed_kid(provider(), key).unwrap();
    let spki = key.to_bytes(PublicKeyFormat::SpkiDer).unwrap();
    let sha512 = encoded_hash(HashAlgorithm::Sha512, &spki);
    let no_hash = sha512.replacen(
        &sha512[..1],
        if sha512.starts_with('A') { "B" } else { "A" },
        1,
    );
    let plain = Registration::new(key).unwrap();
    let named = |kid_type, kid: &str| plain.clone().with_kid(kid_type, kid).unwrap();
    for form in [
        plain.encode(),
        named(KidType::HashedKey, &kid).encode(),
        named(KidType::HashedKey, &sha512).encode(),
        named(KidType::Uri, "dXJuOng").encode(),
        named(KidType::String, "bWU")
            .with_device("my laptop")
            .unwrap()
            .encode(),
        format!("{}&kid=a&kid=b", plain.encode()),
        "pub=-----BEGIN+PUBLIC+KEY-----%0AAAEC%0A-----END+PUBLIC+KEY-----&didtype=1".into(),
        "a=b&&c&=%zz+%41".into(),
    ] {
        let mut seed = vec![4, 0];
        seed.extend_from_slice(form.as_bytes());
        seeds.push(seed);
    }
    for (kind, kid) in [
        (1, &*kid),
        (1, &*sha512),
        (1, sha512.trim_end_matches('=')),
        (1, &*no_hash),
        (1, "AAAA"),
        (3, "dXJuOng="),
        (5, "a.b"),
    ] {
        let mut seed = vec![4, kind];
        crate::input::put_short_field(&mut seed, kid.as_bytes());
        crate::input::put_short_field(&mut seed, "전화 & 1".as_bytes());
        seeds.push(seed);
    }
    for (issued_at, now, max_age, realm) in [
        (100u32, 130u32, 0u32, None),
        (100, 95, 9, Some("notes")),
        (100, 94, 9, Some("")),
    ] {
        let mut seed = vec![5];
        for number in [issued_at, now, max_age] {
            seed.extend_from_slice(&number.to_be_bytes());
        }
        seed.push(u8::from(realm.is_some()));
        if let Some(realm) = realm {
            crate::input::put_short_field(&mut seed, realm.as_bytes());
        }
        seed.extend_from_slice(&[70, b'A']);
        seed.extend_from_slice(b"AAAA");
        seeds.push(seed);
    }
    seeds
}
