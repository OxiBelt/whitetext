//! Registrations of keys and challenges that a server does not keep.

#![cfg(feature = "rustcrypto")]

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;

use whitetext_core::encoding::BASE64URL;
use whitetext_core::{HeaderValue, urlencoded};

use super::*;
use crate::crypto::rustcrypto::provider;
use crate::crypto::{HashAlgorithm, PublicKeyFormat, VerifyingKey};
use crate::test_keys::{TEST_KEY_ED25519_PUBLIC, TEST_KEY_RSA_PSS_PUBLIC, b64};

fn rsa_key() -> Box<dyn VerifyingKey> {
    let scheme = provider().signature(SignatureAlgorithm::RsaPkcs1v15Sha256);
    let spki = b64(TEST_KEY_RSA_PSS_PUBLIC);
    let key = scheme.unwrap();
    key.verifying_key(PublicKeyFormat::SpkiDer, &spki).unwrap()
}

fn round_trip(registration: &Registration) -> Registration {
    Registration::parse(registration.encode().as_bytes()).unwrap()
}

#[test]
fn registrations() {
    let key = rsa_key();
    let plain = Registration::new(&*key).unwrap();
    let kid = hashed_kid(provider(), &*key).unwrap();
    assert_eq!(kid.len(), 43);
    assert_eq!(round_trip(&plain), plain);
    assert_eq!((plain.kid(), plain.device()), (None, None));
    assert_eq!(plain.checked_kid(provider()).unwrap(), kid);
    let spki = key.to_bytes(PublicKeyFormat::SpkiDer).unwrap();
    assert_eq!(plain.public_key(), spki);
    let read = plain.key(provider(), Algorithm::RsaSha256).unwrap();
    assert_eq!(read.to_bytes(PublicKeyFormat::SpkiDer).unwrap(), spki);

    // A hash that says so has to be one of the key, with or without padding.
    let sha512 = provider().hash(HashAlgorithm::Sha512).unwrap().hash(&spki);
    let sha512 = BASE64URL.encode(sha512.as_bytes());
    for good in [&kid, &format!("{kid}="), &sha512] {
        let given = plain.clone().with_kid(KidType::HashedKey, good).unwrap();
        assert_eq!(round_trip(&given), given);
        assert_eq!(given.checked_kid(provider()).as_ref(), Ok(good));
    }
    for bad in ["AAAA", "A", &sha512[..43]] {
        let given = plain.clone().with_kid(KidType::HashedKey, bad).unwrap();
        assert_eq!(given.checked_kid(provider()), Err(Error::KidMismatch));
    }
    let named = plain.clone().with_kid(KidType::String, "bXkga2V5").unwrap();
    let named = named.with_device("전화 & \"1\"\r\n").unwrap();
    assert_eq!(round_trip(&named), named);
    assert_eq!(named.checked_kid(provider()).unwrap(), "bXkga2V5");

    let ed25519 = provider().signature(SignatureAlgorithm::Ed25519).unwrap();
    let ed25519 = ed25519
        .verifying_key(PublicKeyFormat::SpkiDer, &b64(TEST_KEY_ED25519_PUBLIC))
        .unwrap();
    let result = Registration::new(&*ed25519);
    assert_eq!(result, Err(Error::UnsupportedAlgorithm));
    for bad in ["", "a.b", "a b"] {
        let result = plain.clone().with_kid(KidType::String, bad);
        assert_eq!(result, Err(Error::Malformed));
    }
    let long = "a".repeat(MAX_FIELD_LEN + 1);
    let result = plain.clone().with_kid(KidType::Uri, &long);
    assert_eq!(result, Err(Error::TooLong));
    assert_eq!(plain.with_device(long), Err(Error::TooLong));
}

#[test]
fn forms() {
    let pem = "-----BEGIN PUBLIC KEY-----\r\nAAEC\r\n-----END PUBLIC KEY-----";
    let parse = |fields: &[(&str, &str)]| {
        let form = urlencoded::serialize(fields);
        Registration::parse(form.as_bytes())
    };
    let read = parse(&[("other", "1"), ("pub", pem), ("other", "2")]).unwrap();
    assert_eq!(read.public_key(), [0, 1, 2]);
    assert!(matches!(
        read.key(provider(), Algorithm::RsaSha256),
        Err(Error::Crypto(_))
    ));
    for bad in [
        &[("kid", "a")][..],
        &[("pub", "")],
        &[("pub", "AAEC")],
        &[("pub", "-----BEGIN PUBLIC KEY----------END PUBLIC KEY-----")],
        &[("pub", "-----BEGIN PUBLIC KEY-----A-----END PUBLIC KEY-----")],
        &[("pub", pem), ("pub", pem)],
        &[("pub", pem), ("kid", "a"), ("kid", "a")],
        &[("pub", pem), ("kid", "a.b")],
        &[("pub", pem), ("kidtype", "3"), ("kid", "a")],
        &[("pub", pem), ("kidtype", "256"), ("kid", "a")],
        &[("pub", pem), ("kidtype", "+1"), ("kid", "a")],
        &[("pub", pem), ("kidtype", ""), ("kid", "a")],
        // Only a hash follows from the key.
        &[("pub", pem), ("kidtype", "1")],
        &[("pub", pem), ("didtype", "1"), ("did", "a")],
    ] {
        assert_eq!(parse(bad), Err(Error::Malformed), "{bad:?}");
    }
    let long = "a".repeat(MAX_REGISTRATION_LEN);
    assert_eq!(parse(&[("pub", &long)]), Err(Error::TooLong));
}

#[test]
fn responses() {
    let of = |status, values: &[&'static str]| {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(HOBAREG, HeaderValue::from_static(value));
        }
        Hobareg::of_response(status, &headers)
    };
    let (ok, no) = (StatusCode::CREATED, StatusCode::FORBIDDEN);
    assert_eq!(of(ok, &["RegOK"]), Some(Hobareg::RegOk));
    assert_eq!(of(ok, &["reginwork"]), Some(Hobareg::RegInWork));
    assert_eq!(of(ok, &["regok", "regok"]), Some(Hobareg::RegInWork));
    assert_eq!(of(ok, &["other"]), Some(Hobareg::RegInWork));
    assert_eq!(of(ok, &[]), None);
    assert_eq!(of(no, &["regok"]), None);
}

#[test]
fn challenge_keys() {
    let key = ChallengeKey::new(provider(), &[1; 32]).unwrap();
    for (max_age, realm) in [(0, None), (9, Some(&b"r"[..])), (9, Some(&b""[..]))] {
        let issued = key.issue(100, max_age, realm).unwrap();
        let challenge = String::from(issued.challenge().challenge());
        let restore = |now| key.restore(&challenge, now, max_age, realm);
        assert_eq!(restore(100).as_ref(), Ok(&issued));
        assert_eq!(restore(100).unwrap().issued_at(), 100);
        // Too old is for `verify` to say; from the future, for the key.
        assert_eq!(restore(u64::MAX).as_ref(), Ok(&issued));
        assert_eq!(restore(95).as_ref(), Ok(&issued));
        assert_eq!(restore(94), Err(Error::ChallengeMismatch));
        // Of another purpose, server or time.
        let refused = Err(Error::ChallengeMismatch);
        assert_eq!(key.restore(&challenge, 100, max_age + 1, realm), refused);
        assert_eq!(key.restore(&challenge, 100, max_age, Some(b"s")), refused);
        let other = ChallengeKey::new(provider(), &[2; 32]).unwrap();
        assert_eq!(other.restore(&challenge, 100, max_age, realm), refused);
        for at in 0..challenge.len() {
            let mut changed = challenge.clone().into_bytes();
            changed[at] = if changed[at] == b'A' { b'B' } else { b'A' };
            let changed = String::from_utf8(changed).unwrap();
            assert_eq!(key.restore(&changed, 100, max_age, realm), refused);
        }
        for cut in [0, 10, 31, 32, 74] {
            assert_eq!(key.restore(&challenge[..cut], 100, max_age, realm), refused);
        }
    }
    let (one, two) = (key.issue(1, 0, None), key.issue(1, 0, None));
    assert_ne!(one.unwrap(), two.unwrap());
    let short = ChallengeKey::new(provider(), &[1; 31]).unwrap_err();
    assert_eq!(short, Error::WeakSecret);
    assert_eq!(format!("{key:?}"), "ChallengeKey(<redacted>)");
}
