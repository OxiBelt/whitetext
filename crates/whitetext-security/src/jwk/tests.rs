//! Tests of JSON Web Keys, on the examples of RFC 7638, RFC 8037 and RFC
//! 9421.

use alloc::format;

use super::*;

/// The key of RFC 7638 §3.1.
const RSA: &str = concat!(
    r#"{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cb"#,
    "bfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5",
    "JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqz",
    "s8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6",
    "WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
    r#"","e":"AQAB","alg":"RS256","kid":"2011-04-29"}"#,
);

/// `test-key-ecc-p256` of RFC 9421 Appendix B.1.3.
const EC: &str = concat!(
    r#"{"kty":"EC","crv":"P-256","x":"qIVYZVLCrPZHGHjP17CTW0_-D9Lfw0EkjqF7xB4FivA","#,
    r#""y":"Mc4nN9LTDOBhfoUeg8Ye9WedFRhnZXZJA12Qp0zZ6F0"}"#,
);

/// `test-key-ed25519` of RFC 9421 Appendix B.1.4.
const ED25519: &str =
    r#"{"kty":"OKP","crv":"Ed25519","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}"#;

fn parse(text: &str) -> Result<Jwk, JwkError> {
    Jwk::parse(text.as_bytes())
}

/// `ED25519` with more members.
fn with(members: &str) -> Result<Jwk, JwkError> {
    parse(&ED25519.replace('}', &format!(",{members}}}")))
}

#[test]
fn members() {
    let key = with(r#""kid":"a","alg":"EdDSA","nbf":10,"exp":20,"x5t":"?","use":"sig""#).unwrap();
    assert_eq!(key.kid(), Some("a"));
    assert_eq!(key.alg(), Some("EdDSA"));
    assert_eq!((key.not_before(), key.expires()), (Some(10), Some(20)));
    let valid = [9, 10, 19, 20].map(|now| key.is_valid_at(now));
    assert_eq!(valid, [false, true, true, false]);
    assert_eq!(Jwk::from_value(&key.to_value()).unwrap(), key);
    assert!(parse(ED25519).unwrap().is_valid_at(i64::MIN));
    assert!(with(r#""key_ops":["verify"]"#).is_ok());
}

/// Times can have a fraction (RFC 7519 §2).
#[test]
fn parts_of_seconds() {
    let key = with(r#""nbf":10.5,"exp":2.05e1"#).unwrap();
    assert_eq!((key.not_before(), key.expires()), (Some(11), Some(21)));
    let key = with(r#""nbf":-0.5,"exp":1e300"#).unwrap();
    assert_eq!((key.not_before(), key.expires()), (Some(0), Some(i64::MAX)));
}

#[test]
fn keys_for_something_else() {
    for members in [r#""use":"enc""#, r#""key_ops":["sign"]"#, r#""key_ops":[]"#] {
        assert_eq!(with(members), Err(JwkError::Unsupported), "{members}");
    }
    for text in [
        r#"{"kty":"OKP","crv":"X25519","x":"AA"}"#,
        r#"{"kty":"EC","crv":"P-521","x":"AA","y":"AA"}"#,
        r#"{"kty":"AKP"}"#,
    ] {
        assert_eq!(parse(text), Err(JwkError::Unsupported), "{text}");
    }
}

#[test]
fn private_keys() {
    assert_eq!(with(r#""d":"AA""#), Err(JwkError::PrivateKey));
    let shared = parse(r#"{"kty":"oct","k":"AA"}"#);
    assert_eq!(shared, Err(JwkError::PrivateKey));
}

#[test]
fn malformed_keys() {
    for (text, name) in [
        ("[]", "kty"),
        ("{}", "kty"),
        (r#"{"kty":1}"#, "kty"),
        (r#"{"kty":"OKP"}"#, "crv"),
        (r#"{"kty":"OKP","crv":"Ed25519"}"#, "x"),
        (r#"{"kty":"OKP","crv":"Ed25519","x":"AAAA"}"#, "x"),
        (r#"{"kty":"RSA","n":"AQAB","e":""}"#, "e"),
        // A leading zero, which would give the key a second thumbprint.
        (r#"{"kty":"RSA","n":"AQAB","e":"AAEAAQ"}"#, "e"),
        (r#"{"kty":"RSA","n":"AQAB","e":"AQAB="}"#, "e"),
        (r#"{"kty":"RSA","n":"AQ+/","e":"AQAB"}"#, "n"),
    ] {
        assert_eq!(parse(text), Err(JwkError::Member(name)), "{text}");
    }
    let short = EC.replace("qIVYZVLCrPZHGHjP17CTW0_-D9Lfw0EkjqF7xB4FivA", "qIVY");
    assert_eq!(parse(&short), Err(JwkError::Member("x")));
    let long = RSA.replace(r#""n":""#, &format!(r#""n":"{}"#, "A".repeat(4096)));
    assert_eq!(parse(&long), Err(JwkError::Member("n")));
    for (member, name) in [
        (r#""kid":1"#, "kid"),
        (r#""exp":"1""#, "exp"),
        (r#""nbf":"1""#, "nbf"),
        (r#""use":[]"#, "use"),
        (r#""key_ops":"verify""#, "key_ops"),
    ] {
        assert_eq!(with(member), Err(JwkError::Member(name)), "{member}");
    }
    assert!(matches!(parse("{"), Err(JwkError::Json(_))));
}

#[test]
fn algorithms() {
    use SignatureAlgorithm as A;
    let rsa = parse(RSA).unwrap();
    assert_eq!(rsa.algorithms(), [A::RsaPkcs1v15Sha256]);
    let any = parse(&RSA.replace(r#""alg":"RS256","#, "")).unwrap();
    assert_eq!(any.algorithms().len(), 4);
    assert!(!any.algorithms().contains(&A::RsaPkcs1v15Sha1));
    let pss = any.with_algorithm(A::RsaPssSha512);
    assert_eq!(pss.alg(), Some("PS512"));
    assert_eq!(pss.algorithms(), [A::RsaPssSha512]);
    assert_eq!(pss.with_algorithm(A::RsaPkcs1v15Sha1).alg(), Some("PS512"));
    for (alg, count) in [("EdDSA", 1), ("Ed25519", 1), ("ES256", 0), ("", 0)] {
        let key = with(&format!(r#""alg":"{alg}""#)).unwrap();
        assert_eq!(key.algorithms().len(), count, "{alg}");
    }
}

#[test]
fn sets() {
    let text = format!(r#"{{"keys":[{RSA},{{"kty":"AKP"}},3,{ED25519}],"more":1}}"#);
    let set = JwkSet::parse(text.as_bytes(), 4).unwrap();
    assert_eq!(set.keys(), [parse(RSA).unwrap(), parse(ED25519).unwrap()]);
    let again = JwkSet::parse(set.to_value().to_json().as_bytes(), 2);
    assert_eq!(again.unwrap(), set);
    assert_eq!(
        JwkSet::parse(text.as_bytes(), 3),
        Err(SetError::TooManyKeys)
    );
    for text in ["[]", "{}", r#"{"keys":{}}"#] {
        assert_eq!(JwkSet::parse(text.as_bytes(), 9), Err(SetError::Shape));
    }
    assert!(matches!(JwkSet::parse(b"", 9), Err(SetError::Json(_))));
}

#[test]
fn rsa_der() {
    for (n, e) in [
        (&[0x7f][..], &[3][..]),
        (&[0x80], &[1, 0, 1]),
        (&[0xff; 126], &[0x80]),
        (&[1; 256], &[1, 0, 1]),
        (&[0xc5; 1024], &[0xff; 8]),
    ] {
        let der = der::write_rsa(n, e);
        assert_eq!(der::read_rsa(&der), Some((n, e)));
        for end in 0..der.len() {
            assert_eq!(der::read_rsa(&der[..end]), None);
        }
        assert_eq!(der::read_rsa(&[&der[..], &[0]].concat()), None);
    }
    for der in [
        &[0x30, 6, 2, 1, 0x80, 2, 1, 3][..],
        &[0x30, 6, 2, 1, 0, 2, 1, 3],
        &[0x30, 5, 2, 0, 2, 1, 3],
        &[0x30, 7, 2, 2, 0, 5, 2, 1, 3],
        &[0x31, 6, 2, 1, 5, 2, 1, 3],
        &[0x30, 0x80, 2, 1, 5, 2, 1, 3, 0, 0],
    ] {
        assert_eq!(der::read_rsa(der), None, "{der:x?}");
    }
}

#[cfg(feature = "rustcrypto")]
mod provider {
    use alloc::string::String;

    use super::*;
    use crate::crypto::PrivateKeyFormat;
    use crate::crypto::rustcrypto::provider;
    use crate::test_keys::{self, b64};

    fn thumbprint(key: &Jwk) -> String {
        key.thumbprint(provider()).unwrap()
    }

    #[test]
    fn thumbprints() {
        let rsa = parse(RSA).unwrap();
        assert_eq!(
            thumbprint(&rsa),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
        let ed25519 = parse(ED25519).unwrap();
        assert_eq!(
            thumbprint(&ed25519),
            "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"
        );
        // Nothing but the key counts.
        let named = ed25519.with_kid("x").with_validity(Some(1), Some(2));
        assert_eq!(
            thumbprint(&named),
            "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"
        );
    }

    #[test]
    fn keys_of_the_provider() {
        use SignatureAlgorithm as A;
        for (algorithm, public, text) in [
            (
                A::Ed25519,
                test_keys::TEST_KEY_ED25519_PUBLIC,
                Some(ED25519),
            ),
            (
                A::EcdsaP256Sha256,
                test_keys::TEST_KEY_ECC_P256_PUBLIC,
                Some(EC),
            ),
            (A::RsaPssSha512, test_keys::TEST_KEY_RSA_PSS_PUBLIC, None),
            (
                A::RsaPkcs1v15Sha256,
                test_keys::TEST_KEY_RSA_PSS_PUBLIC,
                None,
            ),
        ] {
            let der = b64(public);
            let scheme = provider().signature(algorithm).unwrap();
            let key = scheme.verifying_key(PublicKeyFormat::SpkiDer, &der);
            let jwk = Jwk::from_key(&*key.unwrap()).unwrap();
            if let Some(text) = text {
                assert_eq!(jwk, parse(text).unwrap());
            }
            let back = jwk.verifying_key(provider(), algorithm).unwrap();
            assert_eq!(back.algorithm(), algorithm);
            assert_eq!(back.to_bytes(PublicKeyFormat::SpkiDer).unwrap(), der);
        }
        let rsa = b64(test_keys::TEST_KEY_RSA_PSS_PUBLIC);
        let scheme = provider().signature(A::RsaPssSha512).unwrap();
        let rsa = scheme.verifying_key(PublicKeyFormat::SpkiDer, &rsa);
        assert_eq!(
            thumbprint(&Jwk::from_key(&*rsa.unwrap()).unwrap()),
            "oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA"
        );
    }

    #[test]
    fn a_curve_of_384_bits() {
        // Any scalar below the order makes a key.
        let mut der = alloc::vec![0x30, 0x3e, 2, 1, 1, 4, 0x30];
        der.extend([7; 48]);
        der.extend([0xa0, 7, 6, 5, 0x2b, 0x81, 4, 0, 0x22]);
        let scheme = provider().signature(SignatureAlgorithm::EcdsaP384Sha384);
        let key = scheme
            .unwrap()
            .signing_key(PrivateKeyFormat::Sec1Der, &der)
            .unwrap();
        let jwk = Jwk::from_key(&*key.verifying_key()).unwrap();
        let jwk = Jwk::from_value(&jwk.to_value()).unwrap();
        let public = jwk.verifying_key(provider(), SignatureAlgorithm::EcdsaP384Sha384);
        let signature = key.sign(b"message").unwrap();
        public.unwrap().verify(b"message", &signature).unwrap();
    }

    #[test]
    fn refused_by_the_provider() {
        let ed25519 = parse(ED25519).unwrap();
        for (key, algorithm, error) in [
            (
                &ed25519,
                SignatureAlgorithm::EcdsaP256Sha256,
                CryptoError::Unsupported,
            ),
            // Not on the curve.
            (
                &parse(&EC.replace("Mc4n", "Mc4o")).unwrap(),
                SignatureAlgorithm::EcdsaP256Sha256,
                CryptoError::InvalidKey,
            ),
            (
                &parse(r#"{"kty":"RSA","n":"AQAB","e":"AQAB"}"#).unwrap(),
                SignatureAlgorithm::RsaPssSha512,
                CryptoError::InvalidKey,
            ),
        ] {
            let refused = key.verifying_key(provider(), algorithm).unwrap_err();
            assert_eq!(refused, error);
        }
    }
}
