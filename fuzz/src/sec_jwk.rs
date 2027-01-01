//! `sec_jwk`: public keys as JSON Web Keys, `whitetext_security::jwk` (RFC
//! 7517, RFC 7638).
//!
//! The input is a JSON text: a key, a set, or something else. A key that
//! parses has no private member and writes a value that parses equal; its
//! thumbprint is the hash of the required members alone, written here by
//! hand; and a key that the provider takes for an algorithm gives the same
//! thumbprint when it is made a JSON Web Key again. A set has the keys of
//! its members that parse alone, in order, within its limit.

use whitetext_core::encoding::BASE64URL_NOPAD;
use whitetext_core::json::Value;
use whitetext_security::crypto::HashAlgorithm;
use whitetext_security::crypto::rustcrypto::provider;
use whitetext_security::jwk::{Jwk, JwkError, JwkSet, SetError};

/// The members whose values make the thumbprint, by key type, in the order
/// of RFC 7638 §3.2.
const REQUIRED: [(&str, &[&str]); 3] = [
    ("OKP", &["crv", "kty", "x"]),
    ("EC", &["crv", "kty", "x", "y"]),
    ("RSA", &["e", "kty", "n"]),
];

/// The `sec_jwk` fuzz target.
pub fn sec_jwk(data: &[u8]) {
    let value = Value::parse(data);
    let key = Jwk::parse(data);
    match &value {
        Ok(value) => {
            assert_eq!(key, Jwk::from_value(value));
            if let Ok(key) = &key {
                check_key(value, key);
            }
        }
        Err(e) => assert_eq!(key, Err(JwkError::Json(*e))),
    }
    check_set(data, value.ok().as_ref());
}

fn check_key(value: &Value, key: &Jwk) {
    let object = value.as_object().unwrap();
    assert!(!object.contains_key("d") && !object.contains_key("k"));
    let member = |name: &str| object.get(name).and_then(Value::as_str).unwrap();

    let written = key.to_value();
    assert_eq!(Jwk::from_value(&written).as_ref(), Ok(key));
    assert_eq!(Jwk::parse(written.to_json().as_bytes()).as_ref(), Ok(key));

    // The values have no character that JSON escapes.
    let kty = member("kty");
    let (_, required) = REQUIRED.iter().find(|(name, _)| *name == kty).unwrap();
    let members = required
        .iter()
        .map(|name| format!("\"{name}\":\"{}\"", member(name)));
    let json = format!("{{{}}}", members.collect::<Vec<_>>().join(","));
    let sha256 = provider().hash(HashAlgorithm::Sha256).unwrap();
    let thumbprint = BASE64URL_NOPAD.encode(sha256.hash(json.as_bytes()).as_bytes());
    assert_eq!(key.thumbprint(provider()).unwrap(), thumbprint);

    if let (Some(from), Some(to)) = (key.not_before(), key.expires()) {
        assert_eq!(key.is_valid_at(from), from < to);
        assert!(!key.is_valid_at(to));
    }
    for algorithm in key.algorithms() {
        if let Ok(verifying) = key.verifying_key(provider(), *algorithm) {
            let again = Jwk::from_key(&*verifying).unwrap();
            assert_eq!(again.thumbprint(provider()).unwrap(), thumbprint);
        }
    }
}

fn check_set(data: &[u8], value: Option<&Value>) {
    const MAX: usize = 4;
    let keys = value
        .and_then(Value::as_object)
        .and_then(|set| set.get("keys"))
        .and_then(Value::as_array);
    match (JwkSet::parse(data, MAX), keys) {
        (Ok(set), Some(keys)) => {
            assert!(keys.len() <= MAX);
            let good = keys.iter().filter_map(|key| Jwk::from_value(key).ok());
            assert!(good.eq(set.keys().iter().cloned()));
            let written = set.to_value().to_json();
            assert_eq!(JwkSet::parse(written.as_bytes(), MAX), Ok(set));
        }
        (Err(SetError::TooManyKeys), Some(keys)) => assert!(keys.len() > MAX),
        (Err(SetError::Shape), None) => assert!(value.is_some()),
        (Err(SetError::Json(_)), None) => assert!(value.is_none()),
        (result, _) => panic!("{result:?}"),
    }
}

/// The keys of RFC 8037 Appendix A, RFC 7517 Appendix A.1 (with P-256) and
/// RFC 7638 §3.1.
pub(crate) const KEYS: [&str; 3] = [
    r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
    r#"{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","use":"sig","kid":"1","nbf":1,"exp":2}"#,
    r#"{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"PS512","key_ops":["verify"]}"#,
];

pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = KEYS.iter().map(|key| key.as_bytes().to_vec()).collect();
    seeds.push(format!(r#"{{"keys":[{}]}}"#, KEYS.join(",")).into_bytes());
    seeds.push(br#"{"keys":[{"kty":"oct","k":"AA"},{"kty":"EC","crv":"P-384"},1]}"#.to_vec());
    seeds
}
