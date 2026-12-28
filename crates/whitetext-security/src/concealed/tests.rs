#![cfg(feature = "rustcrypto")]

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use alloc::{format, vec};

use whitetext_core::auth::Credentials;
use whitetext_core::encoding::BASE64URL_NOPAD;
use whitetext_core::header::{HeaderName, HeaderValue};
use whitetext_core::{HeaderMap, Method, RequestHead};

use super::*;
use crate::crypto::rustcrypto::provider;
use crate::crypto::{HashAlgorithm, PrivateKeyFormat, PublicKeyFormat, SigningKey};
use crate::test_keys::*;

/// The example of RFC 9729 §5.
const EXAMPLE: &str = concat!(
    "Concealed k=YmFzZW1lbnQ, ",
    "a=VGhpcyBpcyBh-HB1YmxpYyBrZXkgaW4gdXNl_GhlcmU, ",
    "s=2055, ",
    "v=dmVyaWZpY2F0aW9u_zE2Qg, ",
    "p=QzpcV2luZG93c_xTeXN0ZW0zMlxkcml2ZXJz-ENyb3dkU",
    "3RyaWtlXEMtMDAwMDAwMDAyOTEtMD-wMC0w_DAwLnN5cw",
);

fn target(uri: &str) -> Target {
    Target::of(&RequestHead::from_uri(Method::GET, uri.parse().unwrap())).unwrap()
}

/// The exporter of the connection `secret`.
fn export(secret: u8, context: &[u8]) -> Export {
    let input = [&[secret], context].concat();
    let hash = provider().hash(HashAlgorithm::Sha384).unwrap();
    Export::new(hash.hash(&input).as_bytes().try_into().unwrap())
}

fn signing_key(algorithm: Algorithm) -> Box<dyn SigningKey> {
    let (format, key) = match algorithm {
        Algorithm::EcdsaP256Sha256 => (PrivateKeyFormat::Sec1Der, b64(TEST_KEY_ECC_P256_PRIVATE)),
        Algorithm::EcdsaP384Sha384 => {
            // An `ECPrivateKey` without a public key.
            let mut key = vec![0x30, 0x35, 0x02, 0x01, 0x01, 0x04, 0x30];
            key.extend_from_slice(&[7; 48]);
            (PrivateKeyFormat::Sec1Der, key)
        }
        Algorithm::Ed25519 => (PrivateKeyFormat::Pkcs8Der, b64(TEST_KEY_ED25519_PRIVATE)),
        _ => (
            PrivateKeyFormat::Pkcs1Der,
            b64(TEST_KEY_RSA_PSS_PRIVATE)[24..].to_vec(),
        ),
    };
    provider()
        .signature(algorithm.signature_algorithm())
        .unwrap()
        .signing_key(format, &key)
        .unwrap()
}

fn client_key(algorithm: Algorithm) -> ClientKey {
    ClientKey::new("basement", algorithm, signing_key(algorithm)).unwrap()
}

fn parse(credentials: &str) -> Result<Proof, Error> {
    Proof::from_credentials(&Credentials::parse(credentials.as_bytes()).unwrap())
}

const ALGORITHMS: [Algorithm; 9] = [
    Algorithm::EcdsaP256Sha256,
    Algorithm::EcdsaP384Sha384,
    Algorithm::RsaPssRsaeSha256,
    Algorithm::RsaPssRsaeSha384,
    Algorithm::RsaPssRsaeSha512,
    Algorithm::Ed25519,
    Algorithm::RsaPssPssSha256,
    Algorithm::RsaPssPssSha384,
    Algorithm::RsaPssPssSha512,
];

#[test]
fn rfc_example_header() {
    let proof = parse(EXAMPLE).unwrap();
    assert_eq!(proof.key_id(), b"basement");
    assert_eq!(proof.signature_scheme(), Algorithm::Ed25519.code());
    assert_eq!(proof.realm(), b"");
    assert_eq!(&proof.public_key, b"This is a\xf8public key in use\xfchere");
    assert_eq!(&proof.verification, b"verification\xff16B");
    assert!(proof.signature.ends_with(b".sys"));
    assert_eq!(
        format!("{proof:?}"),
        "Proof { key_id_len: 8, signature_scheme: 2055, .. }"
    );
}

#[test]
fn rfc_example_signed_content() {
    // Figure 3: the signature input is 32 octets 01.
    let content = Export::new([1; EXPORT_LEN]).signed_content();
    assert_eq!(content[..64], [0x20; 64]);
    assert_eq!(content[64..93], *b"HTTP Concealed Authentication");
    assert_eq!(content[93], 0);
    assert_eq!(content[94..], [1; 32]);
}

#[test]
fn rfc_example_export_header() {
    let mut headers = HeaderMap::new();
    let value = ":VGhpc+BleGFtcGxlIFRMU/BleHBvcnRlc+BvdXRwdXQ/aXMgNDggYnl0ZXMgI/+h:";
    headers.append(CONCEALED_AUTH_EXPORT, HeaderValue::from_static(value));
    let export = Export::from_headers(&headers).unwrap().unwrap();
    assert_eq!(export.as_bytes()[..5], *b"This\xe0");
    assert_eq!(export.to_header_value().as_bytes(), value.as_bytes());
    assert!(export.to_header_value().is_sensitive());
    assert_eq!(format!("{export:?}"), "Export(<redacted>)");
}

#[test]
fn context_layout() {
    let key = client_key(Algorithm::Ed25519);
    let public = b64(TEST_KEY_ED25519_PUBLIC)[12..].to_vec();
    let expected = [
        &[0x08, 0x07, 8][..],
        b"basement",
        &[32],
        &public,
        &[5],
        b"https",
        &[11],
        b"example.com",
        &[0x01, 0xbb],
        &[4],
        b"wing",
    ]
    .concat();
    let target = target("https://example.com/x?y");
    assert_eq!(key.context(&target, Some(b"wing")), expected);
    let mut empty = expected[..expected.len() - 5].to_vec();
    empty.push(0);
    assert_eq!(key.context(&target, None), empty);
}

#[test]
fn context_lengths_are_the_shortest_integers() {
    for (len, prefix) in [
        (0usize, &[0x00][..]),
        (63, &[0x3f]),
        (64, &[0x40, 0x40]),
        (16383, &[0x7f, 0xff]),
        (16384, &[0x80, 0x00, 0x40, 0x00]),
    ] {
        let mut out = Vec::new();
        push(&mut out, &vec![1; len]);
        assert_eq!(out.len(), prefix.len() + len);
        assert_eq!(&out[..prefix.len()], prefix);
    }
}

#[test]
fn targets() {
    let of = |uri: &str| {
        let Target { scheme, host, port } = target(uri);
        format!("{} {} {port}", scheme.as_str(), host.escape_ascii())
    };
    assert_eq!(of("https://example.com/"), "https example.com 443");
    assert_eq!(of("https://example.com:8443/"), "https example.com 8443");
    assert_eq!(of("https://[2001:db8::1]:1/"), "https [2001:db8::1] 1");
    // The host is not normalized.
    assert_eq!(of("https://Example.COM/"), "https Example.COM 443");

    let mut head = RequestHead::new(Method::GET, "/".parse().unwrap());
    assert_eq!(Target::of(&head), None);
    head.authority = Some("example.com".parse().unwrap());
    assert_eq!(Target::of(&head), None);
    head.scheme = Some("other".parse().unwrap());
    assert_eq!(Target::of(&head), None, "no default port");

    let mut connect =
        RequestHead::from_uri(Method::CONNECT, "https://example.com/".parse().unwrap());
    assert_eq!(Target::of(&connect), None);
    connect.protocol = Some("websocket".parse().unwrap());
    assert_eq!(Target::of(&connect), Some(target("https://example.com/")));
}

#[test]
fn every_algorithm_round_trips() {
    let target = target("https://example.com/");
    for algorithm in ALGORITHMS {
        assert_eq!(Algorithm::from_code(algorithm.code()), Some(algorithm));
        let key = client_key(algorithm);
        assert_eq!(key.key_id(), b"basement");
        let exported = export(1, &key.context(&target, None));
        let credentials = key.credentials(&exported, None).unwrap();
        let value = credentials.to_header_value();
        assert!(value.is_sensitive());

        let proof = parse(core::str::from_utf8(value.as_bytes()).unwrap()).unwrap();
        assert_eq!(proof.context(&target), key.context(&target, None));
        let exported = export(1, &proof.context(&target));
        let public = key.public_key().unwrap();
        let public = PublicKey::new(provider(), algorithm, public.as_bytes()).unwrap();
        assert_eq!(public.algorithm(), algorithm);
        assert_eq!(proof.verify(&public, &exported), Ok(()), "{algorithm:?}");
    }
    assert_eq!(Algorithm::from_code(0x0401), None);
}

#[test]
fn a_proof_is_for_one_connection_target_and_realm() {
    let key = client_key(Algorithm::Ed25519);
    let public = key.public_key().unwrap();
    let here = target("https://example.com/");
    let exported = export(1, &key.context(&here, Some(b"wing")));
    let credentials = key.credentials(&exported, Some(b"wing")).unwrap();
    assert_eq!(credentials.realm(), Some(&b"wing"[..]));
    let proof = Proof::from_credentials(&credentials).unwrap();
    let verify = |proof: &Proof, connection, target: &Target| {
        proof.verify(&public, &export(connection, &proof.context(target)))
    };
    assert_eq!(verify(&proof, 1, &here), Ok(()));
    assert_eq!(verify(&proof, 2, &here), Err(Error::ExportMismatch));
    for other in [
        "https://example.org/",
        "https://example.com:444/",
        "http://example.com:443/",
    ] {
        let other = target(other);
        assert_eq!(verify(&proof, 1, &other), Err(Error::ExportMismatch));
    }
    let mut other = proof.clone();
    other.realm = b"cellar".to_vec();
    assert_eq!(verify(&other, 1, &here), Err(Error::ExportMismatch));
}

#[test]
fn a_proof_is_for_one_key() {
    let here = target("https://example.com/");
    let key = client_key(Algorithm::RsaPssRsaeSha256);
    let exported = export(1, &key.context(&here, None));
    let proof = Proof::from_credentials(&key.credentials(&exported, None).unwrap()).unwrap();
    // The same key for another algorithm, and another key.
    for other in [Algorithm::RsaPssPssSha256, Algorithm::Ed25519] {
        let other = client_key(other).public_key().unwrap();
        assert_eq!(proof.verify(&other, &exported), Err(Error::KeyMismatch));
    }
    let public = key.public_key().unwrap();
    let mut forged = proof.clone();
    forged.signature[0] ^= 1;
    assert_eq!(forged.verify(&public, &exported), Err(Error::BadSignature));
    // A signature of the other octets of the export.
    let mut swapped = *exported.as_bytes();
    swapped[0] ^= 1;
    let swapped = Export::new(swapped);
    assert_eq!(proof.verify(&public, &swapped), Err(Error::BadSignature));
}

#[test]
fn malformed_credentials() {
    let refused = |value: &str, error| assert_eq!(parse(value), Err(error), "{value}");
    refused("Basic dGVzdA==", Error::NotConcealed);
    refused("Concealed", Error::Malformed);
    refused("Concealed YmFzZW1lbnQ", Error::Malformed);
    // Each parameter is required, and never quoted.
    for name in ["k", "a", "s", "v", "p"] {
        let without: Vec<&str> = EXAMPLE["Concealed ".len()..]
            .split(", ")
            .filter(|param| !param.starts_with(name))
            .collect();
        refused(
            &format!("Concealed {}", without.join(", ")),
            Error::Malformed,
        );
        let quoted: Vec<String> = EXAMPLE["Concealed ".len()..]
            .split(", ")
            .map(|param| match param.split_once('=') {
                Some((n, value)) if n == name => format!("{n}=\"{value}\""),
                _ => String::from(param),
            })
            .collect();
        refused(
            &format!("Concealed {}", quoted.join(", ")),
            Error::Malformed,
        );
    }
    for s in ["02055", "65536", "-1", "+1", "0x807", "2055.0", "00"] {
        let value = EXAMPLE.replace("s=2055", &format!("s={s}"));
        refused(&value, Error::Malformed);
    }
    for (s, code) in [("0", 0), ("7", 7), ("65535", 65535)] {
        let value = EXAMPLE.replace("s=2055", &format!("s={s}"));
        assert_eq!(parse(&value).unwrap().signature_scheme(), code);
    }
    // Not base64url, and bits that are left over.
    refused(&EXAMPLE.replace("k=YmFz", "k=Ym+z"), Error::Malformed);
    refused(
        &EXAMPLE.replace("k=YmFzZW1lbnQ", "k=YmFzZW1lbnR"),
        Error::Malformed,
    );
    // Verifications of 15 and 17 octets.
    let v = |octets: &[u8]| {
        let v = BASE64URL_NOPAD.encode(octets);
        EXAMPLE.replace("dmVyaWZpY2F0aW9u_zE2Qg", &v)
    };
    refused(&v(&[1; 15]), Error::Malformed);
    refused(&v(&[1; 17]), Error::TooLong);
    let long = BASE64URL_NOPAD.encode(&[1; MAX_FIELD_LEN + 1]);
    refused(&EXAMPLE.replace("YmFzZW1lbnQ", &long), Error::TooLong);
    refused(&format!("{EXAMPLE}, realm=\"{long}\""), Error::TooLong);
    // Other parameters are ignored, names are in any case.
    let more = format!("{EXAMPLE}, x=\"y\"").replace("k=", "K=");
    assert_eq!(parse(&more), parse(EXAMPLE));
}

#[test]
fn public_keys_have_one_encoding() {
    let new = |algorithm, key: &[u8]| PublicKey::new(provider(), algorithm, key).err();
    let point = &b64(TEST_KEY_ECC_P256_PUBLIC)[26..];
    assert_eq!(new(Algorithm::EcdsaP256Sha256, point), None);
    let mut compressed = vec![3];
    compressed.extend_from_slice(&point[1..33]);
    assert_eq!(
        new(Algorithm::EcdsaP256Sha256, &compressed),
        Some(Error::InvalidKey)
    );
    assert_eq!(
        new(Algorithm::EcdsaP384Sha384, point),
        Some(Error::InvalidKey)
    );
    let rsa = &b64(TEST_KEY_RSA_PSS_PUBLIC)[24..];
    assert_eq!(new(Algorithm::RsaPssRsaeSha256, rsa), None);
    // 82010a, the length of the SEQUENCE, in more octets than needed.
    let ber = [&[0x30, 0x83, 0x00][..], &rsa[2..]].concat();
    assert_eq!(
        new(Algorithm::RsaPssRsaeSha256, &ber),
        Some(Error::InvalidKey)
    );
    assert_eq!(
        new(Algorithm::RsaPssRsaeSha256, &b64(TEST_KEY_RSA_PSS_PUBLIC)),
        Some(Error::InvalidKey),
        "an SPKI"
    );
    assert_eq!(
        new(Algorithm::Ed25519, &[0; MAX_PUBLIC_KEY_LEN + 1]),
        Some(Error::TooLong)
    );

    // From an SPKI, by the provider.
    let scheme = provider()
        .signature(Algorithm::Ed25519.signature_algorithm())
        .unwrap();
    let load = || {
        scheme
            .verifying_key(PublicKeyFormat::SpkiDer, &b64(TEST_KEY_ED25519_PUBLIC))
            .unwrap()
    };
    let key = PublicKey::from_key(Algorithm::Ed25519, load()).unwrap();
    assert_eq!(key.as_bytes(), &b64(TEST_KEY_ED25519_PUBLIC)[12..]);
    assert_eq!(
        PublicKey::from_key(Algorithm::EcdsaP256Sha256, load()).err(),
        Some(Error::InvalidKey)
    );
}

#[test]
fn client_keys() {
    let new = |id: &[u8], algorithm| ClientKey::new(id, algorithm, signing_key(Algorithm::Ed25519));
    assert_eq!(new(b"", Algorithm::Ed25519).err(), Some(Error::Malformed));
    assert_eq!(
        new(&[1; MAX_FIELD_LEN + 1], Algorithm::Ed25519).err(),
        Some(Error::TooLong)
    );
    assert_eq!(
        new(b"k", Algorithm::EcdsaP256Sha256).err(),
        Some(Error::InvalidKey)
    );
    let key = new(b"k", Algorithm::Ed25519).unwrap();
    let export = Export::new([1; EXPORT_LEN]);
    assert_eq!(
        key.credentials(&export, Some(b"a\nb")).err(),
        Some(Error::Malformed)
    );
    // An empty realm is none.
    let credentials = key.credentials(&export, Some(b"")).unwrap();
    assert_eq!(credentials.realm(), None);
    assert_eq!(format!("{key:?}"), "ClientKey { algorithm: Ed25519, .. }");
}

#[test]
fn ecdsa_signatures_are_der() {
    let mut raw = [0u8; 64];
    raw[0] = 0x80;
    raw[63] = 0x7f;
    let der = ecdsa::to_der(&raw);
    assert_eq!(der[..5], [0x30, 38, 0x02, 33, 0]);
    assert_eq!(der[37..], [0x02, 1, 0x7f]);
    assert_eq!(ecdsa::from_der(&der, 64).unwrap(), raw);
    assert_eq!(ecdsa::from_der(&der, 62), None, "33 octets of r");
    // Zero has one digit, and is refused by the key.
    let zero = ecdsa::to_der(&[0; 64]);
    assert_eq!(zero, [0x30, 6, 2, 1, 0, 2, 1, 0]);
    assert_eq!(ecdsa::from_der(&zero, 64).unwrap(), [0; 64]);
    for bad in [
        &[][..],
        &[0x30],
        &[0x30, 0],
        &[0x31, 6, 2, 1, 1, 2, 1, 1],
        &[0x30, 6, 2, 1, 1, 2, 1, 1, 0],
        &[0x30, 7, 2, 1, 1, 2, 1, 1, 0],
        &[0x30, 7, 2, 1, 1, 2, 1, 1],
        &[0x30, 6, 3, 1, 1, 2, 1, 1],
        // Without digits, negative, not the shortest.
        &[0x30, 5, 2, 0, 2, 1, 1],
        &[0x30, 6, 2, 1, 0x80, 2, 1, 1],
        &[0x30, 7, 2, 2, 0, 1, 2, 1, 1],
        // The length in the long form.
        &[0x30, 0x81, 6, 2, 1, 1, 2, 1, 1],
    ] {
        assert_eq!(ecdsa::from_der(bad, 64), None, "{bad:?}");
    }

    // The fixed-length signature is not taken.
    let key = client_key(Algorithm::EcdsaP256Sha256);
    let export = Export::new([1; EXPORT_LEN]);
    let mut proof = Proof::from_credentials(&key.credentials(&export, None).unwrap()).unwrap();
    let public = key.public_key().unwrap();
    assert_eq!(proof.verify(&public, &export), Ok(()));
    proof.signature = signing_key(Algorithm::EcdsaP256Sha256)
        .sign(&export.signed_content())
        .unwrap();
    assert_eq!(proof.verify(&public, &export), Err(Error::BadSignature));
}

#[test]
fn export_header() {
    let name = CONCEALED_AUTH_EXPORT;
    let mut headers = HeaderMap::new();
    assert!(Export::from_headers(&headers).unwrap().is_none());
    let export = Export::new([9; EXPORT_LEN]);
    let value = export.to_header_value();
    // What the client sent goes away.
    headers.append(name.clone(), HeaderValue::from_static("forged"));
    let cgi: HeaderName = "concealed_auth-export".parse().unwrap();
    headers.append(cgi, HeaderValue::from_static("forged"));
    let options = HeaderValue::from_static("Concealed-Auth-Export");
    headers.append(HeaderName::CONNECTION, options);
    Export::replace(&mut headers, Some(&export));
    assert_eq!(headers.len(), 1);
    assert_eq!(headers.get(&name), Some(&value));
    let read = Export::from_headers(&headers).unwrap().unwrap();
    assert_eq!(read.as_bytes(), export.as_bytes());

    headers.append(name.clone(), value.clone());
    assert_eq!(Export::from_headers(&headers).err(), Some(Error::Malformed));
    assert!(Export::remove(&mut headers));
    assert!(!Export::remove(&mut headers));

    let text = core::str::from_utf8(value.as_bytes()).unwrap();
    for bad in [
        format!("{text};a=1"),
        String::from(":AAAA:"),
        String::from("token"),
        format!("{text}, {text}"),
    ] {
        headers.insert(
            name.clone(),
            HeaderValue::from_bytes(bad.as_bytes()).unwrap(),
        );
        assert_eq!(Export::from_headers(&headers).err(), Some(Error::Malformed));
    }
    Export::replace(&mut headers, None);
    assert!(headers.is_empty());
}

#[test]
fn errors_are_written() {
    assert_eq!(
        format!("{}", Error::from(CryptoError::Unsupported)),
        "Concealed: algorithm not supported by the crypto provider"
    );
    assert_eq!(
        format!("{}", Error::ExportMismatch),
        "Concealed: not the keying material of the connection"
    );
}
