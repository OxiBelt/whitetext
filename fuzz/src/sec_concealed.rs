//! `sec_concealed`: the `Concealed` authentication scheme of
//! `whitetext_security::concealed` (RFC 9729).
//!
//! The first byte chooses the mode.
//!
//! - Fields: a value read as `Authorization` credentials and as
//!   `Concealed-Auth-Export`. Proofs that parse keep the limits, and their
//!   exporter context, read by an independent decoder, holds the
//!   parameters and the target once each and nothing else.
//! - Round trip: an algorithm, a public key, a signature, a key ID, a
//!   realm and two targets. A client with a fast keyed-MAC test key behind
//!   the provider's `SigningKey` and `VerifyingKey` interface, on a
//!   connection whose exporter is an HMAC of the context, is verified by a
//!   server on the same connection through the header fields, also when a
//!   frontend passes the export on; not on another connection, for another
//!   target, with a changed parameter, or with another key.
//! - Signatures: a signature for a key that takes every ECDSA signature of
//!   its length. One that gets through to the key is the DER that the
//!   client side writes for it: there is no second encoding.
//! - Public keys: octets that the RustCrypto provider takes as a key are
//!   the only encoding of it.

use std::sync::{Arc, Mutex};

use crate::input::{Input, put_field, put_short_field};
use whitetext_core::auth::{AuthData, AuthParam, Credentials};
use whitetext_core::encoding::BASE64URL_NOPAD;
use whitetext_core::{Authority, HeaderMap, HeaderValue, Method, RequestHead, Scheme};
use whitetext_security::concealed::{
    Algorithm, CONCEALED_AUTH_EXPORT, ClientKey, EXPORT_LEN, Error, Export, MAX_FIELD_LEN,
    MAX_PUBLIC_KEY_LEN, MAX_SIGNATURE_LEN, Proof, PublicKey, Target,
};
use whitetext_security::crypto::rustcrypto::provider;
use whitetext_security::crypto::{
    CryptoError, HashAlgorithm, HmacKey, PublicKeyFormat, SignatureAlgorithm, SigningKey,
    VerifyingKey,
};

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

/// The `sec_concealed` fuzz target.
pub fn sec_concealed(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 4 {
        0 => fields(&mut input),
        1 => round_trip(&mut input),
        2 => signatures(&mut input),
        _ => public_keys(&mut input),
    }
}

/// The scheme, host and port of a target, as its parts say.
type Parts = (String, Vec<u8>, u16);

/// A target of a scheme and an authority.
fn target(scheme: &[u8], authority: &[u8]) -> Option<(Target, Parts)> {
    let scheme = Scheme::from_bytes(scheme).ok()?;
    let authority = Authority::from_bytes(authority).ok()?;
    let default = match scheme.as_str() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    };
    let port = authority.port().or(default);
    let target = Target::new(&scheme, &authority);
    assert_eq!(
        target.is_some(),
        port.is_some() && !authority.host().is_empty()
    );
    let host = authority.host().as_bytes().to_vec();
    let parts = (scheme.as_str().to_owned(), host, port?);

    let mut head = RequestHead::new(Method::GET, "/".parse().unwrap());
    head.scheme = Some(scheme);
    head.authority = Some(authority);
    assert_eq!(Target::of(&head), target);
    head.method = Method::CONNECT;
    assert_eq!(Target::of(&head), None);
    Some((target?, parts))
}

/// Takes the value with its length as a QUIC variable-length integer (RFC
/// 9000 §16) off the front of `context`; the length is in the fewest
/// octets.
fn take<'a>(context: &mut &'a [u8]) -> &'a [u8] {
    let size = 1usize << (context[0] >> 6);
    let (prefix, rest) = context.split_at(size);
    let len = prefix.iter().fold(0u64, |n, &b| n << 8 | u64::from(b));
    let len = len & (u64::MAX >> (64 - 8 * size + 2));
    let shortest = match len {
        0..64 => 1,
        64..16384 => 2,
        _ => 4,
    };
    assert_eq!(size, shortest);
    let (value, rest) = rest.split_at(usize::try_from(len).unwrap());
    *context = rest;
    value
}

fn number(context: &mut &[u8]) -> u16 {
    let (number, rest) = context.split_first_chunk().unwrap();
    *context = rest;
    u16::from_be_bytes(*number)
}

/// The value of the parameter `name`, decoded.
fn param(credentials: &Credentials, name: &str) -> Vec<u8> {
    let value = credentials.param(name).unwrap();
    BASE64URL_NOPAD.decode(value).unwrap()
}

/// Checks the exporter context of `proof` against its parts (§3.1).
fn check_context(credentials: &Credentials, proof: &Proof, target: &(Target, Parts)) {
    let (target, (scheme, host, port)) = target;
    let context = proof.context(target);
    let mut rest = &context[..];
    assert_eq!(number(&mut rest), proof.signature_scheme());
    assert_eq!(take(&mut rest), proof.key_id());
    assert_eq!(take(&mut rest), param(credentials, "a"));
    assert_eq!(take(&mut rest), scheme.as_bytes());
    assert_eq!(take(&mut rest), host);
    assert_eq!(number(&mut rest), *port);
    assert_eq!(take(&mut rest), proof.realm());
    assert!(rest.is_empty());
}

fn wire(credentials: &Credentials) -> Credentials {
    Credentials::parse(credentials.to_header_value().as_bytes()).unwrap()
}

fn fields(input: &mut Input<'_>) {
    let target = target(input.short_field(), input.short_field());
    let data = input.rest();
    if let Ok(credentials) = Credentials::parse(data) {
        let concealed = credentials.scheme().eq_ignore_ascii_case("Concealed");
        match Proof::from_credentials(&credentials) {
            Ok(proof) => {
                assert!(concealed);
                assert!(proof.key_id().len() <= MAX_FIELD_LEN);
                assert!(proof.realm().len() <= MAX_FIELD_LEN);
                assert_eq!(proof.key_id(), param(&credentials, "k"));
                assert_eq!(proof.realm(), credentials.realm().unwrap_or_default());
                assert!(param(&credentials, "a").len() <= MAX_PUBLIC_KEY_LEN);
                assert!(param(&credentials, "p").len() <= MAX_SIGNATURE_LEN);
                assert_eq!(param(&credentials, "v").len(), 16);
                let scheme = proof.signature_scheme().to_string();
                assert_eq!(credentials.param("s"), Some(scheme.as_bytes()));
                assert_eq!(
                    Proof::from_credentials(&wire(&credentials)),
                    Ok(proof.clone())
                );
                if let Some(target) = &target {
                    check_context(&credentials, &proof, target);
                }
            }
            Err(e) => assert_eq!(e == Error::NotConcealed, !concealed),
        }
    }

    let mut headers = HeaderMap::new();
    for line in data.split(|&b| b == b'\n') {
        if let Ok(value) = HeaderValue::from_bytes(line) {
            headers.append(CONCEALED_AUTH_EXPORT, value);
        }
    }
    match Export::from_headers(&headers) {
        Ok(export) => {
            assert_eq!(export.is_some(), headers.len() == 1);
            let Some(export) = export else {
                return;
            };
            check_export(headers, &export);
        }
        Err(e) => assert_eq!(e, Error::Malformed),
    }
}

/// `export` replaces what `headers` have, and reads back.
fn check_export(mut headers: HeaderMap, export: &Export) {
    Export::replace(&mut headers, Some(export));
    assert_eq!(headers.len(), 1);
    assert!(headers.get(CONCEALED_AUTH_EXPORT).unwrap().is_sensitive());
    let read = Export::from_headers(&headers).unwrap().unwrap();
    assert_eq!(read.as_bytes(), export.as_bytes());
    assert!(Export::remove(&mut headers));
    assert!(headers.is_empty());
}

/// An HMAC-SHA384 of `message` under `key`.
fn hmac(key: &[u8], message: &[u8]) -> [u8; EXPORT_LEN] {
    let hash = provider().hash(HashAlgorithm::Sha384).unwrap();
    let tag = HmacKey::new(hash, key).sign(&[message]);
    tag.as_bytes().try_into().unwrap()
}

/// A test key: its "signature" is an HMAC of the message under `secret`,
/// repeated to `len` octets, of which the first few are zero; it claims an
/// algorithm and has any public key.
#[derive(Clone, Debug)]
struct MacKey {
    algorithm: SignatureAlgorithm,
    secret: u8,
    len: usize,
    zeros: usize,
    public: Vec<u8>,
}

impl MacKey {
    fn mac(&self, message: &[u8]) -> Vec<u8> {
        let tag = hmac(&[self.secret], message);
        let zeros = std::iter::repeat_n(&0, self.zeros);
        let tag = zeros.chain(tag.iter().cycle());
        tag.copied().take(self.len).collect()
    }
}

impl SigningKey for MacKey {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Ok(self.mac(message))
    }

    fn verifying_key(&self) -> Box<dyn VerifyingKey> {
        Box::new(self.clone())
    }
}

impl VerifyingKey for MacKey {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        if self.mac(message) == signature {
            Ok(())
        } else {
            Err(CryptoError::BadSignature)
        }
    }

    fn to_bytes(&self, _: PublicKeyFormat) -> Result<Vec<u8>, CryptoError> {
        Ok(self.public.clone())
    }
}

fn round_trip(input: &mut Input<'_>) {
    let algorithm = *input.pick(&ALGORITHMS);
    let signature_algorithm = algorithm.signature_algorithm();
    let len = usize::from(input.byte());
    let key = MacKey {
        algorithm: signature_algorithm,
        secret: 1,
        // More than one octet, so that no two signatures are the same.
        len: signature_algorithm.signature_len().unwrap_or(16 + len),
        zeros: input.choose(4),
        // No key is empty.
        public: [&[4], input.field()].concat(),
    };
    let tamper = input.u16();
    let key_id = input.short_field();
    let realm = input.bool().then(|| input.short_field());
    let connection = input.array::<4>();
    let scheme = input.short_field();
    let Some(target) = target(scheme, input.short_field()) else {
        return;
    };
    let other = self::target(scheme, input.rest());

    let client = match ClientKey::new(key_id, algorithm, Box::new(key.clone())) {
        Ok(client) => client,
        Err(e) => {
            let long = key.public.len() > MAX_PUBLIC_KEY_LEN;
            assert_eq!(e == Error::Malformed, key_id.is_empty());
            assert_eq!(e == Error::TooLong, long && !key_id.is_empty());
            return;
        }
    };
    let exporter = |target: &Target| Export::new(hmac(&connection, &client.context(target, realm)));
    let export = exporter(&target.0);
    let Ok(credentials) = client.credentials(&export, realm) else {
        assert!(realm.is_some_and(|realm| AuthParam::quoted("realm", realm).is_err()));
        return;
    };
    let credentials = wire(&credentials);
    let proof = Proof::from_credentials(&credentials).unwrap();
    assert_eq!(proof.key_id(), key_id);
    assert_eq!(proof.realm(), realm.unwrap_or_default());
    assert_eq!(proof.context(&target.0), client.context(&target.0, realm));
    check_context(&credentials, &proof, &target);

    let public = client.public_key().unwrap();
    assert_eq!(proof.verify(&public, &export), Ok(()));
    check_export(HeaderMap::new(), &export);

    // Another connection, and another target on the same one.
    let elsewhere = hmac(b"other", &proof.context(&target.0));
    assert_eq!(
        proof.verify(&public, &Export::new(elsewhere)),
        Err(Error::ExportMismatch)
    );
    if let Some(other) = other {
        let result = proof.verify(&public, &exporter(&other.0));
        assert_eq!(result.is_ok(), other.1 == target.1);
        assert!(matches!(result, Ok(()) | Err(Error::ExportMismatch)));
    }
    // Another key, with the same public key or another one.
    let mut stranger = MacKey { secret: 2, ..key };
    let known = PublicKey::from_key(algorithm, Box::new(stranger.clone())).unwrap();
    assert_eq!(proof.verify(&known, &export), Err(Error::BadSignature));
    stranger.public.push(0);
    if let Ok(known) = PublicKey::from_key(algorithm, Box::new(stranger)) {
        assert_eq!(proof.verify(&known, &export), Err(Error::KeyMismatch));
    }
    tampered(&credentials, tamper, &target.0, &public, &connection);
}

/// Credentials with one bit of a parameter changed never verify: the server
/// exports for what they say now.
fn tampered(
    credentials: &Credentials,
    tamper: u16,
    target: &Target,
    public: &PublicKey,
    connection: &[u8],
) {
    let AuthData::Params(params) = credentials.data() else {
        unreachable!("parameters");
    };
    let mut params = params.clone();
    let name = ["k", "a", "v", "p", "s"][usize::from(tamper >> 13) % 5];
    let param = params.iter_mut().find(|p| p.name() == name).unwrap();
    let value = if name == "s" {
        let code: u16 = str::from_utf8(param.value()).unwrap().parse().unwrap();
        (code ^ 1).to_string()
    } else {
        let mut value = BASE64URL_NOPAD.decode(param.value()).unwrap();
        if value.is_empty() {
            return;
        }
        let i = usize::from(tamper >> 3 & 0x3ff) % value.len();
        value[i] ^= 1 << (tamper & 7);
        BASE64URL_NOPAD.encode(&value)
    };
    *param = AuthParam::new(name, value).unwrap();
    let credentials = Credentials::new("concealed", AuthData::Params(params)).unwrap();
    let proof = Proof::from_credentials(&credentials).unwrap();
    let export = Export::new(hmac(connection, &proof.context(target)));
    let result = proof.verify(public, &export);
    assert_eq!(
        result,
        Err(match name {
            "k" | "v" => Error::ExportMismatch,
            "p" => Error::BadSignature,
            _ => Error::KeyMismatch,
        })
    );
}

/// A key that makes the signature it holds, and takes every one of its
/// length and keeps it.
#[derive(Clone, Debug)]
struct AnyKey {
    algorithm: SignatureAlgorithm,
    signature: Arc<Mutex<Option<Vec<u8>>>>,
}

impl SigningKey for AnyKey {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Ok(self.signature.lock().unwrap().clone().unwrap())
    }

    fn verifying_key(&self) -> Box<dyn VerifyingKey> {
        Box::new(self.clone())
    }
}

impl VerifyingKey for AnyKey {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    fn verify(&self, _: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        *self.signature.lock().unwrap() = Some(signature.to_vec());
        Ok(())
    }

    fn to_bytes(&self, _: PublicKeyFormat) -> Result<Vec<u8>, CryptoError> {
        Ok(vec![4])
    }
}

fn signatures(input: &mut Input<'_>) {
    let algorithm = *input.pick(&ALGORITHMS[..2]);
    let key = AnyKey {
        algorithm: algorithm.signature_algorithm(),
        signature: Arc::default(),
    };
    let signature = input.rest();
    let export = Export::new([0; EXPORT_LEN]);
    let credentials = |signature: &[u8]| {
        let encode = |bytes: &[u8]| BASE64URL_NOPAD.encode(bytes);
        let params = [
            ("k", encode(b"id")),
            ("a", encode(&[4])),
            ("s", algorithm.code().to_string()),
            ("v", encode(&[0; 16])),
            ("p", encode(signature)),
        ];
        let params = params.map(|(name, value)| AuthParam::new(name, value).unwrap());
        Credentials::new("Concealed", AuthData::Params(params.to_vec())).unwrap()
    };
    let sent = credentials(signature);
    let proof = match Proof::from_credentials(&sent) {
        Ok(proof) => proof,
        Err(e) => {
            // An empty value has to be quoted, which a parameter must not be.
            let long = signature.len() > MAX_SIGNATURE_LEN;
            assert_eq!(e == Error::TooLong, long);
            assert_eq!(e == Error::Malformed, signature.is_empty());
            return;
        }
    };
    let public = PublicKey::from_key(algorithm, Box::new(key.clone())).unwrap();
    let result = proof.verify(&public, &export);
    let taken = key.signature.lock().unwrap().clone();
    assert_eq!(result.is_ok(), taken.is_some());
    let Some(taken) = taken else {
        assert_eq!(result, Err(Error::BadSignature));
        return;
    };
    assert_eq!(Some(taken.len()), key.algorithm.signature_len());
    let client = ClientKey::new("id", algorithm, Box::new(key)).unwrap();
    assert_eq!(client.credentials(&export, None), Ok(sent));
}

fn public_keys(input: &mut Input<'_>) {
    let algorithm = *input.pick(&ALGORITHMS);
    let encoded = input.rest();
    match PublicKey::new(provider(), algorithm, encoded) {
        Ok(key) => {
            assert_eq!(key.as_bytes(), encoded);
            assert_eq!(key.algorithm(), algorithm);
            assert!(encoded.len() <= MAX_PUBLIC_KEY_LEN);
            let first = match algorithm {
                Algorithm::EcdsaP256Sha256 => Some((65, 4)),
                Algorithm::EcdsaP384Sha384 => Some((97, 4)),
                Algorithm::Ed25519 => Some((32, encoded[0])),
                _ => None,
            };
            if let Some(first) = first {
                assert_eq!((encoded.len(), encoded[0]), first);
            }
        }
        Err(e) => {
            let long = encoded.len() > MAX_PUBLIC_KEY_LEN;
            assert_eq!(
                e,
                if long {
                    Error::TooLong
                } else {
                    Error::InvalidKey
                }
            );
        }
    }
}

/// The base point of P-256 (SEC 2 §2.4.2), a public key.
const P256: [u8; 65] = [
    0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
    0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2,
    0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
    0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51,
    0xf5,
];

/// The example of RFC 9729 §4, exports, round trips with each algorithm,
/// DER signatures at the edges of their lengths, and public keys.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let export = Export::new([7; EXPORT_LEN]).to_header_value();
    let export = str::from_utf8(export.as_bytes()).unwrap().to_owned();
    let example = concat!(
        "Concealed k=YmFzZW1lbnQ, a=VGhpcyBpcyBh-HB1YmxpYyBrZXkgaW4gdXNl_GhlcmU, ",
        "s=2055, v=dmVyaWZpY2F0aW9u_zE2Qg, p=QzpcV2luZG93c_xTeXN0ZW0zMlxkcml2ZXJz-",
        "ENyb3dkU3RyaWtlXEMtMDAwMDAwMDAyOTEtMD-wMC0w_DAwLnN5cw",
    );
    for text in [
        example.to_owned(),
        format!("{example}, realm=\"a \\\" b\", x=1"),
        example.replace("2055", "02055"),
        example.replace("k=YmFzZW1lbnQ", "k=\"YmFzZW1lbnQ\""),
        "Basic dGVzdDp0ZXN0".to_owned(),
        format!("{export}\n{export}"),
        format!("{export};a=1"),
        export,
    ] {
        let mut seed = vec![0];
        put_short_field(&mut seed, b"https");
        put_short_field(&mut seed, b"example.com:8443");
        seed.extend_from_slice(text.as_bytes());
        seeds.push(seed);
    }
    for (i, realm) in [None, Some(&b"realm"[..]), Some(b""), Some(b"\n")]
        .iter()
        .cycle()
        .take(ALGORITHMS.len())
        .enumerate()
    {
        let mut seed = vec![1, i as u8, 48, i as u8];
        put_field(&mut seed, &[i as u8; 40]);
        seed.extend_from_slice(&((i as u16) << 13 | 0x23).to_be_bytes());
        put_short_field(&mut seed, b"basement");
        seed.push(u8::from(realm.is_some()));
        if let Some(realm) = realm {
            put_short_field(&mut seed, realm);
        }
        seed.extend_from_slice(b"conn");
        put_short_field(&mut seed, b"https");
        put_short_field(&mut seed, b"[2001:db8::1]");
        let other: &[u8] = [&b"[2001:db8::1]:443"[..], b"example.com", b"[2001:DB8::1]"][i % 3];
        seed.extend_from_slice(other);
        seeds.push(seed);
    }
    let integer = |digits: &[u8]| [&[2, digits.len() as u8], digits].concat();
    for (algorithm, r, s) in [
        (0, vec![1; 32], [&[0], &[0x80; 32][..]].concat()),
        (0, vec![0], vec![0x7f]),
        (0, vec![0, 1], vec![1]),
        (0, vec![1; 33], vec![1]),
        (0, vec![0x80], vec![]),
        (1, vec![1; 48], [&[0], &[0xff; 48][..]].concat()),
    ] {
        let content = [integer(&r), integer(&s)].concat();
        let der = [&[0x30, content.len() as u8], &content[..]].concat();
        seeds.push([&[2, algorithm], &der[..]].concat());
        seeds.push([&[2, algorithm], &der[..], &[0]].concat());
    }
    seeds.push([&[3, 0], &P256[..]].concat());
    seeds.push([&[3, 0, 2 + (P256[64] & 1)], &P256[1..33]].concat());
    seeds.push([&[3, 5], &[7; 32][..]].concat());
    seeds.push([&[3, 5, 1], &[0; 31][..]].concat());
    // An `RSAPublicKey` of 1024 bits, which is too short to be used.
    let modulus = [&[2, 0x81, 0x81, 0], &[0xc5; 128][..]].concat();
    let content = [&modulus[..], &[2, 3, 1, 0, 1]].concat();
    let rsa = [&[0x30, 0x81, content.len() as u8], &content[..]].concat();
    seeds.push([&[3, 2], &rsa[..]].concat());
    seeds
}
