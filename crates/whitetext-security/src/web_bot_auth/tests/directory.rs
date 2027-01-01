//! Key directories.

use whitetext_core::{ResponseHead, StatusCode};

use super::*;
use crate::jwk::SetError;

const CONTENT_DIGEST: HeaderName = HeaderName::from_static("content-digest");

fn well_known(host: &str) -> AgentUrl {
    agent(&alloc::format!("https://{host}{WELL_KNOWN_PATH}"))
}

fn response(media_type: &str) -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers
        .insert(HeaderName::CONTENT_TYPE, value(media_type));
    head
}

fn redistributed(
    head: &ResponseHead,
    body: &str,
    agent: &AgentUrl,
    now: i64,
) -> Result<KeyDirectory, DirectoryError> {
    let options = DirectoryOptions::new();
    KeyDirectory::from_redistributed(head, body.as_bytes(), agent, provider(), &options, now)
}

#[test]
fn verifies_the_vector() {
    let mut head = response(DIRECTORY_MEDIA_TYPE);
    let fields = &mut head.headers;
    fields.insert(CONTENT_DIGEST, value(vectors::DIRECTORY_DIGEST));
    fields.insert(SIGNATURE_INPUT, value(vectors::DIRECTORY.input));
    fields.insert(SIGNATURE, value(vectors::DIRECTORY.signature));
    let agent = well_known("signature-agent.test");
    let created = 1_735_689_600;
    let expires = 4_889_289_600;
    let check = |agent: &AgentUrl, body: &str, now| redistributed(&head, body, agent, now);
    let directory = check(&agent, vectors::DIRECTORY_BODY, created).unwrap();
    let [key] = directory.keys() else {
        panic!("{directory:?}");
    };
    assert_eq!(key.proof(), Some(Proof { created, expires }));
    assert!(is_test_key(key.thumbprint()));
    assert!(directory.get(key.thumbprint(), expires).is_some());
    assert!(directory.get(key.thumbprint(), expires + 1).is_none());

    // Before it was signed, after it expired, and under another name.
    let body = vectors::DIRECTORY_BODY;
    assert!(check(&agent, body, created - 1).unwrap().is_empty());
    assert!(check(&agent, body, expires + 1).unwrap().is_empty());
    let other = well_known("other.test");
    assert!(check(&other, body, created).unwrap().is_empty());
    // Another text, and another URL.
    let changed = alloc::format!("{body} ");
    assert_eq!(
        check(&agent, &changed, created),
        Err(DirectoryError::Digest)
    );
    let elsewhere = super::agent("https://signature-agent.test/keys");
    assert_eq!(
        check(&elsewhere, body, created),
        Err(DirectoryError::NotWellKnown)
    );
}

#[test]
fn proves_the_possession_of_each_key() {
    let (first, second, missing) = (key(1), key(2), key(3));
    let keys = [&first, &second, &missing].map(|key| jwk(&**key));
    let directory = KeyDirectory::new(provider(), keys).unwrap();
    let body = directory.to_json();
    let agent = well_known("bot.example");
    let signers = [&*first, &*second];
    let proof = sign_directory(
        agent.domain().unwrap(),
        body.as_bytes(),
        signers,
        NOW,
        NOW + 60,
        provider(),
    )
    .unwrap();
    let mut head = response(DIRECTORY_MEDIA_TYPE);
    head.headers.insert(CONTENT_DIGEST, proof.content_digest);
    head.headers.insert(SIGNATURE_INPUT, proof.signature_input);
    head.headers.insert(SIGNATURE, proof.signature);
    let proven = redistributed(&head, &body, &agent, NOW).unwrap();
    let thumbprints: Vec<_> = proven.keys().iter().map(DirectoryKey::thumbprint).collect();
    assert_eq!(thumbprints, [thumbprint(&*first), thumbprint(&*second)]);
    // Whoever fetches it takes all of them.
    let options = DirectoryOptions::new();
    let fetched =
        KeyDirectory::from_response(&head, body.as_bytes(), &agent, provider(), &options).unwrap();
    assert_eq!(fetched, directory);

    let late = sign_directory(
        agent.domain().unwrap(),
        b"",
        [&*first],
        NOW,
        NOW - 1,
        provider(),
    );
    assert_eq!(late, Err(Error::Lifetime));
}

#[test]
fn well_known_directories_name_their_keys_right() {
    let key = jwk(&*key(1));
    let options = DirectoryOptions::new();
    let text = |jwk: Jwk| alloc::format!("{{\"keys\":[{}]}}", jwk.to_value().to_json());
    let parse = |text: &str, agent: &AgentUrl| {
        KeyDirectory::parse(text.as_bytes(), agent, provider(), &options).unwrap()
    };
    let other = agent("https://bot.example/keys");
    let named = text(key.clone().with_kid("mine"));
    assert!(parse(&named, &well_known("bot.example")).is_empty());
    let directory = parse(&named, &other);
    let keyid = key.thumbprint(provider()).unwrap();
    assert!(directory.get(&keyid, NOW).is_some());
    assert!(directory.get("mine", NOW).is_none());
    // Without a name it is right anywhere.
    let unnamed = text(key.clone());
    assert!(!parse(&unnamed, &well_known("bot.example")).is_empty());
    // Only while the key is valid.
    let timed = text(key.with_validity(Some(NOW), Some(NOW + 10)));
    let directory = parse(&timed, &other);
    assert!(directory.get(&keyid, NOW - 1).is_none());
    assert!(directory.get(&keyid, NOW).is_some());
    assert!(directory.get(&keyid, NOW + 10).is_none());
}

#[test]
fn responses_that_are_no_directory() {
    let body = KeyDirectory::new(provider(), [jwk(&*key(1))])
        .unwrap()
        .to_json();
    let (named, other) = (well_known("bot.example"), agent("https://bot.example/k"));
    let read = |head: &ResponseHead, agent: &AgentUrl, options: &DirectoryOptions| {
        KeyDirectory::from_response(head, body.as_bytes(), agent, provider(), options)
    };
    let options = DirectoryOptions::new();
    let mut moved = response(DIRECTORY_MEDIA_TYPE);
    moved.status = StatusCode::FOUND;
    assert_eq!(
        read(&moved, &named, &options),
        Err(DirectoryError::Status(StatusCode::FOUND))
    );
    let json = response("application/json");
    assert_eq!(
        read(&json, &named, &options),
        Err(DirectoryError::MediaType)
    );
    read(&json, &other, &options).unwrap();
    let lenient = options.clone().with_any_media_type(true);
    read(&json, &named, &lenient).unwrap();
    let with_parameter = response("Application/HTTP-message-signatures-directory+json; a=b");
    read(&with_parameter, &named, &options).unwrap();

    let short = options.clone().with_max_len(body.len() - 1);
    assert_eq!(read(&json, &other, &short), Err(DirectoryError::TooLong));
    let none = options.with_max_keys(0);
    assert_eq!(
        read(&json, &other, &none),
        Err(DirectoryError::Set(SetError::TooManyKeys))
    );
}

#[test]
fn knows_the_keys_of_the_rfcs() {
    let keys = [
        (
            SignatureAlgorithm::RsaPssSha512,
            PublicKeyFormat::Pkcs1Der,
            test_keys::TEST_KEY_RSA_PUBLIC,
        ),
        (
            SignatureAlgorithm::RsaPssSha512,
            PublicKeyFormat::SpkiDer,
            test_keys::TEST_KEY_RSA_PSS_PUBLIC,
        ),
        (
            SignatureAlgorithm::EcdsaP256Sha256,
            PublicKeyFormat::SpkiDer,
            test_keys::TEST_KEY_ECC_P256_PUBLIC,
        ),
        (
            SignatureAlgorithm::Ed25519,
            PublicKeyFormat::SpkiDer,
            test_keys::TEST_KEY_ED25519_PUBLIC,
        ),
    ];
    for (algorithm, format, der) in keys {
        let scheme = provider().signature(algorithm).unwrap();
        let key = scheme.verifying_key(format, &b64(der)).unwrap();
        let thumbprint = Jwk::from_key(&*key)
            .unwrap()
            .thumbprint(provider())
            .unwrap();
        assert!(is_test_key(&thumbprint), "{thumbprint}");
    }
    assert!(!is_test_key(&thumbprint(&*key(1))));
}
