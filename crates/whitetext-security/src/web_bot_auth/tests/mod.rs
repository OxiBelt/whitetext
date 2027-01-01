//! Tests with the vectors of the draft and of what it forbids.

#![cfg(feature = "rustcrypto")]

use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::vec::Vec;

use whitetext_core::header::{HeaderName, HeaderValue};
use whitetext_core::sf::Key;
use whitetext_core::{Authority, HeaderMap, Method, RequestHead, Uri};

use super::*;
use crate::crypto::rustcrypto::provider;
use crate::crypto::{
    HashAlgorithm, HmacKey, PrivateKeyFormat, PublicKeyFormat, SignatureAlgorithm, SigningKey,
};
use crate::jwk::Jwk;
use crate::signatures::{
    Algorithm, ComponentId, Config, Derived, RequestContext, SIGNATURE, SIGNATURE_INPUT, SignKey,
    SignatureParams,
};
use crate::test_keys::{self, b64};

mod agent;
mod cache;
mod directory;
mod vectors;

const NOW: i64 = 1_800_000_000;

/// A key that is not in an RFC.
fn key(seed: u8) -> Box<dyn SigningKey> {
    let scheme = provider().signature(SignatureAlgorithm::Ed25519).unwrap();
    scheme
        .signing_key(PrivateKeyFormat::Raw, &[seed; 32])
        .unwrap()
}

fn jwk(key: &dyn SigningKey) -> Jwk {
    Jwk::from_key(&*key.verifying_key()).unwrap()
}

fn thumbprint(key: &dyn SigningKey) -> alloc::string::String {
    jwk(key).thumbprint(provider()).unwrap()
}

fn label(name: &str) -> Key {
    Key::new(name).unwrap()
}

fn agent(url: &str) -> AgentUrl {
    AgentUrl::parse(url).unwrap()
}

fn value(text: &str) -> HeaderValue {
    HeaderValue::from_bytes(text.as_bytes()).unwrap()
}

fn request(url: &str) -> RequestHead {
    RequestHead::from_uri(Method::GET, Uri::from_bytes(url.as_bytes()).unwrap())
}

fn bot(name: &str) -> BotSignature {
    let agent = agent("https://bot.example/keys");
    BotSignature::new(label(name), agent, NOW, NOW + 300)
}

/// Signs with whatever parameters, right or wrong.
fn sign_raw(head: &mut RequestHead, name: &str, params: SignatureParams, key: &dyn SigningKey) {
    let context = RequestContext::new(head);
    let key = SignKey::Asymmetric(key);
    let signature =
        signatures::sign(&context.into(), label(name), params, key, &Config::new()).unwrap();
    let (input, value) = (signature.signature_input(), signature.signature());
    head.headers.append(SIGNATURE_INPUT, input.unwrap());
    head.headers.append(SIGNATURE, value.unwrap());
}

fn params(
    components: impl IntoIterator<Item = ComponentId>,
    key: &dyn SigningKey,
) -> SignatureParams {
    SignatureParams::new(components)
        .with_created(NOW)
        .with_expires(NOW + 300)
        .with_keyid(&thumbprint(key))
        .with_tag(TAG)
}

fn authority() -> ComponentId {
    ComponentId::derived(Derived::Authority)
}

/// What becomes of the only signature of `head`, if `key` is the right one.
fn check(head: &RequestHead, key: &Jwk, policy: &BotPolicy) -> Result<Claim, Error> {
    let context = RequestContext::new(head);
    let mut claims = read(&context, policy)?;
    assert_eq!(claims.len(), 1);
    let claim = claims.remove(0).1?;
    claim.verify(&context, key, provider(), policy)?;
    Ok(claim)
}

#[test]
fn verifies_the_vectors() {
    let keys = [
        (
            SignatureAlgorithm::RsaPssSha512,
            PublicKeyFormat::SpkiDer,
            b64(test_keys::TEST_KEY_RSA_PSS_PUBLIC),
        ),
        (
            SignatureAlgorithm::Ed25519,
            PublicKeyFormat::SpkiDer,
            b64(test_keys::TEST_KEY_ED25519_PUBLIC),
        ),
    ]
    .map(|(algorithm, format, der)| {
        let scheme = provider().signature(algorithm).unwrap();
        Jwk::from_key(&*scheme.verifying_key(format, &der).unwrap()).unwrap()
    });
    let [rsa, ed25519] = &keys;
    let policy = BotPolicy::new(1_735_689_700).with_legacy_agent(true);
    let trusting = policy.clone().with_test_keys(true);
    for (vector, key, algorithm) in [
        (vectors::RSA_PSS, rsa, Algorithm::RsaPssSha512),
        (vectors::RSA_PSS_LEGACY, rsa, Algorithm::RsaPssSha512),
        (vectors::ED25519, ed25519, Algorithm::Ed25519),
        (vectors::ED25519_LEGACY, ed25519, Algorithm::Ed25519),
    ] {
        let mut head = request("https://example.com/path?a=b");
        head.headers.insert(SIGNATURE_AGENT, value(vector.agent));
        head.headers.insert(SIGNATURE_INPUT, value(vector.input));
        head.headers.insert(SIGNATURE, value(vector.signature));
        let claim = check(&head, key, &trusting).unwrap();
        let url = claim.agent().unwrap();
        assert_eq!(url.identity(), "https://signature-agent.test/");
        assert_eq!(claim.params().algorithm(), Ok(Some(algorithm)));
        // Everyone has the keys of RFC 9421.
        assert_eq!(check(&head, key, &policy).unwrap_err(), Error::UnusableKey);

        let other = request("https://example.org/");
        let mut other_head = other.clone();
        other_head.headers = head.headers.clone();
        assert_eq!(
            check(&other_head, key, &trusting).unwrap_err(),
            Error::Signature(signatures::Error::BadSignature),
        );
    }
}

#[test]
fn legacy_agents_need_the_option() {
    let vector = vectors::ED25519_LEGACY;
    let mut head = request("https://example.com/");
    head.headers.insert(SIGNATURE_AGENT, value(vector.agent));
    head.headers.insert(SIGNATURE_INPUT, value(vector.input));
    head.headers.insert(SIGNATURE, value(vector.signature));
    let claims = read(&RequestContext::new(&head), &BotPolicy::new(1_735_689_700)).unwrap();
    assert!(claims[0].1.as_ref().unwrap().agent().is_none());
}

#[test]
fn signs_and_verifies() {
    let key = key(1);
    let mut head = request("https://example.com/a?b=c");
    let context = RequestContext::new(&head);
    let fields = bot("sig1")
        .nonce("n")
        .name_algorithm(true)
        .sign(&context, &*key, provider())
        .unwrap();
    assert_eq!(fields.signature_agent, "sig1=\"https://bot.example/keys\"");
    fields.append_to(&mut head.headers);
    let policy = BotPolicy::new(NOW + 10);
    let claim = check(&head, &jwk(&*key), &policy).unwrap();
    assert_eq!(claim.label().as_str(), "sig1");
    assert_eq!(claim.keyid(), thumbprint(&*key));
    assert_eq!(claim.params().nonce(), Some("n"));
    assert_eq!(
        claim.agent().unwrap().identity(),
        "https://bot.example/keys"
    );
    let covered: Vec<_> = claim
        .params()
        .components()
        .iter()
        .map(|id| id.name())
        .collect();
    assert_eq!(
        covered,
        [
            "@method",
            "@authority",
            "@path",
            "@query",
            "signature-agent"
        ]
    );

    // Another key, and a key that has expired.
    let other = jwk(&*tests::key(2));
    assert_eq!(check(&head, &other, &policy).unwrap_err(), Error::KeyId);
    let expired = jwk(&*key).with_validity(None, Some(NOW));
    assert_eq!(
        check(&head, &expired, &policy).unwrap_err(),
        Error::UnusableKey
    );
    // The key is for another algorithm.
    let restricted = policy.clone().with_algorithms(&[Algorithm::RsaPssSha512]);
    assert!(check(&head, &jwk(&*key), &restricted).is_err());

    for (edit, path) in [("method", "/a?b=c"), ("", "/b?b=c"), ("", "/a?b=d")] {
        let mut changed = request(&alloc::format!("https://example.com{path}"));
        changed.headers = head.headers.clone();
        if edit == "method" {
            changed.method = Method::POST;
        }
        assert_eq!(
            check(&changed, &jwk(&*key), &policy).unwrap_err(),
            Error::Signature(signatures::Error::BadSignature),
        );
    }
    // The URL of another agent in the place of the one that was signed.
    head.headers
        .insert(SIGNATURE_AGENT, value("sig1=\"https://other.example/\""));
    assert_eq!(
        check(&head, &jwk(&*key), &policy).unwrap_err(),
        Error::Signature(signatures::Error::BadSignature),
    );
}

#[test]
fn refuses_what_the_draft_forbids() {
    let key = key(1);
    let policy = BotPolicy::new(NOW + 10);
    let fails = |params: SignatureParams| {
        let mut head = request("https://example.com/");
        sign_raw(&mut head, "s", params, &*key);
        check(&head, &jwk(&*key), &policy).unwrap_err()
    };
    let base = || params([authority()], &*key);
    let bare = || SignatureParams::new([authority()]).with_tag(TAG);
    assert_eq!(
        fails(
            bare()
                .with_expires(NOW + 300)
                .with_keyid(&thumbprint(&*key))
        ),
        Error::Signature(signatures::Error::MissingCreated),
    );
    assert_eq!(
        fails(bare().with_created(NOW).with_keyid(&thumbprint(&*key))),
        Error::MissingParameter("expires"),
    );
    assert_eq!(
        fails(bare().with_created(NOW).with_expires(NOW + 300)),
        Error::MissingParameter("keyid"),
    );
    assert_eq!(
        fails(
            bare()
                .with_created(NOW)
                .with_expires(NOW + 300)
                .with_keyid("bot")
        ),
        Error::KeyId,
    );
    assert_eq!(
        fails(params([ComponentId::derived(Derived::Path)], &*key)),
        Error::MissingTarget,
    );
    assert_eq!(
        fails(base().with_created(NOW + 20).with_expires(NOW + 15)),
        Error::Lifetime,
    );
    assert_eq!(
        fails(base().with_expires(NOW + 9)),
        Error::Signature(signatures::Error::Expired),
    );
    let day = 24 * 60 * 60;
    assert_eq!(
        fails(base().with_created(NOW - day)),
        Error::Signature(signatures::Error::TooOld),
    );
    assert_eq!(
        fails(base().with_created(NOW + 100)),
        Error::Signature(signatures::Error::CreatedInFuture),
    );
}

#[test]
fn shared_secrets_are_refused() {
    let hash = provider().hash(HashAlgorithm::Sha256).unwrap();
    let secret = HmacKey::new(hash, &[1; 32]);
    let mut head = request("https://example.com/");
    let params = params([authority()], &*key(1));
    let context = RequestContext::new(&head);
    let signature = signatures::sign(
        &context.into(),
        label("s"),
        params.with_alg(Algorithm::HmacSha256),
        SignKey::Hmac(&secret),
        &Config::new(),
    )
    .unwrap();
    let (input, value) = (signature.signature_input(), signature.signature());
    head.headers.insert(SIGNATURE_INPUT, input.unwrap());
    head.headers.insert(SIGNATURE, value.unwrap());
    let policy = BotPolicy::new(NOW).with_algorithms(&Algorithm::ALL);
    assert_eq!(
        check(&head, &jwk(&*key(1)), &policy).unwrap_err(),
        Error::Signature(signatures::Error::AlgorithmNotAllowed),
    );
}

#[test]
fn cleartext_needs_the_option() {
    let key = key(1);
    for url in ["http://example.com/", "/"] {
        let mut head = RequestHead::new(
            Method::GET,
            whitetext_core::PathAndQuery::from_bytes(b"/").unwrap(),
        );
        if url != "/" {
            head = request(url);
        }
        head.headers
            .insert(HeaderName::from_static("host"), value("example.com"));
        sign_raw(&mut head, "s", params([authority()], &*key), &*key);
        let policy = BotPolicy::new(NOW);
        let failed = check(&head, &jwk(&*key), &policy).unwrap_err();
        assert_eq!(failed, Error::Insecure);
        check(&head, &jwk(&*key), &policy.with_cleartext(true)).unwrap();
    }
}

#[test]
fn requires_components() {
    let key = key(1);
    let mut head = request("https://example.com/");
    sign_raw(&mut head, "s", params([authority()], &*key), &*key);
    let method = ComponentId::derived(Derived::Method);
    let policy = BotPolicy::new(NOW).with_required(method);
    assert!(matches!(
        check(&head, &jwk(&*key), &policy),
        Err(Error::Signature(
            signatures::Error::MissingRequiredComponent(_)
        )),
    ));
}

/// Another server that got the request cannot use it here.
#[test]
fn refuses_requests_for_other_hosts() {
    let key = key(1);
    let policy = |own: &[&str]| {
        let own = own.iter().map(|a| Authority::from_bytes(a.as_bytes()));
        BotPolicy::new(NOW).with_authorities(&own.map(Result::unwrap).collect::<Vec<_>>())
    };
    let ours = policy(&["www.example.com", "Example.com:443"]);
    let mut head = request("https://example.com/");
    sign_raw(&mut head, "s", params([authority()], &*key), &*key);
    check(&head, &jwk(&*key), &ours).unwrap();
    // Of any other port, host or none.
    for own in [&["example.com:8443", "example.org"][..], &[]] {
        let failed = check(&head, &jwk(&*key), &policy(own)).unwrap_err();
        assert_eq!(failed, Error::OtherAuthority);
    }
    // The host of HTTP/1.1.
    let mut head = RequestHead::new(Method::GET, whitetext_core::PathAndQuery::ROOT);
    head.scheme = Some(whitetext_core::Scheme::HTTPS);
    head.headers
        .insert(HeaderName::HOST, value("example.com:443"));
    sign_raw(&mut head, "s", params([authority()], &*key), &*key);
    check(&head, &jwk(&*key), &ours).unwrap();
    head.headers
        .insert(HeaderName::HOST, value("other.example"));
    let failed = check(&head, &jwk(&*key), &ours).unwrap_err();
    assert_eq!(failed, Error::OtherAuthority);
}

#[test]
fn other_signatures_do_not_matter() {
    let key = key(1);
    let mut head = request("https://example.com/");
    let other = SignatureParams::new([authority()]).with_tag("other");
    sign_raw(&mut head, "other", other, &*key);
    let policy = BotPolicy::new(NOW);
    assert!(
        read(&RequestContext::new(&head), &policy)
            .unwrap()
            .is_empty()
    );
    // One without its signature, and a good one.
    head.headers
        .append(SIGNATURE_INPUT, value("lost=();tag=\"web-bot-auth\""));
    let fields = bot("good").sign(&RequestContext::new(&head), &*key, provider());
    fields.unwrap().append_to(&mut head.headers);
    let claims = read(&RequestContext::new(&head), &policy).unwrap();
    let labels: Vec<_> = claims.iter().map(|(label, _)| label.as_str()).collect();
    assert_eq!(labels, ["lost", "good"]);
    assert!(claims[0].1.is_err());
    assert!(claims[1].1.is_ok());
    // Malformed fields.
    head.headers.append(SIGNATURE_INPUT, value("="));
    assert!(read(&RequestContext::new(&head), &policy).is_err());
}

#[test]
fn relabelled_signatures_keep_their_agent() {
    let key = key(1);
    let mut head = request("https://example.com/");
    let fields = bot("sig1").sign(&RequestContext::new(&head), &*key, provider());
    fields.unwrap().append_to(&mut head.headers);
    let rename = |headers: &HeaderMap, name: &HeaderName| {
        let text = headers.get(name).unwrap().to_str().unwrap().to_string();
        value(&text.replacen("sig1=", "new=", 1))
    };
    let input = rename(&head.headers, &SIGNATURE_INPUT);
    let signature = rename(&head.headers, &SIGNATURE);
    head.headers.insert(SIGNATURE_INPUT, input);
    head.headers.insert(SIGNATURE, signature);
    head.headers
        .append(SIGNATURE_AGENT, value("new=\"https://other.example/\""));
    let claim = check(&head, &jwk(&*key), &BotPolicy::new(NOW)).unwrap();
    assert_eq!(claim.label().as_str(), "new");
    assert_eq!(
        claim.agent().unwrap().identity(),
        "https://bot.example/keys"
    );
}

#[test]
fn agents_that_are_not_clear() {
    let key = key(1);
    let policy = BotPolicy::new(NOW);
    let agents = value("a=\"https://a.example/\", b=\"https://b.example/\", c=\"http://c/\"");
    let with = |components: &[ComponentId]| {
        let mut head = request("https://example.com/");
        head.headers.insert(SIGNATURE_AGENT, agents.clone());
        let components = [authority()].into_iter().chain(components.iter().cloned());
        sign_raw(&mut head, "s", params(components, &*key), &*key);
        check(&head, &jwk(&*key), &policy)
    };
    assert_eq!(
        with(&[agent_component("a"), agent_component("b")]).unwrap_err(),
        Error::AmbiguousAgent,
    );
    assert_eq!(
        with(&[agent_component("c")]).unwrap_err(),
        Error::Agent(InvalidAgent),
    );
    // Not covered, or covered as something else.
    assert!(with(&[]).unwrap().agent().is_none());
    let whole = ComponentId::header(&SIGNATURE_AGENT);
    assert!(
        with(core::slice::from_ref(&whole))
            .unwrap()
            .agent()
            .is_none()
    );
    let wrapped = whole.with_bs();
    assert!(with(&[wrapped]).unwrap().agent().is_none());
}

#[test]
fn members_with_parameters_name_no_agent() {
    let key = key(1);
    let mut head = request("https://example.com/");
    head.headers
        .insert(SIGNATURE_AGENT, value("s=\"https://a.example/\";v=1"));
    let params = params([authority(), agent_component("s")], &*key);
    sign_raw(&mut head, "s", params, &*key);
    let claim = check(&head, &jwk(&*key), &BotPolicy::new(NOW)).unwrap();
    assert!(claim.agent().is_none());
}

#[test]
fn endorses_another_signature() {
    let (inner, outer) = (key(1), key(2));
    let mut head = request("https://example.com/");
    let fields = bot("inner").sign(&RequestContext::new(&head), &*inner, provider());
    fields.unwrap().append_to(&mut head.headers);
    let operator = BotSignature::new(
        label("outer"),
        agent("https://browser.example/"),
        NOW,
        NOW + 60,
    )
    .components([ComponentId::derived(Derived::TargetUri)])
    .endorse(label("inner"));
    let fields = operator.sign(&RequestContext::new(&head), &*outer, provider());
    fields.unwrap().append_to(&mut head.headers);

    let policy = BotPolicy::new(NOW);
    let context = RequestContext::new(&head);
    let claims = read(&context, &policy).unwrap();
    for ((name, claim), (key, url)) in claims.iter().zip([
        (&inner, "https://bot.example/keys"),
        (&outer, "https://browser.example/"),
    ]) {
        let claim = claim.as_ref().unwrap();
        assert_eq!(claim.label(), name);
        assert_eq!(claim.agent().unwrap().identity(), url);
        claim
            .verify(&context, &jwk(&**key), provider(), &policy)
            .unwrap();
    }
    let covered = claims[1].1.as_ref().unwrap().params().components();
    for name in ["signature", "signature-input", "signature-agent"] {
        assert!(covered.contains(&ComponentId::field(name).with_key("inner")));
    }

    // Without what the inner signature covers.
    let partial = [
        authority(),
        ComponentId::header(&SIGNATURE).with_key("inner"),
        ComponentId::header(&SIGNATURE_INPUT).with_key("inner"),
    ];
    let failed = Error::Endorsement(label("inner"));
    let mut bad = head.clone();
    sign_raw(&mut bad, "x", params(partial.clone(), &*outer), &*outer);
    let claims = read(&RequestContext::new(&bad), &policy).unwrap();
    assert_eq!(claims[2].1.as_ref().unwrap_err(), &failed);
    let signature = BotSignature::new(label("x"), agent("https://x.example/"), NOW, NOW + 1);
    let signed = signature.clone().components(partial).sign(
        &RequestContext::new(&head),
        &*outer,
        provider(),
    );
    assert_eq!(signed.unwrap_err(), failed);
    // A signature that is not there.
    let signed =
        signature
            .endorse(label("none"))
            .sign(&RequestContext::new(&head), &*outer, provider());
    assert_eq!(
        signed.unwrap_err(),
        Error::Signature(signatures::Error::MissingSignature)
    );
}

#[test]
fn refuses_to_sign() {
    let key = key(1);
    let mut head = request("https://example.com/");
    let sign = |head: &RequestHead, bot: BotSignature| {
        bot.sign(&RequestContext::new(head), &*key, provider())
    };
    assert_eq!(
        sign(&head, bot("s").components([])).unwrap_err(),
        Error::MissingTarget
    );
    let late = BotSignature::new(label("s"), agent("https://a.example/"), NOW, NOW - 1);
    assert_eq!(sign(&head, late).unwrap_err(), Error::Lifetime);
    sign(&head, bot("s")).unwrap().append_to(&mut head.headers);
    let in_use = Error::LabelInUse(label("s"));
    assert_eq!(sign(&head, bot("s")).unwrap_err(), in_use);
    sign(&head, bot("t")).unwrap();
    // Nothing can be added to the form of earlier drafts.
    let mut legacy = request("https://example.com/");
    legacy
        .headers
        .insert(SIGNATURE_AGENT, value("\"https://a.example/\""));
    assert_eq!(sign(&legacy, bot("s")).unwrap_err(), in_use);
}

#[test]
fn answers_accept_signature() {
    let key = key(1);
    let method = ComponentId::derived(Derived::Method);
    let content = ComponentId::field("content-type");
    let mut headers = HeaderMap::new();
    let wanted = accept_signature(label("ask"), [content.clone()], Some("abc")).unwrap();
    assert_eq!(
        wanted,
        "ask=(\"content-type\" \"@authority\" \"signature-agent\";key=\"ask\")\
         ;created;expires;nonce=\"abc\";tag=\"web-bot-auth\""
    );
    headers.append(signatures::ACCEPT_SIGNATURE, wanted);
    headers.append(
        signatures::ACCEPT_SIGNATURE,
        value("other=(\"@method\");created;tag=\"x\""),
    );
    let asked = requested(&headers, &Config::new());
    let [(name, wanted)] = asked.as_slice() else {
        panic!("{asked:?}");
    };
    let answer = bot("s").answer(name, wanted, &*key, provider()).unwrap();
    let mut head = request("https://example.com/");
    head.headers
        .insert(HeaderName::CONTENT_TYPE, value("text/plain"));
    let fields = answer.sign(&RequestContext::new(&head), &*key, provider());
    fields.unwrap().append_to(&mut head.headers);
    let policy = BotPolicy::new(NOW)
        .with_required(content)
        .with_required(method);
    let claim = check(&head, &jwk(&*key), &policy).unwrap();
    assert_eq!(claim.label().as_str(), "ask");
    assert_eq!(claim.params().nonce(), Some("abc"));

    // Asks for another key or algorithm.
    for wrong in [
        wanted.clone().with_keyid("other"),
        wanted.clone().with_alg(Algorithm::RsaPssSha512),
    ] {
        assert!(bot("s").answer(name, &wrong, &*key, provider()).is_none());
    }
    let right = wanted
        .clone()
        .with_keyid(&thumbprint(&*key))
        .with_alg(Algorithm::Ed25519);
    assert!(bot("s").answer(name, &right, &*key, provider()).is_some());
}
