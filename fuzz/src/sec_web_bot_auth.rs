//! `sec_web_bot_auth`: the signatures of agents in requests,
//! `whitetext_security::web_bot_auth`
//! (draft-ietf-webbotauth-httpsig-protocol-01).
//!
//! The first byte chooses the mode.
//!
//! - URLs: one that parses is `https`, and its identity has neither a query
//!   nor another normal form.
//! - Fields: arbitrary field lines. Every claim that is read keeps the rules
//!   of the draft, names the agent of a member that it covers, and does not
//!   verify, since nobody signed it.
//! - Round trip: up to three agents sign a request with chosen components,
//!   times and endorsements. All of them verify at a time that is right, and
//!   none at another. After a change to the request, exactly those verify
//!   that do not cover what changed.
//! - Answers: what a server asks for with `Accept-Signature` is what an agent
//!   signs, and the server accepts it.

use std::sync::LazyLock;

use crate::input::{Input, put_field, put_short_field};
use whitetext_core::sf::Key;
use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Method, RequestHead, Uri};
use whitetext_security::crypto::rustcrypto::provider;
use whitetext_security::crypto::{PrivateKeyFormat, SignatureAlgorithm, SigningKey};
use whitetext_security::jwk::Jwk;
use whitetext_security::signatures::{
    ACCEPT_SIGNATURE, ComponentId, Config, Derived, RequestContext, SIGNATURE, SIGNATURE_INPUT,
};
use whitetext_security::web_bot_auth::{
    AgentUrl, BotPolicy, BotSignature, SIGNATURE_AGENT, SignatureAgentField, TAG, accept_signature,
    read, requested,
};

/// A key with its public part and its thumbprint.
pub(crate) type AgentKey = (Box<dyn SigningKey>, Jwk, String);

/// The keys of the agents.
pub(crate) static KEYS: LazyLock<Vec<AgentKey>> = LazyLock::new(|| {
    let ed25519 = provider().signature(SignatureAlgorithm::Ed25519).unwrap();
    let keys = (1..=4u8).map(|seed| {
        let key = ed25519
            .signing_key(PrivateKeyFormat::Raw, &[seed; 32])
            .unwrap();
        let jwk = Jwk::from_key(&*key.verifying_key()).unwrap();
        let thumbprint = jwk.thumbprint(provider()).unwrap();
        (key, jwk, thumbprint)
    });
    keys.collect()
});

/// The `sec_web_bot_auth` fuzz target.
pub fn sec_web_bot_auth(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 4 {
        0 => urls(input.rest()),
        1 => fields(&mut input),
        2 => round_trip(&mut input),
        _ => answers(&mut input),
    }
}

fn urls(data: &[u8]) {
    let Some(url) = std::str::from_utf8(data)
        .ok()
        .and_then(|text| AgentUrl::parse(text).ok())
    else {
        return;
    };
    check_url(&url);
}

fn check_url(url: &AgentUrl) {
    let identity = url.identity();
    assert!(identity.starts_with("https://"));
    assert!(!identity.contains(['?', '#', '@']) || url.as_str().contains('@'));
    assert!(!identity.contains(['?', '#']));
    for text in [identity.to_owned(), url.uri().to_string()] {
        let again = AgentUrl::parse(&text).unwrap();
        assert_eq!(again.identity(), identity);
        assert_eq!(again.uri().to_string(), text);
        assert_eq!(again.is_well_known(), url.is_well_known());
    }
    if let Some(domain) = url.domain() {
        assert_eq!(AgentUrl::well_known(domain).unwrap().identity(), identity);
    }
}

fn request() -> RequestHead {
    let uri = Uri::from_bytes(b"https://example.com/news?page=2").unwrap();
    RequestHead::from_uri(Method::GET, uri)
}

fn fields(input: &mut Input<'_>) {
    let flags = input.byte();
    let now = i64::from(input.u32());
    let policy = BotPolicy::new(now)
        .with_legacy_agent(flags & 1 != 0)
        .with_config(Config::new().with_max_labels(3).with_max_components(8));
    let mut head = request();
    for name in [SIGNATURE_AGENT, SIGNATURE_INPUT, SIGNATURE] {
        for line in input.field().split(|&b| b == b'\n') {
            if let Ok(value) = HeaderValue::from_bytes(line) {
                head.headers.append(name.clone(), value);
            }
        }
    }
    let context = RequestContext::new(&head);
    let Ok(claims) = read(&context, &policy) else {
        return;
    };
    assert!(claims.len() <= 3);
    for (label, claim) in claims {
        let Ok(claim) = claim else { continue };
        assert_eq!(*claim.label(), label);
        let params = claim.params();
        assert_eq!(params.tag(), Some(TAG));
        assert_eq!(params.keyid(), Some(claim.keyid()));
        let (created, expires) = (params.created().unwrap(), params.expires().unwrap());
        assert!(created <= expires && now <= expires);
        assert!(created <= now + 60 && created >= now - 24 * 60 * 60);
        assert!(params.components().len() <= 8);
        let covers = |id: &ComponentId| params.components().contains(id);
        assert!(
            covers(&ComponentId::derived(Derived::Authority))
                || covers(&ComponentId::derived(Derived::TargetUri))
        );
        if let Some(agent) = claim.agent() {
            check_url(agent);
            // It is that of a member which the signature covers, first of the
            // one with its label.
            let field = SignatureAgentField::from_headers(&head.headers, 3);
            let field = field.unwrap().unwrap();
            let covered = params.components().iter();
            let covered = covered.filter(|id| id.name() == SIGNATURE_AGENT.as_str());
            let member = |key: &str| {
                let id = ComponentId::header(&SIGNATURE_AGENT).with_key(key);
                field.get(key).filter(|_| covers(&id))
            };
            let mut urls = covered.filter_map(|id| match id.params().get("key") {
                Some(key) => member(key.as_string()?),
                None => field.legacy(),
            });
            match member(label.as_str()) {
                Some(url) => assert_eq!(url, agent.as_str()),
                None => assert!(urls.any(|url| url == agent.as_str())),
            }
        }
        for (_, jwk, _) in KEYS.iter() {
            assert!(claim.verify(&context, jwk, provider(), &policy).is_err());
        }
    }
}

const NOW: i64 = 1_800_000_000;
const LABELS: [&str; 3] = ["one", "two", "three"];
const AGENTS: [&str; 3] = [
    "https://bot.example/keys",
    "https://bot.example/keys?v=2",
    "https://other.example/.well-known/http-message-signatures-directory",
];

/// What a component is made of.
fn components(bits: u8) -> Vec<ComponentId> {
    let mut components = Vec::new();
    for (bit, derived) in [
        (1, Derived::Method),
        (2, Derived::Authority),
        (4, Derived::Path),
        (8, Derived::Query),
        (16, Derived::TargetUri),
    ] {
        if bits & bit != 0 {
            components.push(ComponentId::derived(derived));
        }
    }
    if bits & 32 != 0 {
        components.push(ComponentId::header(&HeaderName::ACCEPT));
    }
    components
}

/// Whether a signature with components of these `bits` covers the change
/// `change` of [`changed`].
fn covers(bits: u8, change: u8) -> bool {
    bits & match change {
        0 => 1,
        1 => 2 | 16,
        2 => 4 | 16,
        3 => 8 | 16,
        4 => 32,
        _ => 0,
    } != 0
}

/// `head` with one change.
fn changed(head: &RequestHead, change: u8) -> RequestHead {
    let mut head = head.clone();
    let url = |url: &[u8]| Uri::from_bytes(url).unwrap();
    let uri = match change {
        1 => url(b"https://example.org/news?page=2"),
        2 => url(b"https://example.com/new?page=2"),
        3 => url(b"https://example.com/news?page=3"),
        _ => url(b"https://example.com/news?page=2"),
    };
    let method = match change {
        0 => Method::HEAD,
        _ => head.method.clone(),
    };
    let name = match change {
        4 => HeaderName::ACCEPT,
        _ => HeaderName::USER_AGENT,
    };
    head.headers
        .insert(name, HeaderValue::from_static("*/*;q=1"));
    let headers = head.headers;
    let mut head = RequestHead::from_uri(method, uri);
    head.headers = headers;
    head
}

/// How many signatures verify, each of which must be by the agent and key
/// that made it.
fn verified(head: &RequestHead, policy: &BotPolicy) -> Vec<bool> {
    let context = RequestContext::new(head);
    let claims = read(&context, policy).unwrap();
    let mut results = Vec::new();
    for (label, claim) in &claims {
        let at = LABELS.iter().position(|l| *l == label.as_str()).unwrap();
        let result = claim.as_ref().ok().map(|claim| {
            assert_eq!(claim.agent().unwrap().as_str(), AGENTS[at]);
            assert_eq!(claim.keyid(), KEYS[at].2);
            // With another key it never does.
            let other = &KEYS[(at + 1) % KEYS.len()].1;
            assert!(claim.verify(&context, other, provider(), policy).is_err());
            claim.verify(&context, &KEYS[at].1, provider(), policy)
        });
        results.push(matches!(result, Some(Ok(_))));
    }
    results
}

fn round_trip(input: &mut Input<'_>) {
    let mut head = request();
    head.headers
        .insert(HeaderName::ACCEPT, HeaderValue::from_static("*/*"));
    let count = 1 + input.choose(LABELS.len());
    // The components of each, with those that it endorses.
    let mut covered: Vec<u8> = Vec::new();
    let mut lifetimes = Vec::new();
    for at in 0..count {
        let flags = input.byte();
        let bits = input.byte();
        let lifetime = i64::from(input.u16());
        let agent = AgentUrl::parse(AGENTS[at]).unwrap();
        let label = Key::new(LABELS[at]).unwrap();
        let mut signature = BotSignature::new(label, agent, NOW, NOW + lifetime)
            .components(components(bits))
            .name_algorithm(flags & 1 != 0);
        let mut all = bits;
        if flags & 2 != 0 {
            signature = signature.nonce("abc");
        }
        if flags & 4 != 0 && at > 0 {
            let endorsed = usize::from(flags >> 4) % at;
            signature = signature.endorse(Key::new(LABELS[endorsed]).unwrap());
            all |= covered[endorsed];
        }
        let context = RequestContext::new(&head);
        let signed = signature.sign(&context, &*KEYS[at].0, provider());
        // The host is the one thing that must be covered.
        assert_eq!(signed.is_ok(), all & (2 | 16) != 0);
        let Ok(fields) = signed else { return };
        fields.append_to(&mut head.headers);
        covered.push(all);
        lifetimes.push(lifetime);
    }
    let policy = BotPolicy::new(NOW);
    assert_eq!(verified(&head, &policy), vec![true; count]);

    let later = i64::from(input.u16());
    let expected: Vec<bool> = lifetimes.iter().map(|time| later <= *time).collect();
    let policy = policy.with_now(NOW + later);
    assert_eq!(verified(&head, &policy), expected);

    let policy = policy.with_now(NOW);
    let change = input.byte() % 6;
    let expected: Vec<bool> = covered.iter().map(|bits| !covers(*bits, change)).collect();
    assert_eq!(verified(&changed(&head, change), &policy), expected);
}

fn answers(input: &mut Input<'_>) {
    let bits = input.byte();
    let nonce = std::str::from_utf8(input.short_field()).ok();
    let mut head = request();
    head.headers
        .insert(HeaderName::ACCEPT, HeaderValue::from_static("*/*"));
    let label = Key::new("one").unwrap();
    let wanted = components(bits);
    let Ok(asked) = accept_signature(label, wanted.iter().cloned(), nonce) else {
        // Something else than printable ASCII.
        assert!(!nonce.unwrap().bytes().all(|b| (0x20..0x7f).contains(&b)));
        return;
    };
    let mut headers = HeaderMap::new();
    headers.append(ACCEPT_SIGNATURE, asked);
    let asked = requested(&headers, &Config::new());
    let [(label, asked)] = asked.as_slice() else {
        panic!("{asked:?}");
    };
    let agent = AgentUrl::parse(AGENTS[0]).unwrap();
    let signature = BotSignature::new(Key::new("own").unwrap(), agent, NOW, NOW + 60)
        .components([ComponentId::derived(Derived::Authority)])
        .answer(label, asked, &*KEYS[0].0, provider())
        .unwrap();
    let context = RequestContext::new(&head);
    let fields = signature.sign(&context, &*KEYS[0].0, provider()).unwrap();
    fields.append_to(&mut head.headers);
    let policy = wanted
        .into_iter()
        .fold(BotPolicy::new(NOW), BotPolicy::with_required);
    assert_eq!(verified(&head, &policy), [true]);
    let claims = read(&RequestContext::new(&head), &policy).unwrap();
    let claim = claims[0].1.as_ref().unwrap();
    assert_eq!(claim.params().nonce(), nonce);
}

pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = AGENTS
        .iter()
        .chain(&["https://Bot.example:443/a/../k%65ys?v=2"])
        .map(|url| [&[0], url.as_bytes()].concat())
        .collect();
    let keyid = &KEYS[0].2;
    let input = format!(
        "one=(\"@authority\" \"signature-agent\";key=\"one\")\
         ;created=100;expires=200;keyid=\"{keyid}\";tag=\"web-bot-auth\"",
    );
    let legacy = input.replace(";key=\"one\"", "");
    for (flags, agent, input) in [
        (0, "one=\"https://bot.example/keys\"", &input),
        (1, "\"https://bot.example/keys\"", &legacy),
    ] {
        let mut seed = vec![1, flags, 0, 0, 0, 150];
        put_field(&mut seed, agent.as_bytes());
        put_field(&mut seed, input.as_bytes());
        put_field(&mut seed, b"one=:AAAA:");
        seeds.push(seed);
    }
    // Two agents, the second with the signature of the first.
    for change in 0..6 {
        let first = [2, 1, 0b01, 0b1111, 0, 60];
        let second = [0b110, 0b10_0010, 1, 0, 0, 90, change];
        seeds.push([&first[..], &second].concat());
    }
    for nonce in ["", "abc"] {
        let mut seed = vec![3, 0b10_0101];
        put_short_field(&mut seed, nonce.as_bytes());
        seeds.push(seed);
    }
    seeds
}
