//! `sec_bot_directory`: the key directories of agents and their cache,
//! `whitetext_security::web_bot_auth`
//! (draft-ietf-webbotauth-httpsig-protocol-01).
//!
//! The first byte chooses the mode.
//!
//! - Text: an arbitrary response. A directory that parses keeps the limits,
//!   finds its keys by their thumbprints only while they are valid, and
//!   writes a text that parses to the same keys. Nothing in it has a proof.
//! - Proofs: a directory that is signed with some of its keys. Those, and no
//!   others, can be passed on while the proof is valid, and none after a
//!   change to the body or for another host.
//! - Cache: a program of fetches, failures, insertions, also of directories
//!   that others passed on, removals and clock steps for URLs picked from a
//!   small set. After every step, keys are only there if the newest directory
//!   of the agent has them, a failure has not changed which are there (§6.10),
//!   and the bounds hold.

use std::collections::BTreeMap;

use crate::input::{Input, put_field};
use crate::sec_web_bot_auth::KEYS;
use whitetext_core::{Authority, HeaderName, HeaderValue, ResponseHead, StatusCode};
use whitetext_security::crypto::SigningKey;
use whitetext_security::crypto::rustcrypto::provider;
use whitetext_security::digest_fields::CONTENT_DIGEST;
use whitetext_security::signatures::{SIGNATURE, SIGNATURE_INPUT};
use whitetext_security::web_bot_auth::{
    AgentUrl, DIRECTORY_MEDIA_TYPE, DirectoryCache, DirectoryCacheOptions, DirectoryOptions, Fetch,
    KeyDirectory, Lookup, sign_directory,
};

/// The `sec_bot_directory` fuzz target.
pub fn sec_bot_directory(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 3 {
        0 => text(&mut input),
        1 => proofs(&mut input),
        _ => Cache::new(&mut input).run(&mut input),
    }
}

const WELL_KNOWN: &str = "https://bot.example/.well-known/http-message-signatures-directory";

fn agent(url: &str) -> AgentUrl {
    AgentUrl::parse(url).unwrap()
}

fn ok() -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::OK);
    let media_type = HeaderValue::from_static(DIRECTORY_MEDIA_TYPE);
    head.headers.insert(HeaderName::CONTENT_TYPE, media_type);
    head
}

/// The directory of those of [`KEYS`] whose bit is set.
fn directory(bits: u8) -> KeyDirectory {
    let keys = KEYS.iter().enumerate();
    let keys = keys.filter(|(at, _)| bits & (1 << at) != 0);
    KeyDirectory::new(provider(), keys.map(|(_, (_, jwk, _))| jwk.clone())).unwrap()
}

fn text(input: &mut Input<'_>) {
    let now = i64::from(input.u32());
    let options = DirectoryOptions::new().with_max_len(4096).with_max_keys(4);
    let mut head = ok();
    for name in [CONTENT_DIGEST, SIGNATURE_INPUT, SIGNATURE] {
        if let Ok(value) = HeaderValue::from_bytes(input.field()) {
            head.headers.insert(name, value);
        }
    }
    let body = input.rest();
    let anywhere = agent("https://bot.example/keys");
    let well_known = agent(WELL_KNOWN);
    let response =
        |agent: &AgentUrl| KeyDirectory::from_response(&head, body, agent, provider(), &options);
    let result = response(&anywhere);
    // It lacks those with another `kid`.
    let strict = response(&well_known);
    assert_eq!(result.is_ok(), strict.is_ok());
    let Ok(found) = result else { return };
    assert!(body.len() <= 4096 && found.keys().len() <= 4);
    for key in found.keys() {
        let thumbprint = key.jwk().thumbprint(provider()).unwrap();
        assert_eq!(key.thumbprint(), thumbprint);
        assert_eq!(key.proof(), None);
        let kid_fits = key.jwk().kid().is_none_or(|kid| kid == thumbprint);
        let there = |directory: &KeyDirectory| directory.keys().contains(key);
        assert_eq!(strict.as_ref().is_ok_and(there), kid_fits);
        let same = |other: &&_| {
            let other: &whitetext_security::web_bot_auth::DirectoryKey = other;
            other.thumbprint() == thumbprint && other.is_valid_at(now)
        };
        let valid = found.keys().iter().any(|other| same(&other));
        assert_eq!(found.get(&thumbprint, now).is_some(), valid);
    }
    let json = found.to_json();
    let again = KeyDirectory::parse(
        json.as_bytes(),
        &anywhere,
        provider(),
        &options.clone().with_max_len(usize::MAX),
    );
    assert_eq!(again, Ok(found));
    // Nobody signed it.
    let passed =
        KeyDirectory::from_redistributed(&head, body, &well_known, provider(), &options, now);
    assert!(passed.map_or(true, |directory| directory.is_empty()));
}

/// The response with `body` of the well-known URL, signed with `keys`.
fn signed<'a>(
    body: &[u8],
    keys: impl IntoIterator<Item = &'a dyn SigningKey>,
    created: i64,
    expires: i64,
) -> ResponseHead {
    let host = Authority::from_bytes(b"bot.example").unwrap();
    let proof = sign_directory(&host, body, keys, created, expires, provider()).unwrap();
    let mut head = ok();
    head.headers.insert(CONTENT_DIGEST, proof.content_digest);
    head.headers.insert(SIGNATURE_INPUT, proof.signature_input);
    head.headers.insert(SIGNATURE, proof.signature);
    head
}

fn proofs(input: &mut Input<'_>) {
    let published = directory(input.byte());
    // One at least.
    let signers = input.byte() % 15 + 1;
    let created = 1_800_000_000;
    let lifetime = i64::from(input.byte());
    let keys = KEYS.iter().enumerate();
    let keys = keys.filter(|(at, _)| signers & (1 << at) != 0);
    let mut body = published.to_json().into_bytes();
    let keys = keys.map(|(_, (key, ..))| &**key);
    let head = signed(&body, keys, created, created + lifetime);

    let options = DirectoryOptions::new();
    let take = |body: &[u8], url: &str, now: i64| {
        KeyDirectory::from_redistributed(&head, body, &agent(url), provider(), &options, now)
    };
    let now = created + i64::from(input.byte()) - 16;
    let passed = take(&body, WELL_KNOWN, now).unwrap();
    let is_valid = (created..=created + lifetime).contains(&now);
    for (at, (_, _, thumbprint)) in KEYS.iter().enumerate() {
        let is_there = published.get(thumbprint, now).is_some();
        let is_signed = signers & (1 << at) != 0;
        let passes = passed.get(thumbprint, now).is_some();
        assert_eq!(passes, is_there && is_signed && is_valid);
        // Not for longer than the proof says.
        assert!(passed.get(thumbprint, created + lifetime + 1).is_none());
    }
    // The cache takes only what is newer than what it has.
    let mut cache = DirectoryCache::new(DirectoryCacheOptions::new());
    let url = agent(WELL_KNOWN);
    assert_eq!(
        cache.insert_redistributed(&url, &passed, now),
        !passed.is_empty()
    );
    cache.insert(&url, directory(0), created + 1, created + 100);
    assert!(!cache.insert_redistributed(&url, &passed, now));

    let other = "https://bot.example.org/.well-known/http-message-signatures-directory";
    assert!(take(&body, other, now).unwrap().is_empty());
    assert!(take(&body, "https://bot.example/keys", now).is_err());
    let at = usize::from(input.u16()) % body.len();
    body[at] ^= 1 << input.choose(8);
    assert!(take(&body, WELL_KNOWN, now).is_err());
}

/// Two of these are one agent.
const URLS: [&str; 4] = [
    "https://bot.example/keys",
    "https://bot.example/keys?v=2",
    "https://bot.example/other",
    WELL_KNOWN,
];

/// The cache, next to what the newest directory of each agent has.
struct Cache {
    cache: DirectoryCache,
    agents: Vec<AgentUrl>,
    now: i64,
    /// The keys of the newest directory by identity, and when it was as it
    /// is.
    newest: BTreeMap<String, (i64, u8)>,
    /// Those under way, with the time when they were sent.
    fetches: Vec<(Fetch, i64)>,
    /// Whether nothing ever has to give way.
    is_large: bool,
    /// How many directories others may still pass on: signatures take most
    /// of the time.
    passes: u8,
}

/// How many directories and keys the small cache has room for.
const SMALL: (usize, usize) = (2, 3);
const LONGEST: u64 = 1000;

impl Cache {
    fn new(input: &mut Input<'_>) -> Self {
        let is_large = input.bool();
        let (directories, keys) = if is_large { (8, 64) } else { SMALL };
        let options = DirectoryCacheOptions::new()
            .with_capacity(directories, keys)
            .with_freshness(u64::from(input.byte()), LONGEST)
            .with_default_freshness(u64::from(input.byte()))
            .with_fetches_per_host(u32::MAX);
        Self {
            cache: DirectoryCache::new(options),
            agents: URLS.map(agent).into(),
            now: 1_800_000_000,
            newest: BTreeMap::new(),
            fetches: Vec::new(),
            is_large,
            passes: 2,
        }
    }

    fn run(mut self, input: &mut Input<'_>) {
        for _ in 0..64 {
            if input.is_empty() {
                break;
            }
            self.step(input);
            self.check();
        }
    }

    /// Which keys each URL has.
    fn keys(&self) -> Vec<u8> {
        let has = |agent: &AgentUrl| {
            KEYS.iter().enumerate().fold(0, |bits, (at, key)| {
                let is_there = self.cache.get(agent, &key.2, self.now).is_some();
                bits | u8::from(is_there) << at
            })
        };
        self.agents.iter().map(has).collect()
    }

    fn step(&mut self, input: &mut Input<'_>) {
        let op = input.byte() % 8;
        let at = input.choose(URLS.len());
        let agent = self.agents[at].clone();
        match op {
            0 => self.now += i64::from(input.u16()),
            1 => {
                let keyid = &KEYS[input.choose(KEYS.len())].2;
                let before = self.cache.get(&agent, keyid, self.now).cloned();
                match self.cache.lookup(&agent, keyid, self.now) {
                    Lookup::Key(key) => assert_eq!(Some(key), before),
                    Lookup::NoKey => assert!(before.is_none() && self.cache.has(&agent)),
                    Lookup::Failed => assert!(before.is_none()),
                    Lookup::Fetch => {}
                }
                // Nothing is fresh, nor put off, for longer.
                let later = self.now + LONGEST as i64;
                let lookup = self.cache.lookup(&agent, keyid, later);
                assert_eq!(lookup, Lookup::Fetch);
            }
            2 => {
                let fetch = self.cache.begin(&agent, self.now).unwrap();
                assert_eq!(
                    fetch.request().path.as_ref(),
                    Some(agent.uri().path_and_query())
                );
                self.fetches.push((fetch, self.now));
                if self.fetches.len() > 4 {
                    self.fetches.remove(0);
                }
            }
            3 => self.respond(input),
            4 => {
                if let Some((fetch, _)) = self.fetches.pop() {
                    let before = self.keys();
                    self.cache.fail(&fetch, provider(), self.now);
                    self.unchanged(&before);
                }
            }
            5 => {
                let bits = input.byte() % 16;
                let until = self.now + i64::from(input.byte());
                self.cache.insert(&agent, directory(bits), self.now, until);
                self.newest
                    .insert(agent.identity().into(), (self.now, bits));
            }
            6 => self.pass_on(input),
            _ => {
                self.cache.remove(&agent);
                assert!(!self.cache.has(&agent));
                self.newest.remove(agent.identity());
            }
        }
    }

    /// Inserts a signed directory of the well-known URL.
    fn pass_on(&mut self, input: &mut Input<'_>) {
        let url = agent(WELL_KNOWN);
        let bits = input.byte() % 16;
        let created = self.now - i64::from(input.byte());
        let Some(passes) = self.passes.checked_sub(1) else {
            return;
        };
        self.passes = passes;
        let body = directory(bits).to_json().into_bytes();
        let signers = KEYS.iter().map(|(key, ..)| &**key);
        let head = signed(&body, signers, created, created + 2 * LONGEST as i64);
        let options = DirectoryOptions::new();
        let passed =
            KeyDirectory::from_redistributed(&head, &body, &url, provider(), &options, self.now);
        let passed = passed.unwrap();
        let known = self.newest.get(url.identity()).map(|(at, _)| *at);
        let is_newest = bits != 0 && known.is_none_or(|known| known <= created);
        let is_taken = self.cache.insert_redistributed(&url, &passed, self.now);
        // In the small cache, what is newer may have given way.
        assert!(is_taken >= is_newest && (is_taken == is_newest || !self.is_large));
        if is_taken {
            self.newest.insert(url.identity().into(), (created, bits));
        }
        let other = agent("https://bot.example.org/.well-known/http-message-signatures-directory");
        assert!(!self.cache.insert_redistributed(&other, &passed, self.now));
    }

    /// A failure took no keys away, unless another entry had to give way.
    fn unchanged(&self, before: &[u8]) {
        if self.is_large {
            assert_eq!(self.keys(), before);
        }
    }

    fn respond(&mut self, input: &mut Input<'_>) {
        let which = input.choose(4);
        let kind = input.byte() % 6;
        let bits = input.byte() % 16;
        let age = input.byte();
        if which >= self.fetches.len() {
            return;
        }
        let (fetch, sent) = self.fetches.remove(which);
        let before = self.keys();
        let mut head = ok();
        if age != 0 {
            let value = format!("max-age={age}");
            let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
            head.headers.insert(HeaderName::CACHE_CONTROL, value);
        }
        let etag = HeaderValue::from_bytes(format!("\"{bits}\"").as_bytes()).unwrap();
        head.headers.insert(HeaderName::ETAG, etag);
        let mut body = directory(bits).to_json().into_bytes();
        match kind {
            3 => head.status = StatusCode::NOT_MODIFIED,
            4 => {
                head.status = StatusCode::SERVICE_UNAVAILABLE;
                let after = HeaderValue::from_u64(u64::from(age));
                head.headers.insert(HeaderName::RETRY_AFTER, after);
            }
            5 => body.truncate(body.len() - 1),
            _ => {}
        }
        let result = self
            .cache
            .finish(&fetch, &head, &body, provider(), self.now);
        match kind {
            4 | 5 => assert!(result.is_err()),
            // The directory was still the same when it was sent.
            3 if result.is_ok() => {
                if let Some((at, _)) = self.newest.get_mut(fetch.agent().identity()) {
                    *at = sent.max(*at);
                }
            }
            3 => {}
            _ => {
                assert!(result.is_ok());
                self.take(&fetch, sent, bits);
                return;
            }
        }
        self.unchanged(&before);
    }

    /// Notes the directory of `fetch`, if it is not older than what is there.
    fn take(&mut self, fetch: &Fetch, sent: i64, bits: u8) {
        let identity = fetch.agent().identity();
        let url = fetch.agent().uri().to_string();
        let at = self.agents.iter().position(|a| a.uri().to_string() == url);
        let is_taken = self.keys()[at.unwrap()] == bits && self.cache.has(fetch.agent());
        let known = self.newest.get(identity).map(|(at, _)| *at);
        if known.is_none_or(|known| known <= sent) {
            assert!(is_taken || !self.is_large);
            self.newest.insert(identity.into(), (sent, bits));
        } else if !self.is_large
            && let Some((_, keys)) = self.newest.get_mut(identity)
        {
            // The newer one may have given way, so that this one counts.
            *keys |= bits;
        }
    }

    fn check(&self) {
        let keys = self.keys();
        for (agent, keys) in self.agents.iter().zip(&keys) {
            let newest = self.newest.get(agent.identity());
            let newest = newest.map_or(0, |(_, bits)| *bits);
            assert_eq!(keys & !newest, 0, "a key that was removed");
        }
        if !self.is_large {
            assert!(self.cache.len() <= SMALL.0);
            let count: u32 = keys.iter().map(|bits| bits.count_ones()).sum();
            // One directory is kept even if it is too large.
            assert!(count as usize <= SMALL.1.max(KEYS.len()));
        }
    }
}

pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for body in [
        directory(0b11).to_json(),
        format!(r#"{{"keys":[{}]}}"#, crate::sec_jwk::KEYS.join(",")),
    ] {
        let mut seed = vec![0, 0, 0, 0, 1];
        put_field(&mut seed, b"sha-256=:AAAA:");
        put_field(&mut seed, b"key0=()");
        put_field(&mut seed, b"key0=:AAAA:");
        seed.extend(body.into_bytes());
        seeds.push(seed);
    }
    // Three keys, of which two sign and one that is not there.
    seeds.push(vec![1, 0b0111, 0b1010, 60, 20, 0, 9, 3]);
    seeds.push(vec![1, 0b1, 0, 60, 200, 0, 0, 0]);
    for is_large in [0, 1] {
        let mut seed = vec![2, is_large, 60, 100];
        // Fetched, looked up, stale, not to be had, and fetched again.
        seed.extend([2, 0, 3, 0, 0, 0, 0b11, 200]);
        seed.extend([1, 0, 1, 0, 0, 1, 0]);
        seed.extend([2, 0, 3, 0, 0, 4, 0, 9]);
        seed.extend([2, 0, 4, 0, 1, 0, 0]);
        seed.extend([2, 1, 2, 0, 3, 0, 1, 0, 0b101, 0]);
        seed.extend([3, 0, 0, 3, 0, 0, 5, 3, 0b1000, 5, 6, 0, 0b110, 9, 7, 0]);
        seeds.push(seed);
    }
    seeds
}
