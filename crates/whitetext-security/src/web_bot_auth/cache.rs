//! A cache of key directories, and when to fetch them (§4.4, §6.10,
//! Appendix C.3 to C.5).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use core::fmt;

use whitetext_core::cache::{CacheOptions, CachePolicy, Revalidation};
use whitetext_core::date::HttpDate;
use whitetext_core::header::{HeaderName, HeaderValue};
use whitetext_core::{HeaderMap, Method, RequestHead, ResponseHead, StatusCode};

use super::{AgentUrl, DIRECTORY_MEDIA_TYPE, DirectoryError, DirectoryOptions, KeyDirectory};
use crate::crypto::CryptoProvider;
use crate::jwk::Jwk;

/// The fields of a response that say how long it is good for and whether it
/// is still the same.
const KEPT: [HeaderName; 6] = [
    HeaderName::AGE,
    HeaderName::CACHE_CONTROL,
    HeaderName::DATE,
    HeaderName::ETAG,
    HeaderName::EXPIRES,
    HeaderName::LAST_MODIFIED,
];
/// The longest of these fields that is kept, in bytes.
const MAX_FIELD: usize = 512;
/// The shortest time between two attempts after a failure, in seconds.
const MIN_BACKOFF: u64 = 5;
/// How long the fetches of a host are counted, in seconds.
const WINDOW: i64 = 60;

/// How a [`DirectoryCache`] keeps directories. All times are in seconds.
#[derive(Clone, Debug)]
pub struct DirectoryCacheOptions {
    max_directories: usize,
    max_keys: usize,
    min_fresh: u64,
    default_fresh: u64,
    max_fresh: u64,
    max_backoff: u64,
    fetches_per_host: u32,
    directory: DirectoryOptions,
}

impl Default for DirectoryCacheOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl DirectoryCacheOptions {
    /// Up to 1024 directories, each fresh for a minute at least and a day at
    /// most, and for an hour if its response does not say; up to 5 minutes
    /// between attempts to fetch one again, and 60 fetches from a host in a
    /// minute.
    pub fn new() -> Self {
        Self {
            max_directories: 1024,
            max_keys: 8192,
            min_fresh: 60,
            default_fresh: 60 * 60,
            max_fresh: 24 * 60 * 60,
            max_backoff: 5 * 60,
            fetches_per_host: 60,
            directory: DirectoryOptions::new(),
        }
    }

    /// How many directories are kept, and URLs that had none, and how many
    /// keys they have together. The one that was not used for the longest
    /// time gives way, first of those without keys. A key takes a few hundred
    /// bytes, but its text can be as long as a directory may be
    /// ([`with_directory`](Self::with_directory)).
    pub fn with_capacity(mut self, directories: usize, keys: usize) -> Self {
        self.max_directories = directories.max(1);
        self.max_keys = keys;
        self
    }

    /// The shortest and the longest time that a directory is fresh, whatever
    /// its response says. A key that was removed from a directory still
    /// verifies until then (§5.5.2). The shortest one is also the time
    /// between two fetches because of a key that is not there.
    pub fn with_freshness(mut self, min: u64, max: u64) -> Self {
        self.min_fresh = min;
        self.max_fresh = max.max(min);
        self
    }

    /// How long a directory is fresh whose response does not say.
    pub fn with_default_freshness(mut self, seconds: u64) -> Self {
        self.default_fresh = seconds;
        self
    }

    /// The longest time between two attempts to fetch a directory after
    /// failures, unless `Retry-After` asks for more. The draft has at most
    /// five minutes (Appendix C.5).
    pub fn with_max_backoff(mut self, seconds: u64) -> Self {
        self.max_backoff = seconds.max(MIN_BACKOFF);
        self
    }

    /// How many fetches there may be from a host in a minute, whatever the
    /// ports are. Anyone can name any URL in a request, and have the server
    /// fetch it.
    pub fn with_fetches_per_host(mut self, fetches: u32) -> Self {
        self.fetches_per_host = fetches;
        self
    }

    /// What to accept as a directory.
    pub fn with_directory(mut self, options: DirectoryOptions) -> Self {
        self.directory = options;
        self
    }

    /// What is accepted as a directory.
    pub fn directory(&self) -> &DirectoryOptions {
        &self.directory
    }
}

/// What a [`DirectoryCache`] knows of a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// The URL provides this key.
    Key(Jwk),
    /// The directory should be fetched ([`DirectoryCache::begin`]).
    Fetch,
    /// The URL does not provide the key.
    NoKey,
    /// The directory could not be had a short time ago. If there is an older
    /// one, it does not have the key.
    Failed,
}

/// A directory that is being fetched ([`DirectoryCache::begin`]).
#[derive(Clone, Debug)]
pub struct Fetch {
    agent: AgentUrl,
    request: RequestHead,
    sent: i64,
}

impl Fetch {
    /// The agent whose directory it is.
    pub fn agent(&self) -> &AgentUrl {
        &self.agent
    }

    /// The request, which has no content.
    pub fn request(&self) -> &RequestHead {
        &self.request
    }

    fn is_conditional(&self) -> bool {
        let headers = &self.request.headers;
        headers.contains(HeaderName::IF_NONE_MATCH)
            || headers.contains(HeaderName::IF_MODIFIED_SINCE)
    }
}

/// The directories of agents, by their URLs.
///
/// It is told the time and the responses, and does no I/O. For a signature,
/// [`lookup`](Self::lookup) finds the key or says that the directory is to be
/// fetched. Then [`begin`](Self::begin) gives the request, and
/// [`finish`](Self::finish) takes the response, or [`fail`](Self::fail) if
/// there is none; [`get`](Self::get) finds the key afterwards. The caller
/// does not follow redirects, bounds the time and the size of the response,
/// connects only to addresses that are not in its own network, and does not
/// fetch the same URL twice at the same time (§6.7, Appendix C.3).
///
/// A directory that was fetched replaces the one before, with the keys that
/// it no longer has. One that could not be fetched changes nothing, so that
/// the keys from before stay in use also after they are stale (§6.10).
#[derive(Clone)]
pub struct DirectoryCache {
    options: DirectoryCacheOptions,
    /// By the URL that is fetched, with its query: what one query leads to
    /// must not keep that of another from being fetched.
    entries: BTreeMap<String, Entry>,
    /// The fetches from each host since a time.
    hosts: BTreeMap<String, (i64, u32)>,
    /// Counts up with each use of an entry.
    uses: u64,
}

#[derive(Clone)]
struct Entry {
    identity: String,
    directory: Option<KeyDirectory>,
    /// When the directory was as it is here (§4.4).
    produced: i64,
    fresh_until: i64,
    policy: Option<CachePolicy>,
    failures: u32,
    /// No attempt before then.
    retry_at: i64,
    used: u64,
}

impl Entry {
    fn key(&self, keyid: &str, now: i64) -> Option<&Jwk> {
        self.directory.as_ref()?.get(keyid, now)
    }

    /// Drops the keys that `newer`, a directory of the same agent, lacks. The
    /// one here is then to be fetched again.
    fn keep_common(&mut self, newer: &KeyDirectory) {
        if self
            .directory
            .as_mut()
            .is_some_and(|d| d.keep_common(newer))
        {
            self.fresh_until = i64::MIN;
            self.policy = None;
        }
    }

    fn keys(&self) -> usize {
        self.directory.as_ref().map_or(0, |d| d.keys().len())
    }
}

impl fmt::Debug for DirectoryCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectoryCache")
            .field("options", &self.options)
            .field("directories", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl DirectoryCache {
    /// An empty cache.
    pub fn new(options: DirectoryCacheOptions) -> Self {
        Self {
            options,
            entries: BTreeMap::new(),
            hosts: BTreeMap::new(),
            uses: 0,
        }
    }

    /// The options.
    pub fn options(&self) -> &DirectoryCacheOptions {
        &self.options
    }

    /// What is known at `now`, in seconds since the Unix epoch, of the key
    /// with the thumbprint `keyid` at the URL of `agent`.
    pub fn lookup(&mut self, agent: &AgentUrl, keyid: &str, now: i64) -> Lookup {
        self.uses += 1;
        let Some(entry) = self.entries.get_mut(&agent.uri().to_string()) else {
            return Lookup::Fetch;
        };
        entry.used = self.uses;
        let key = entry.key(keyid, now);
        let is_fresh = entry.directory.is_some() && now < entry.fresh_until;
        // A new key may be there already, but not everyone who names one that
        // is not may have the directory fetched.
        let is_settled = match key {
            Some(_) => is_fresh,
            None => is_fresh && now < later(entry.produced, self.options.min_fresh),
        };
        if !is_settled && now >= entry.retry_at {
            return Lookup::Fetch;
        }
        match key {
            Some(key) => Lookup::Key(key.clone()),
            None if is_settled => Lookup::NoKey,
            None => Lookup::Failed,
        }
    }

    /// The key with the thumbprint `keyid` at the URL of `agent`, also if the
    /// directory is stale: after an attempt to fetch it, whether that failed
    /// or not.
    pub fn get(&self, agent: &AgentUrl, keyid: &str, now: i64) -> Option<&Jwk> {
        self.entries.get(&agent.uri().to_string())?.key(keyid, now)
    }

    /// Whether there is a directory of the URL of `agent`, fresh or not.
    pub fn has(&self, agent: &AgentUrl) -> bool {
        let entry = self.entries.get(&agent.uri().to_string());
        entry.is_some_and(|entry| entry.directory.is_some())
    }

    /// Fetches the directory of `agent`, with a request that is sent at `now`.
    /// `None` if there were too many to its host.
    pub fn begin(&mut self, agent: &AgentUrl, now: i64) -> Option<Fetch> {
        if !self.count(agent, now) {
            return None;
        }
        let mut head = RequestHead::from_uri(Method::GET, agent.uri().clone());
        let accept = if agent.is_well_known() {
            HeaderValue::from_static(DIRECTORY_MEDIA_TYPE)
        } else {
            HeaderValue::from_static(concat!(
                "application/http-message-signatures-directory+json, ",
                "application/jwk-set+json, application/json;q=0.9"
            ))
        };
        head.headers.insert(HeaderName::ACCEPT, accept);
        let entry = self.entries.get(&agent.uri().to_string());
        let policy = entry.and_then(|entry| entry.policy.as_ref());
        Some(Fetch {
            agent: agent.clone(),
            request: match policy {
                Some(policy) => policy.revalidation_request(&head),
                None => head,
            },
            sent: now,
        })
    }

    /// Counts a fetch from the host of `agent`. Tells whether it may be.
    fn count(&mut self, agent: &AgentUrl, now: i64) -> bool {
        let is_over = |since: i64| now < since || now - since >= WINDOW;
        let host = agent.host();
        if !self.hosts.contains_key(host) && self.hosts.len() >= self.options.max_directories {
            self.hosts.retain(|_, (since, _)| !is_over(*since));
            // Whoever names many hosts must not keep others from being
            // fetched. The host with the fewest fetches is forgotten, so that
            // it takes many of them to have one forgotten that has some.
            if self.hosts.len() >= self.options.max_directories {
                let fewest = self.hosts.iter();
                let fewest = fewest.min_by_key(|(_, (since, fetches))| (*fetches, *since));
                if let Some(host) = fewest.map(|(host, _)| host.clone()) {
                    self.hosts.remove(&host);
                }
            }
        }
        let (since, fetches) = self.hosts.entry(host.into()).or_insert((now, 0));
        if is_over(*since) {
            (*since, *fetches) = (now, 0);
        }
        *fetches = fetches.saturating_add(1);
        *fetches <= self.options.fetches_per_host
    }

    /// Takes the `response` with `body` to `fetch`, which came at `now`. The
    /// caller has removed content codings from `body`.
    ///
    /// Anything but a directory counts as a failure and leaves the keys as
    /// they are.
    pub fn finish(
        &mut self,
        fetch: &Fetch,
        response: &ResponseHead,
        body: &[u8],
        provider: &CryptoProvider,
        now: i64,
    ) -> Result<(), DirectoryError> {
        let head = kept(response);
        let time = HttpDate::from_unix_secs(now);
        let times = HttpDate::from_unix_secs(fetch.sent).zip(time);
        let Fetch { agent, request, .. } = fetch;
        if response.status == StatusCode::NOT_MODIFIED
            && fetch.is_conditional()
            && let Some((sent, received)) = times
            && let Some(entry) = self.entries.get_mut(&agent.uri().to_string())
            && let Some(policy) = &entry.policy
            && let Revalidation::NotModified(policy) =
                policy.after_revalidation(request, &head, sent, received)
        {
            entry.fresh_until = later(now, self.options.fresh(&policy, received));
            entry.policy = Some(policy);
            entry.produced = entry.produced.max(fetch.sent);
            (entry.failures, entry.retry_at) = (0, i64::MIN);
            return Ok(());
        }
        let options = &self.options.directory;
        match KeyDirectory::from_response(response, body, agent, provider, options) {
            Ok(directory) => {
                let policy = times.map(|(sent, received)| {
                    CachePolicy::new(&CacheOptions::shared(), request, &head, sent, received)
                });
                let fresh = match (&policy, time) {
                    (Some(policy), Some(now)) => self.options.fresh(policy, now),
                    _ => self.options.min_fresh,
                };
                self.store(agent, directory, fetch.sent, later(now, fresh), policy);
                Ok(())
            }
            Err(error) => {
                let wait = response
                    .headers
                    .get(HeaderName::RETRY_AFTER)
                    .and_then(|value| retry_after_secs(value, time?));
                self.put_off(agent, provider, now, wait);
                Err(error)
            }
        }
    }

    /// Takes note that `fetch` got no response by `now`.
    pub fn fail(&mut self, fetch: &Fetch, provider: &CryptoProvider, now: i64) {
        self.put_off(&fetch.agent, provider, now, None);
    }

    /// Puts the next attempt off, each time for longer, or for as long as the
    /// server says.
    fn put_off(
        &mut self,
        agent: &AgentUrl,
        provider: &CryptoProvider,
        now: i64,
        wait: Option<u64>,
    ) {
        let (max_backoff, max_fresh) = (self.options.max_backoff, self.options.max_fresh);
        let entry = self.entry(agent);
        entry.failures = entry.failures.saturating_add(1);
        let doubled = MIN_BACKOFF.saturating_mul(1 << (entry.failures - 1).min(16));
        let longest = doubled.min(max_backoff);
        // Without a random source, everyone comes back at the same time.
        let mut random = [0; 4];
        let _ = provider.random.fill(&mut random);
        let jitter = u64::from(u32::from_le_bytes(random)) % (longest / 2 + 1);
        let backoff = longest - jitter;
        let wait = wait.map_or(backoff, |wait| wait.min(max_fresh).max(backoff));
        entry.retry_at = later(now, wait);
        self.evict();
    }

    /// Takes the `directory` of `agent` that the caller had fetched in
    /// another way at the time `fetched`, and which is fresh until
    /// `fresh_until`; [`i64::MAX`] has it never fetched again for a key that
    /// it has. One from a list that others made is not for this method, but
    /// for [`insert_redistributed`](Self::insert_redistributed).
    pub fn insert(
        &mut self,
        agent: &AgentUrl,
        directory: KeyDirectory,
        fetched: i64,
        fresh_until: i64,
    ) {
        self.store(agent, directory, fetched, fresh_until, None);
    }

    /// Takes the `directory` of `agent` that others passed on, from
    /// [`KeyDirectory::from_redistributed`] for the same agent, which says
    /// whom to trust with that. It counts as fetched when it was signed
    /// (§4.4), and is fresh from `now` on for as long as the options let one
    /// be. Its keys can be used until their signatures expire if it cannot be
    /// fetched again then. Tells whether it was taken: not without such keys,
    /// or if the directory that is there is newer.
    pub fn insert_redistributed(
        &mut self,
        agent: &AgentUrl,
        directory: &KeyDirectory,
        now: i64,
    ) -> bool {
        if !directory.is_proven_for(agent) {
            return false;
        }
        let proofs = || directory.keys().iter().filter_map(|key| key.proof());
        let (Some(produced), Some(expires)) = (
            proofs().map(|proof| proof.created).min(),
            proofs().map(|proof| proof.expires).min(),
        ) else {
            return false;
        };
        // A key that the URL no longer provides must not stay for as long as
        // its signature is valid.
        let fresh_until = expires.min(later(now, self.options.max_fresh));
        self.store(agent, directory.clone(), produced, fresh_until, None)
    }

    /// Replaces the directory of `agent`, unless that is newer.
    fn store(
        &mut self,
        agent: &AgentUrl,
        directory: KeyDirectory,
        produced: i64,
        fresh_until: i64,
        policy: Option<CachePolicy>,
    ) -> bool {
        let identity = agent.identity();
        // Other queries lead to the same agent, whose newest keys count.
        let is_newer = |entry: &Entry| entry.directory.is_some() && entry.produced > produced;
        let mut same = self.entries.values().filter(|e| e.identity == identity);
        if same.any(is_newer) {
            return false;
        }
        let url = agent.uri().to_string();
        for (_, entry) in self
            .entries
            .iter_mut()
            .filter(|(key, entry)| entry.identity == identity && **key != url)
        {
            entry.keep_common(&directory);
        }
        let entry = self.entry(agent);
        entry.directory = Some(directory);
        entry.produced = produced;
        entry.fresh_until = fresh_until;
        entry.policy = policy;
        entry.failures = 0;
        entry.retry_at = i64::MIN;
        self.evict();
        true
    }

    /// The entry of `agent`, as the one that was used last.
    fn entry(&mut self, agent: &AgentUrl) -> &mut Entry {
        self.uses += 1;
        let entry = self.entries.entry(agent.uri().to_string());
        let entry = entry.or_insert_with(|| Entry {
            identity: agent.identity().into(),
            directory: None,
            produced: i64::MIN,
            fresh_until: i64::MIN,
            policy: None,
            failures: 0,
            retry_at: i64::MIN,
            used: 0,
        });
        entry.used = self.uses;
        entry
    }

    /// Makes room for the entry that was used last.
    fn evict(&mut self) {
        let mut keys: usize = self.entries.values().map(Entry::keys).sum();
        loop {
            let is_full = self.entries.len() > self.options.max_directories;
            if !is_full && keys <= self.options.max_keys {
                return;
            }
            let last = self.uses;
            // Those without keys make no room for keys.
            let oldest = self
                .entries
                .iter()
                .filter(|(_, entry)| entry.used != last && (is_full || entry.keys() > 0))
                .min_by_key(|(_, entry)| (entry.keys() > 0, entry.used));
            let Some((url, entry)) = oldest else {
                return;
            };
            keys -= entry.keys();
            let url = url.clone();
            self.entries.remove(&url);
        }
    }

    /// Forgets what is known of the identity of `agent`.
    pub fn remove(&mut self, agent: &AgentUrl) {
        self.entries
            .retain(|_, entry| entry.identity != agent.identity());
    }

    /// How many directories are kept, with the URLs that had none.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is kept.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl DirectoryCacheOptions {
    /// For how long from `now` the response of `policy` is fresh.
    fn fresh(&self, policy: &CachePolicy, now: HttpDate) -> u64 {
        let headers = &policy.head().headers;
        let says =
            headers.contains(HeaderName::CACHE_CONTROL) || headers.contains(HeaderName::EXPIRES);
        let fresh = match says {
            true => policy.freshness_lifetime().saturating_sub(policy.age(now)),
            false => self.default_fresh,
        };
        fresh.clamp(self.min_fresh, self.max_fresh)
    }
}

/// The head of `response` without all that the cache has no use for.
fn kept(response: &ResponseHead) -> ResponseHead {
    let mut headers = HeaderMap::new();
    for name in KEPT {
        for value in response.headers.get_all(&name) {
            if value.as_bytes().len() <= MAX_FIELD {
                headers.append(name.clone(), value.clone());
            }
        }
    }
    let mut head = ResponseHead::new(response.status);
    head.headers = headers;
    head
}

/// The seconds of `Retry-After` (RFC 9110 §10.2.3).
fn retry_after_secs(value: &HeaderValue, now: HttpDate) -> Option<u64> {
    if let Ok(seconds) = whitetext_core::cache::parse_delta_seconds(value.as_bytes()) {
        return Some(seconds);
    }
    let date = HttpDate::parse_at(value.as_bytes(), now).ok()?;
    u64::try_from(date.unix_secs().saturating_sub(now.unix_secs())).ok()
}

/// `seconds` after `time`.
fn later(time: i64, seconds: u64) -> i64 {
    time.saturating_add(i64::try_from(seconds).unwrap_or(i64::MAX))
}
