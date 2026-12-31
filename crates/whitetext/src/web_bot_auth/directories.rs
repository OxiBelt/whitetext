//! Fetching the key directories that signatures name.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use browntls::ClientConfig;
use tokio::sync::watch;
use whitetext_core::{HeaderName, Request, StatusCode};
use whitetext_security::crypto::CryptoProvider;
use whitetext_security::jwk::Jwk;
use whitetext_security::web_bot_auth::{
    AgentUrl, DirectoryCache, DirectoryCacheOptions, DirectoryError, Fetch, KeyDirectory, Lookup,
};

use crate::body::Body;
use crate::client::{Client, is_public_address};
use crate::clock;

type Allow = Arc<dyn Fn(&AgentUrl) -> bool + Send + Sync>;

/// The key directories of agents, fetched when they are needed and kept.
///
/// Clones share them. The URLs come from requests that nobody has verified
/// yet, so that every fetch is bounded (§6.7 of the draft):
///
/// - it goes over TLS to public addresses only
///   ([`is_public_address`]) and follows no redirect;
/// - it takes at most 5 seconds, 64 KiB and 64 keys;
/// - there is one at a time for a URL, on which all wait, at most 4 for a
///   host and 64 in all, and at most 60 from a host in a minute. When there
///   are more, the signature stays unverified. A quarter of those in all is
///   for agents whose directory was fetched before;
/// - what was fetched is kept as its response says, for a minute at least and
///   a day at most, and a failure for up to 5 minutes. Keys that are there
///   stay in use when their directory cannot be fetched again.
///
/// Within these bounds, someone who names many hosts that are slow to answer
/// can take up all fetches, a few of them in a second. New agents then stay
/// unverified for that time. A server that refuses unverified requests should
/// know its agents: [`allow_agents`](DirectoriesBuilder::allow_agents).
///
/// ```no_run
/// # #[cfg(feature = "rustcrypto")]
/// # async fn run(
/// #     tls: whitetext::tls::browntls::ClientConfig,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::security::web_bot_auth::AgentUrl;
/// use whitetext::web_bot_auth::Directories;
///
/// let directories = Directories::builder(provider(), tls).build();
/// let agent = AgentUrl::parse("https://bot.example/keys")?;
/// let keyid = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";
/// match directories.key(&agent, keyid).await {
///     Ok(key) => println!("{agent} provides {:?}", key.alg()),
///     Err(why) => println!("unknown: {why}"),
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Directories {
    inner: Arc<Inner>,
}

struct Inner {
    provider: &'static CryptoProvider,
    client: Client,
    timeout: Duration,
    max_fetches: usize,
    max_fetches_per_host: usize,
    allow: Option<Allow>,
    state: Mutex<State>,
}

struct State {
    cache: DirectoryCache,
    /// The fetches that are under way, by their URLs.
    fetches: HashMap<String, Running>,
}

struct Running {
    host: String,
    /// Closed when the fetch is over.
    done: watch::Receiver<()>,
}

/// Why it is not known whether an agent has a key.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUnavailable {
    /// The agent is not one whose directory may be fetched
    /// ([`DirectoriesBuilder::allow_agents`]).
    NotAllowed,
    /// The directory of the agent does not have the key, or no longer.
    NoKey,
    /// The directory could not be fetched, now or a short time ago.
    Failed,
    /// There are too many fetches, in all or from the host.
    Busy,
}

impl fmt::Display for KeyUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotAllowed => "the directory of the agent may not be fetched",
            Self::NoKey => "the agent does not provide the key",
            Self::Failed => "the directory of the agent could not be fetched",
            Self::Busy => "too many key directories are being fetched",
        })
    }
}

impl std::error::Error for KeyUnavailable {}

/// The settings of [`Directories`].
pub struct DirectoriesBuilder {
    provider: &'static CryptoProvider,
    client: crate::client::Builder,
    cache: DirectoryCacheOptions,
    timeout: Duration,
    max_fetches: usize,
    max_fetches_per_host: usize,
    allow: Option<Allow>,
}

impl fmt::Debug for DirectoriesBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectoriesBuilder")
            .field("cache", &self.cache)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl DirectoriesBuilder {
    /// How directories are kept and what is accepted as one.
    pub fn cache(mut self, options: DirectoryCacheOptions) -> Self {
        self.cache = options;
        self
    }

    /// How long a fetch may take, from looking up the host to the end of the
    /// response (default 5 seconds). The request whose signature needs the
    /// directory waits for it.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// How many fetches there can be at the same time, in all (default 64)
    /// and from one host (default 4).
    pub fn max_fetches(mut self, all: usize, per_host: usize) -> Self {
        self.max_fetches = all;
        self.max_fetches_per_host = per_host;
        self
    }

    /// Fetches only the directories of agents that `allow` returns true for
    /// (by default of all). With a list of known agents, nobody can have
    /// other URLs fetched. Directories that the caller inserts are not
    /// concerned.
    pub fn allow_agents(
        mut self,
        allow: impl Fn(&AgentUrl) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.allow = Some(Arc::new(allow));
        self
    }

    /// Connects only to addresses that `allow` returns true for, in the place
    /// of [`is_public_address`]. Any address that it lets through besides can
    /// be reached by whoever sends a request.
    pub fn allow_addresses(
        mut self,
        allow: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.client = self.client.allow_addresses(allow);
        self
    }

    /// The settings as [`Directories`] without any directory yet.
    pub fn build(self) -> Directories {
        Directories {
            inner: Arc::new(Inner {
                provider: self.provider,
                client: self.client.connect_timeout(Some(self.timeout)).build(),
                timeout: self.timeout,
                max_fetches: self.max_fetches,
                max_fetches_per_host: self.max_fetches_per_host,
                allow: self.allow,
                state: Mutex::new(State {
                    cache: DirectoryCache::new(self.cache),
                    fetches: HashMap::new(),
                }),
            }),
        }
    }
}

impl fmt::Debug for Directories {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Directories").finish_non_exhaustive()
    }
}

/// What to do about a key that is not there.
enum Step {
    Wait(watch::Receiver<()>),
    Done(Result<Jwk, KeyUnavailable>),
}

impl Directories {
    /// Directories that are fetched with `tls`, whose roots say which
    /// certificates to trust. `provider` computes the thumbprints of keys.
    pub fn builder(provider: &'static CryptoProvider, tls: ClientConfig) -> DirectoriesBuilder {
        DirectoriesBuilder {
            provider,
            client: Client::builder()
                .tls(tls)
                .allow_addresses(is_public_address)
                .idle_timeout(Duration::from_secs(5))
                .max_idle_per_host(1),
            cache: DirectoryCacheOptions::new(),
            timeout: Duration::from_secs(5),
            max_fetches: 64,
            max_fetches_per_host: 4,
            allow: None,
        }
    }

    /// The key with the thumbprint `keyid` that `agent` provides. Fetches its
    /// directory if it is not there or not fresh, and waits for that.
    pub async fn key(&self, agent: &AgentUrl, keyid: &str) -> Result<Jwk, KeyUnavailable> {
        match self.step(agent, keyid) {
            Step::Done(result) => result,
            Step::Wait(mut done) => {
                // The sender never sends, but goes away with its task.
                let _ = done.changed().await;
                let mut state = self.lock();
                let now = now();
                if let Some(key) = state.cache.get(agent, keyid, now) {
                    return Ok(key.clone());
                }
                // One from before does not say what the URL has now.
                Err(match state.cache.lookup(agent, keyid, now) {
                    Lookup::Failed => KeyUnavailable::Failed,
                    _ if state.cache.has(agent) => KeyUnavailable::NoKey,
                    _ => KeyUnavailable::Failed,
                })
            }
        }
    }

    /// Takes the `directory` of `agent`, which the caller fetched itself in
    /// some other way a moment ago, or has from the agent. It is fetched again
    /// when `fresh_for` is over, or never while it has the key if that is
    /// `None`.
    pub fn insert(&self, agent: &AgentUrl, directory: KeyDirectory, fresh_for: Option<Duration>) {
        let now = now();
        let fresh_until = fresh_for.map_or(i64::MAX, |time| {
            now.saturating_add(i64::try_from(time.as_secs()).unwrap_or(i64::MAX))
        });
        self.lock().cache.insert(agent, directory, now, fresh_until);
    }

    /// Takes the `directory` of `agent` that someone else passed on. The
    /// proofs in it do not show that the host of the agent made it:
    /// [`KeyDirectory::from_redistributed`] says whom to take one from. Tells
    /// whether it was taken ([`DirectoryCache::insert_redistributed`]).
    pub fn insert_redistributed(&self, agent: &AgentUrl, directory: &KeyDirectory) -> bool {
        self.lock()
            .cache
            .insert_redistributed(agent, directory, now())
    }

    /// Forgets the directory of `agent`.
    pub fn remove(&self, agent: &AgentUrl) {
        self.lock().cache.remove(agent);
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Finds the key, or the fetch to wait for, which starts if there is none.
    fn step(&self, agent: &AgentUrl, keyid: &str) -> Step {
        let now = now();
        let mut state = self.lock();
        match state.cache.lookup(agent, keyid, now) {
            Lookup::Key(key) => return Step::Done(Ok(key)),
            Lookup::NoKey => return Step::Done(Err(KeyUnavailable::NoKey)),
            Lookup::Failed => return Step::Done(Err(KeyUnavailable::Failed)),
            Lookup::Fetch => {}
        }
        let url = agent.uri().to_string();
        if let Some(running) = state.fetches.get(&url) {
            return Step::Wait(running.done.clone());
        }
        // The key from before, if there is one, while there is no better.
        let stale = |state: &State, why| {
            let key = state.cache.get(agent, keyid, now);
            Step::Done(key.cloned().ok_or(why))
        };
        if self.inner.allow.as_ref().is_some_and(|allow| !allow(agent)) {
            return stale(&state, KeyUnavailable::NotAllowed);
        }
        let host = agent.host().to_owned();
        let of_host = state.fetches.values().filter(|f| f.host == host).count();
        // Anyone can name URLs that are not known yet.
        let reserved = match state.cache.has(agent) {
            true => 0,
            false => self.inner.max_fetches / 4,
        };
        if state.fetches.len() >= self.inner.max_fetches - reserved
            || of_host >= self.inner.max_fetches_per_host
        {
            return stale(&state, KeyUnavailable::Busy);
        }
        let Some(fetch) = state.cache.begin(agent, now) else {
            return stale(&state, KeyUnavailable::Busy);
        };
        let (running, done) = watch::channel(());
        let waits = done.clone();
        state.fetches.insert(url.clone(), Running { host, done });
        let fetching = Fetching {
            directories: self.clone(),
            url,
            _running: running,
        };
        // A task of its own, since others may wait for it when the request
        // that it is for is gone.
        tokio::spawn(async move {
            fetching.run(fetch).await;
        });
        Step::Wait(waits)
    }
}

/// A fetch that is under way until this is dropped.
struct Fetching {
    directories: Directories,
    url: String,
    _running: watch::Sender<()>,
}

impl Drop for Fetching {
    fn drop(&mut self) {
        // Before the sender is dropped, and those who wait look again.
        self.directories.lock().fetches.remove(&self.url);
    }
}

impl Fetching {
    async fn run(&self, fetch: Fetch) {
        let inner = &self.directories.inner;
        let response = tokio::time::timeout(inner.timeout, self.receive(&fetch)).await;
        let mut state = self.directories.lock();
        match response {
            Ok(Some((head, body))) => {
                // What went wrong is up to the agent.
                let _: Result<(), DirectoryError> =
                    state
                        .cache
                        .finish(&fetch, &head, &body, inner.provider, now());
            }
            _ => state.cache.fail(&fetch, inner.provider, now()),
        }
    }

    async fn receive(&self, fetch: &Fetch) -> Option<(whitetext_core::ResponseHead, Vec<u8>)> {
        let inner = &self.directories.inner;
        let request = Request::new(fetch.request().clone(), Body::empty());
        let (head, body) = inner.client.request(request).await.ok()?.into_parts();
        // The status says enough of any other response.
        if head.status != StatusCode::OK {
            return Some((head, Vec::new()));
        }
        // None was asked for, and it could hide how long the content is.
        if head.headers.contains(HeaderName::CONTENT_ENCODING) {
            return None;
        }
        let limit = self
            .directories
            .lock()
            .cache
            .options()
            .directory()
            .max_len();
        let body = body.collect_limited(limit).await.ok()?;
        Some((head, body))
    }
}

fn now() -> i64 {
    clock::now().unix_secs()
}
