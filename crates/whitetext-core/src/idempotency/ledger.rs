//! The keys that a resource has seen (§2.3 to §2.6).

use alloc::collections::{BTreeMap, VecDeque};
use core::time::Duration;

/// What a [`Ledger`] keeps at most, and for how long.
///
/// A key that is forgotten too early lets a request act twice, so a ledger
/// without room refuses new keys rather than forget one. The limits of one
/// client keep it from using up the room of all. A client that sends more
/// than 4096 requests with keys in 24 hours needs other limits than the
/// default ones, and so does a service that cannot tell its clients apart
/// ([`shared`](Self::shared)).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// How long a key is kept once its request was processed: 24 hours by
    /// default. The resource should publish it (§2.3).
    pub lifetime: Duration,
    /// The keys of all clients: 65536 by default.
    pub max_keys: usize,
    /// The keys of one client: 4096 by default.
    pub max_client_keys: usize,
    /// The bytes of the responses to all clients: 64 MiB by default.
    pub max_bytes: usize,
    /// The bytes of the responses to one client: 8 MiB by default.
    pub max_client_bytes: usize,
    /// The requests of all clients that are being processed: 1024 by
    /// default. What these hold is not in `max_bytes`, and they may go on
    /// when their clients are gone, so nothing else may limit them.
    pub max_in_progress: usize,
    /// The requests of one client that are being processed: 64 by default.
    pub max_client_in_progress: usize,
}

impl Limits {
    /// These limits for a service that takes all requests for those of one
    /// client: that client may use up all the room.
    ///
    /// Anyone can then use up the room of the others.
    #[must_use]
    pub fn shared(mut self) -> Self {
        self.max_client_keys = self.max_keys;
        self.max_client_bytes = self.max_bytes;
        self.max_client_in_progress = self.max_in_progress;
        self
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            lifetime: Duration::from_secs(24 * 60 * 60),
            max_keys: 65536,
            max_client_keys: 4096,
            max_bytes: 64 << 20,
            max_client_bytes: 8 << 20,
            max_in_progress: 1024,
            max_client_in_progress: 64,
        }
    }
}

/// The idempotency keys that a resource has seen, with the fingerprints and
/// the responses of their requests.
///
/// Keys belong to the client `C` that sent them, so that no client gets the
/// response to another one by guessing its key (§5). `K` is the key with
/// whatever else tells requests apart, such as the target URI, `F` the
/// fingerprint of the request (§2.4), or `()` for none, and `R` the response.
///
/// [`begin`](Self::begin) tells what to do with a request. The first one
/// with a key comes with a [`Ticket`], and until that goes to
/// [`complete`](Self::complete) or [`abandon`](Self::abandon), others with
/// the key are concurrent. A ticket that is lost blocks its key for good, and
/// takes one of the places of the requests that are being processed.
///
/// Times are durations since any fixed moment, from a clock that does not
/// jump.
///
/// ```
/// use core::time::Duration;
/// use whitetext_core::idempotency::{Begin, Ledger, Limits};
///
/// let now = Duration::ZERO;
/// let mut ledger = Ledger::new(Limits::default());
/// let Begin::First(ticket) = ledger.begin("ann", "key-1", "body", now) else {
///     unreachable!()
/// };
/// // Meanwhile the client gives up waiting and tries again.
/// assert_eq!(ledger.begin("ann", "key-1", "body", now), Begin::InProgress);
/// ledger.complete(ticket, "201 Created", 11, now);
/// assert_eq!(
///     ledger.begin("ann", "key-1", "body", now),
///     Begin::Completed(Some(&"201 Created"))
/// );
/// assert_eq!(ledger.begin("ann", "key-1", "other", now), Begin::Reused);
/// assert!(matches!(ledger.begin("bob", "key-1", "body", now), Begin::First(_)));
/// ```
#[derive(Clone, Debug)]
pub struct Ledger<C, K, F, R> {
    limits: Limits,
    clients: BTreeMap<C, Client<K, F, R>>,
    /// The processed requests of all clients, the oldest first: they expire
    /// in that order.
    done: VecDeque<(Duration, C, K)>,
    keys: usize,
    bytes: usize,
    /// The latest time seen, so that `done` stays in order.
    now: Duration,
}

#[derive(Clone, Debug)]
struct Client<K, F, R> {
    entries: BTreeMap<K, Entry<F, R>>,
    /// When its processed requests expire, the first one first.
    expiries: VecDeque<Duration>,
    bytes: usize,
}

#[derive(Clone, Debug)]
struct Entry<F, R> {
    fingerprint: F,
    state: State<R>,
}

#[derive(Clone, Debug)]
enum State<R> {
    InProgress,
    Done { response: Option<R>, size: usize },
}

/// What to do with a request (§2.6).
#[derive(Debug, PartialEq, Eq)]
pub enum Begin<'a, C, K, R> {
    /// The key is new: process the request.
    First(Ticket<C, K>),
    /// The request was processed: answer with this response. `None` if there
    /// was no room to keep it, and all that is known is that the request must
    /// not be processed again.
    Completed(Option<&'a R>),
    /// The first request is still being processed
    /// ([`Refusal::InProgress`](super::Refusal::InProgress)).
    InProgress,
    /// The key belongs to another request
    /// ([`Refusal::Reused`](super::Refusal::Reused)).
    Reused,
    /// There is no room for a new key.
    Full {
        /// Whether that is for a limit of the client's own.
        client: bool,
        /// When the next key expires, if there are too many keys and one
        /// will. When a request that is being processed ends is not known.
        retry_after: Option<Duration>,
    },
}

/// The first request with its key, while it is processed.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "the key is blocked until its ticket is completed or abandoned"]
pub struct Ticket<C, K> {
    client: C,
    key: K,
}

impl<C: Ord + Clone, K: Ord + Clone, F: PartialEq, R> Ledger<C, K, F, R> {
    /// An empty ledger.
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            clients: BTreeMap::new(),
            done: VecDeque::new(),
            keys: 0,
            bytes: 0,
            now: Duration::ZERO,
        }
    }

    /// The limits.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// The keys that are kept.
    pub fn len(&self) -> usize {
        self.keys
    }

    /// Whether there are no keys.
    pub fn is_empty(&self) -> bool {
        self.keys == 0
    }

    /// The bytes of the responses that are kept.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Takes a request of `client` with `key` and `fingerprint` that arrived
    /// at `now`.
    pub fn begin(
        &mut self,
        client: C,
        key: K,
        fingerprint: F,
        now: Duration,
    ) -> Begin<'_, C, K, R> {
        self.expire(now);
        // Looked up twice, since a borrow that is returned from one branch
        // would last through the others.
        let known = |c: &Client<K, F, R>| c.entries.contains_key(&key);
        if !self.clients.get(&client).is_some_and(known) {
            return self.admit(client, key, fingerprint);
        }
        match self.clients.get(&client).and_then(|c| c.entries.get(&key)) {
            Some(entry) if entry.fingerprint != fingerprint => Begin::Reused,
            Some(Entry {
                state: State::Done { response, .. },
                ..
            }) => Begin::Completed(response.as_ref()),
            _ => Begin::InProgress,
        }
    }

    fn admit(&mut self, client: C, key: K, fingerprint: F) -> Begin<'_, C, K, R> {
        let now = self.now;
        let after = |expiry: &Duration| expiry.saturating_sub(now);
        let own = self.clients.get(&client);
        let own_keys = own.map_or(0, |own| own.entries.len());
        let own_expiries = own.map(|own| &own.expiries);
        let own_done = own_expiries.map_or(0, VecDeque::len);
        let full = if own_keys >= self.limits.max_client_keys {
            let next = own_expiries.and_then(VecDeque::front);
            Some((true, next.map(after)))
        } else if own_keys - own_done >= self.limits.max_client_in_progress {
            Some((true, None))
        } else if self.keys >= self.limits.max_keys {
            Some((false, self.done.front().map(|(expiry, ..)| after(expiry))))
        } else if self.keys - self.done.len() >= self.limits.max_in_progress {
            Some((false, None))
        } else {
            None
        };
        if let Some((client, retry_after)) = full {
            return Begin::Full {
                client,
                retry_after,
            };
        }
        let own = self
            .clients
            .entry(client.clone())
            .or_insert_with(|| Client {
                entries: BTreeMap::new(),
                expiries: VecDeque::new(),
                bytes: 0,
            });
        own.entries.insert(
            key.clone(),
            Entry {
                fingerprint,
                state: State::InProgress,
            },
        );
        self.keys += 1;
        Begin::First(Ticket { client, key })
    }

    /// Notes that the request of `ticket` was processed, with its `response`
    /// of `size` bytes, for as long as the key lives. Returns whether there
    /// was room for the response; the key is kept in any case.
    pub fn complete(
        &mut self,
        ticket: Ticket<C, K>,
        response: R,
        size: usize,
        now: Duration,
    ) -> bool {
        self.expire(now);
        let expiry = self.now.saturating_add(self.limits.lifetime);
        let Some(own) = self.clients.get_mut(&ticket.client) else {
            return false;
        };
        let room = size <= self.limits.max_bytes.saturating_sub(self.bytes)
            && size <= self.limits.max_client_bytes.saturating_sub(own.bytes);
        let Some(Entry {
            state: state @ State::InProgress,
            ..
        }) = own.entries.get_mut(&ticket.key)
        else {
            return false;
        };
        let size = if room { size } else { 0 };
        *state = State::Done {
            response: room.then_some(response),
            size,
        };
        own.bytes += size;
        own.expiries.push_back(expiry);
        self.bytes += size;
        self.done.push_back((expiry, ticket.client, ticket.key));
        room
    }

    /// Forgets the key of `ticket`, whose request had no effect, such as one
    /// that was refused: another request with the key is processed anew.
    pub fn abandon(&mut self, ticket: Ticket<C, K>) {
        let in_progress = |entry: &Entry<F, R>| matches!(entry.state, State::InProgress);
        if self
            .clients
            .get(&ticket.client)
            .and_then(|own| own.entries.get(&ticket.key))
            .is_some_and(in_progress)
        {
            self.remove(&ticket.client, &ticket.key);
        }
    }

    /// Forgets the keys that expired by `now`.
    pub fn expire(&mut self, now: Duration) {
        self.now = self.now.max(now);
        while let Some((expiry, ..)) = self.done.front()
            && *expiry <= self.now
            && let Some((_, client, key)) = self.done.pop_front()
        {
            // Its first processed request, since they all live equally long.
            if let Some(own) = self.clients.get_mut(&client) {
                own.expiries.pop_front();
            }
            self.remove(&client, &key);
        }
    }

    fn remove(&mut self, client: &C, key: &K) {
        let Some(own) = self.clients.get_mut(client) else {
            return;
        };
        let Some(entry) = own.entries.remove(key) else {
            return;
        };
        self.keys -= 1;
        if let State::Done { size, .. } = entry.state {
            own.bytes -= size;
            self.bytes -= size;
        }
        if own.entries.is_empty() {
            self.clients.remove(client);
        }
    }
}
