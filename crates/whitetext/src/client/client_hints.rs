//! HTTP Client Hints in the client (RFC 8942): hints for the origins that
//! asked for them with `Accept-CH`.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

use whitetext_core::client_hints::{HintStore, InvalidHint};
use whitetext_core::origin::Origin;
use whitetext_core::{HeaderName, HeaderValue, RequestHead, ResponseHead};

use super::{Builder, Client};

/// The Client Hints of [`Client`]s ([`Builder::client_hints`]): a
/// [`HintStore`] behind a mutex.
///
/// Clones share the store, so several clients can share one, and the
/// application can change the hints, or look into the opt-ins and forget
/// them, with [`lock`](Self::lock) while clients use it.
///
/// An opt-in lasts as long as the store; nothing is written to disk. An
/// application that clears its cookies, its cache or other data of sites
/// MUST clear the opt-ins too (RFC 8942 §4.1), with
/// `hints.lock().clear()`: a [`Client`] cannot tell when a jar or a cache
/// that it was given is cleared.
///
/// ```no_run
/// # async fn run(tls: whitetext::tls::browntls::ClientConfig) -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::client::{Client, ClientHints};
/// use whitetext::{HeaderName, HeaderValue};
///
/// let platform = HeaderName::from_static("sec-ch-ua-platform");
/// let hints = ClientHints::new().with_hint(platform, HeaderValue::from_static("\"Linux\""))?;
/// let client = Client::builder().tls(tls).client_hints(hints.clone()).build();
/// // Without hints. The response may have `Accept-CH: Sec-CH-UA-Platform`.
/// client.get("https://site.example/").await?;
/// // If it had, with `Sec-CH-UA-Platform: "Linux"`.
/// client.get("https://site.example/image").await?;
/// for (origin, names) in hints.lock().iter() {
///     println!("{origin} asked for {names:?}");
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Default)]
pub struct ClientHints {
    store: Arc<Mutex<HintStore>>,
}

impl ClientHints {
    /// No hints and no opt-ins yet, with the default limit.
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts with `store`, its hints, opt-ins and limit.
    pub fn from_store(store: HintStore) -> Self {
        Self {
            store: Arc::new(Mutex::new(store)),
        }
    }

    /// Sends the hint `name` with `value` to the origins that opt in to it
    /// ([`HintStore::set`]).
    pub fn with_hint(self, name: HeaderName, value: HeaderValue) -> Result<Self, InvalidHint> {
        self.lock().set(name, value)?;
        Ok(self)
    }

    /// The store itself, locked until the guard is dropped.
    pub fn lock(&self) -> MutexGuard<'_, HintStore> {
        // A panic while the store was locked leaves it consistent: every
        // change of `HintStore` is complete before it returns.
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for ClientHints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut f = f.debug_struct("ClientHints");
        // Formatting must not wait for (or deadlock on) a held lock.
        match self.store.try_lock() {
            Ok(store) => f.field("store", &*store),
            Err(TryLockError::Poisoned(poisoned)) => f.field("store", &*poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => f.field("store", &format_args!("<locked>")),
        };
        f.finish()
    }
}

impl Builder {
    /// Sends the Client Hints of `hints` to the origins that opt in to
    /// them (RFC 8942). Off by default.
    ///
    /// An origin whose response over `https` has `Accept-CH` gets the hints
    /// that the field names, of those that have a value in `hints`, with
    /// later requests over `https`, until another `Accept-CH` of that
    /// origin says otherwise. The field of a cleartext response is ignored,
    /// that of a loopback host included, and so is that of an interim
    /// response. The response that opts in was selected without hints: the
    /// client does not ask again.
    ///
    /// The hints are chosen for each hop of a redirect and each attempt
    /// after a challenge on its own, so none follow a redirect to another
    /// origin, and before the cache selects a response, which may vary on
    /// them. A hint that the request already has as a field stays as it is,
    /// and like any field of the request it follows redirects. Tunnels and
    /// WebSocket handshakes neither carry hints nor opt in.
    ///
    /// The client knows no pages: it takes every request for one that the
    /// user makes. An application that loads resources on behalf of a page
    /// should send those of other origins with a client without hints
    /// (§3.1).
    pub fn client_hints(mut self, hints: ClientHints) -> Self {
        self.config.client_hints = Some(hints);
        self
    }
}

impl Client {
    /// Adds the hints that the origin of `head` opted in to.
    pub(super) fn add_hints(&self, head: &mut RequestHead) {
        if let Some(hints) = &self.inner.config.client_hints {
            hints.lock().add_hints(head);
        }
    }

    /// The origin that the response to `head` can opt in, if the client has
    /// hints.
    pub(super) fn hint_origin(&self, head: &RequestHead) -> Option<Origin> {
        self.inner.config.client_hints.as_ref()?;
        HintStore::origin_of(head)
    }

    /// Notes what `response`, which came from `origin`, opts in to.
    pub(super) fn note_opt_in(&self, origin: Option<&Origin>, response: &ResponseHead) {
        if let (Some(hints), Some(origin)) = (&self.inner.config.client_hints, origin) {
            hints.lock().store_response(origin, &response.headers);
        }
    }
}
