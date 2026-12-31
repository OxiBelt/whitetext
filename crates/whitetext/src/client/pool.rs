//! The pool of idle persistent connections.

use std::collections::HashMap;
#[cfg(all(feature = "alt-svc", feature = "tls"))]
use std::sync::Arc;
use std::sync::{Mutex, Weak};
use std::time::{Duration, Instant};

#[cfg(all(feature = "alt-svc", feature = "tls"))]
use whitetext_core::alt_svc::Alternative;
use whitetext_h1::conn::ClientConnection;

use super::stream::Stream;

/// A host and port, and how to talk to it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Key {
    /// Whether over TLS, for `https`.
    pub(super) secure: bool,
    pub(super) host: String,
    pub(super) port: u16,
    /// The alternative service to reach it through (RFC 7838), with the
    /// parameters that do not name it at their defaults.
    #[cfg(all(feature = "alt-svc", feature = "tls"))]
    pub(super) via: Option<Arc<Alternative>>,
}

impl Key {
    pub(super) fn new(secure: bool, host: String, port: u16) -> Self {
        Self {
            secure,
            host,
            port,
            #[cfg(all(feature = "alt-svc", feature = "tls"))]
            via: None,
        }
    }

    /// The origin of the connections to it, in the form that
    /// `whitetext_core::alt_svc::origin` gives. An alternative service does
    /// not change it.
    #[cfg(any(
        feature = "alt-svc",
        feature = "ratelimit",
        all(feature = "h2", feature = "tls")
    ))]
    pub(super) fn origin(&self) -> String {
        let (scheme, default_port) = if self.secure {
            ("https", 443)
        } else {
            ("http", 80)
        };
        let mut origin = if self.host.contains(':') {
            format!("{scheme}://[{}]", self.host)
        } else {
            format!("{scheme}://{}", self.host)
        };
        if self.port != default_port {
            origin.push(':');
            origin.push_str(&self.port.to_string());
        }
        origin
    }

    /// Whether it is an alternative service of its origin.
    #[cfg(feature = "tls")]
    pub(super) fn is_alternative(&self) -> bool {
        #[cfg(feature = "alt-svc")]
        return self.via.is_some();
        #[cfg(not(feature = "alt-svc"))]
        false
    }

    /// The host and port to connect to.
    pub(super) fn address(&self) -> (&str, u16) {
        #[cfg(all(feature = "alt-svc", feature = "tls"))]
        if let Some(via) = &self.via {
            let host = via.host().map_or(self.host.as_str(), unbracketed);
            return (host, via.port());
        }
        (&self.host, self.port)
    }
}

/// A URI host without the brackets of an IP literal.
pub(super) fn unbracketed(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// A connection with its transport.
#[derive(Debug)]
pub(super) struct Pooled {
    pub(super) io: Stream,
    pub(super) conn: ClientConnection,
}

#[derive(Debug)]
pub(super) struct Pool {
    idle: Mutex<HashMap<Key, Vec<(Pooled, Instant)>>>,
    max_per_host: usize,
    timeout: Duration,
}

impl Pool {
    pub(super) fn new(max_per_host: usize, timeout: Duration) -> Self {
        Self {
            idle: Mutex::new(HashMap::new()),
            max_per_host,
            timeout,
        }
    }

    /// The most recently idle connection to `key` that is still fresh.
    pub(super) fn take(&self, key: &Key) -> Option<Pooled> {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let list = idle.get_mut(key)?;
        let now = Instant::now();
        list.retain(|(_, since)| now.duration_since(*since) < self.timeout);
        let found = list.pop().map(|(pooled, _)| pooled);
        if list.is_empty() {
            idle.remove(key);
        }
        found
    }

    /// Whether there is an idle connection to `key` that is still fresh.
    #[cfg(feature = "tls")]
    pub(super) fn has(&self, key: &Key) -> bool {
        let idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        idle.get(key)
            .is_some_and(|list| list.iter().any(|(_, since)| since.elapsed() < self.timeout))
    }

    fn put(&self, key: Key, pooled: Pooled) {
        if self.max_per_host == 0 {
            return;
        }
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let list = idle.entry(key).or_default();
        if list.len() >= self.max_per_host {
            list.remove(0);
        }
        list.push((pooled, Instant::now()));
    }
}

impl super::Inner {
    /// The state of a new HTTP/1.1 connection.
    pub(super) fn http1(&self) -> ClientConnection {
        ClientConnection::with_options(self.config.limits, whitetext_h1::write::TargetForm::Origin)
    }
}

/// Where an exchange returns its connection when it persists.
#[derive(Debug)]
pub(super) struct Slot {
    client: Weak<super::Inner>,
    key: Key,
}

impl Slot {
    pub(super) fn new(client: Weak<super::Inner>, key: Key) -> Self {
        Self { client, key }
    }

    pub(super) fn put(self, pooled: Pooled) {
        if let Some(client) = self.client.upgrade() {
            client.pool.put(self.key, pooled);
        }
    }
}
