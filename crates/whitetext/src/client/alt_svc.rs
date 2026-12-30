//! The alternative services that servers advertised to a client (RFC
//! 7838): from `Alt-Svc` response fields and, over HTTP/2, `ALTSVC`
//! frames. A client may connect to an alternative only with reasonable
//! assurance that it speaks for the origin, such as a TLS certificate
//! (§2.1), so using them is part of `tls`.

use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use whitetext_core::alt_svc::{AltSvc, Alternative, Cache, origin};
use whitetext_core::{HeaderName, ResponseHead, Uri};

use super::Client;
use super::pool::Key;

impl Client {
    /// The fresh alternative services that the origin of `uri` advertised
    /// (RFC 7838), the most preferred first: from the `Alt-Svc` field of
    /// its responses other than 421 (Misdirected Request), and over HTTP/2
    /// from `ALTSVC` frames for it. The client uses those it can with
    /// `Builder::use_alternatives` (feature `tls`); an alternative that did
    /// not work lately is listed too.
    pub fn alternatives(&self, uri: &Uri) -> Vec<Alternative> {
        match (uri.scheme(), uri.authority()) {
            (Some(scheme), Some(authority)) => self.inner.alt_svc.get(&origin(scheme, authority)),
            _ => Vec::new(),
        }
    }

    /// Forgets the alternative services not marked `persist`, as a client
    /// should when its network changes (RFC 7838 §2.2), and which of the
    /// others did not work. Connections stay open.
    pub fn network_changed(&self) {
        self.inner.alt_svc.network_changed();
    }

    /// Forgets every alternative service, as a user agent must when the
    /// user clears the data that origins stored, such as cookies (RFC 7838
    /// §9.4): servers could tell users apart by the alternatives they gave
    /// them. Connections stay open.
    pub fn forget_alternatives(&self) {
        self.inner.alt_svc.cache().clear();
    }
}

/// The cache of a client, on a clock that starts with the client: a
/// monotonic clock, which may stand still while the system sleeps, so
/// entries can outlive their `ma` by that long.
#[derive(Debug)]
pub(super) struct Known {
    cache: Mutex<Cache>,
    start: Instant,
}

impl Known {
    pub(super) fn new(max_origins: usize) -> Self {
        Self {
            cache: Mutex::new(Cache::new(max_origins)),
            start: Instant::now(),
        }
    }

    fn now(&self) -> u64 {
        self.start.elapsed().as_secs()
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        // The cache stays consistent whatever panicked while it was held.
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the `Alt-Svc` field of a response from `origin`, unless the
    /// response is 421 (§6). Its `Age` (RFC 9111 §5.1) shortens the
    /// freshness of what it advertises (§3.1).
    pub(super) fn record_response(&self, origin: &str, head: &ResponseHead) {
        if let Some(alt_svc) = AltSvc::from_response(head) {
            let now = self.now();
            self.cache().update(origin, &alt_svc, now, age(head));
        }
    }

    /// Records what an `ALTSVC` frame advertised for `origin`.
    #[cfg(feature = "h2")]
    pub(super) fn record(&self, origin: &str, alt_svc: &AltSvc) {
        let now = self.now();
        self.cache().update(origin, alt_svc, now, 0);
    }

    /// The fresh alternatives of `origin`, the most preferred first.
    pub(super) fn get(&self, origin: &str) -> Vec<Alternative> {
        let now = self.now();
        self.cache().get(origin, now).cloned().collect()
    }

    /// The first alternative of `origin` that can be tried now and for
    /// which `pick` returns something.
    #[cfg(feature = "tls")]
    pub(super) fn find<T>(
        &self,
        origin: &str,
        pick: impl FnMut(&Alternative) -> Option<T>,
    ) -> Option<T> {
        let now = self.now();
        self.cache().usable(origin, now).find_map(pick)
    }

    /// Notes that the alternative of `key`, if it has one, did not work.
    #[cfg(feature = "tls")]
    pub(super) fn failed(&self, key: &Key) {
        if let Some(via) = &key.via {
            let now = self.now();
            self.cache().failed(&origin_of(key), via, now);
        }
    }

    /// Notes that the alternative of `key`, if it has one, works.
    #[cfg(feature = "tls")]
    pub(super) fn succeeded(&self, key: &Key) {
        if let Some(via) = &key.via {
            self.cache().succeeded(&origin_of(key), via);
        }
    }

    /// Removes the alternative of `key`, which answered 421 (§6).
    #[cfg(feature = "tls")]
    pub(super) fn misdirected(&self, key: &Key) {
        if let Some(via) = &key.via {
            let now = self.now();
            self.cache().misdirected(&origin_of(key), via, now);
        }
    }

    /// Forgets the alternatives without `persist` (§2.2).
    pub(super) fn network_changed(&self) {
        self.cache().network_changed();
    }
}

/// The origin of the connections to `key`, in the form that
/// `alt_svc::origin` gives. An alternative service does not change it.
pub(super) fn origin_of(key: &Key) -> String {
    let (scheme, default_port) = if key.secure {
        ("https://", 443)
    } else {
        ("http://", 80)
    };
    let mut origin = String::from(scheme);
    if key.host.contains(':') {
        origin.push('[');
        origin.push_str(&key.host);
        origin.push(']');
    } else {
        origin.push_str(&key.host);
    }
    if key.port != default_port {
        origin.push(':');
        origin.push_str(&key.port.to_string());
    }
    origin
}

/// The `Age` of a response in seconds: 0 when absent or invalid, which
/// RFC 9111 §5.1 says to ignore, and the first value when there are
/// several, on several lines or as a list.
fn age(head: &ResponseHead) -> u64 {
    let Some(value) = head.headers.get(HeaderName::AGE) else {
        return 0;
    };
    let Some(bytes) = whitetext_core::field::list(value.as_bytes()).next() else {
        return 0;
    };
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return 0;
    }
    bytes.iter().fold(0u64, |n, &d| {
        n.saturating_mul(10).saturating_add(u64::from(d - b'0'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use whitetext_core::{HeaderValue, StatusCode};

    #[test]
    fn origins_match_the_core_form() {
        let key = |host: &str, port| Key::new(false, host.into(), port);
        assert_eq!(origin_of(&key("example.com", 80)), "http://example.com");
        assert_eq!(origin_of(&key("a", 8080)), "http://a:8080");
        assert_eq!(origin_of(&key("::1", 80)), "http://[::1]");
        let secure = |port| Key::new(true, "a".into(), port);
        assert_eq!(origin_of(&secure(443)), "https://a");
        assert_eq!(origin_of(&secure(80)), "https://a:80");
        let authority = whitetext_core::Authority::from_bytes(b"[::1]:8080").unwrap();
        assert_eq!(
            origin_of(&key("::1", 8080)),
            origin(&whitetext_core::Scheme::HTTP, &authority)
        );
    }

    #[test]
    fn ages() {
        let mut head = ResponseHead::new(StatusCode::OK);
        assert_eq!(age(&head), 0);
        head.headers
            .append(HeaderName::AGE, HeaderValue::from_static("30"));
        assert_eq!(age(&head), 30);
        let mut list = ResponseHead::new(StatusCode::OK);
        list.headers
            .append(HeaderName::AGE, HeaderValue::from_static(" 40 , 50"));
        assert_eq!(age(&list), 40);
        let mut bad = ResponseHead::new(StatusCode::OK);
        bad.headers
            .append(HeaderName::AGE, HeaderValue::from_static("-1"));
        assert_eq!(age(&bad), 0);
    }
}
