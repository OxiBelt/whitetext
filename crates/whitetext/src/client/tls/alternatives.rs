//! Sending requests to the alternative services of their origin (RFC
//! 7838).
//!
//! An alternative is another host, port or protocol for the same origin:
//! the certificate, the server name and the `Host` field stay the
//! origin's, and only where the client connects and what ALPN offers
//! change. So a connection to one is kept like any other, under the key of
//! the origin with the alternative in it.

use std::sync::Arc;
use std::time::Duration;

use whitetext_core::alt_svc::Alternative;
use whitetext_core::{HeaderName, Method, RequestHead, Response, StatusCode};

use super::{ApplicationProtocol, Ready};
use crate::body::Body;
use crate::client::pool::{Key, unbracketed};
use crate::client::{Builder, Client, OnInformational};
use crate::error::{Error, ErrorKind};

/// How long connecting to an alternative service may take when the client
/// has no limit.
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Request bodies in memory up to this size are kept, to send the request
/// to the origin if the alternative service does not answer it.
const RETRY_COPY: u64 = 64 * 1024;

/// The protocol of the alternative service in `key`, if there is one.
pub(super) fn protocol(key: &Key) -> Option<ApplicationProtocol> {
    ApplicationProtocol::from_id(key.via.as_ref()?.protocol())
}

impl Builder {
    /// Whether `https` requests go to the alternative services that their
    /// origin advertised (RFC 7838, default off): in an `Alt-Svc` field or
    /// an `ALTSVC` frame, over HTTP/2 or HTTP/1.1 on another host or port.
    /// Alternatives with other protocols, such as `h3`, are left alone.
    /// The first one that the client can use is, with the field `Alt-Used`
    /// in its requests; one at the origin's own host and port means no
    /// change.
    ///
    /// The application notices nothing: the server must have a certificate
    /// for the host of the origin, not of the alternative, and the request
    /// is the same otherwise. A request does not wait for a new connection
    /// to an alternative while there is one to the origin, if `https`
    /// offers HTTP/2.
    ///
    /// When connecting to an alternative fails (after 10 seconds, if there
    /// is no [`connect_timeout`](Self::connect_timeout)), requests go to
    /// the origin, and the alternative is not tried again for 5 minutes,
    /// twice as long each time up to a day. When it breaks the connection or
    /// answers 421 (Misdirected Request), the request itself is sent again,
    /// to the origin, if its body is in memory and at most 64 KiB; in the
    /// first case only if its method is idempotent, since the alternative
    /// may have acted on it.
    ///
    /// `http` requests, WebSocket connections and tunnels over HTTP/1.1
    /// always go to the origin, as do all requests if the TLS configuration
    /// turns the server name indication off (§2.3).
    ///
    /// A server that the client talks to can so make it open connections to
    /// any host and port, also in its local network. They carry a TLS
    /// handshake, and nothing else unless the certificate is right. A
    /// client that must not do that, or that must not connect to hosts the
    /// application did not name, should leave this off.
    pub fn use_alternatives(mut self, enabled: bool) -> Self {
        self.config.use_alternatives = enabled;
        self
    }
}

impl Client {
    /// The key of the alternative service that a request with `head` to the
    /// origin `key` goes to, if any.
    pub(super) fn alternative(&self, key: &Key, head: &RequestHead) -> Option<Key> {
        let config = &self.inner.config;
        if !config.use_alternatives {
            return None;
        }
        // The authority of a plain `CONNECT` is where its tunnel goes, not
        // the origin.
        if head.method == Method::CONNECT && head.protocol.is_none() {
            return None;
        }
        // §2.3.
        if !self.inner.tls.as_ref()?.connector.config().enable_sni {
            return None;
        }
        #[cfg(feature = "h2")]
        let http2 = config.https_http2.is_some();
        #[cfg(not(feature = "h2"))]
        let http2 = false;
        let usable = |alternative: &Alternative| {
            match ApplicationProtocol::from_id(alternative.protocol())? {
                ApplicationProtocol::Http2 if !http2 => return None,
                // An extended `CONNECT` needs HTTP/2.
                ApplicationProtocol::Http11 if head.protocol.is_some() => return None,
                _ => {}
            }
            let same_host = alternative
                .host()
                .is_none_or(|host| unbracketed(host).eq_ignore_ascii_case(&key.host));
            // The server prefers the origin itself.
            if same_host && alternative.port() == key.port {
                return Some(None);
            }
            // The parameters may change while it stays the same service.
            let service = alternative
                .clone()
                .with_max_age(Alternative::DEFAULT_MAX_AGE)
                .with_persist(false);
            Some(Some(Key {
                via: Some(Arc::new(service)),
                ..key.clone()
            }))
        };
        self.inner.alt_svc.find(&key.origin(), usable)?
    }

    /// Sends a request for the origin `key` to its alternative service
    /// `alternative`, or to the origin if that does not work.
    pub(super) async fn dispatch_alternative(
        &self,
        key: &Key,
        alternative: &Key,
        mut head: RequestHead,
        body: Body,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        let http2 = head.protocol.is_some();
        let known = &self.inner.alt_svc;
        #[cfg(feature = "h2")]
        if !self.is_connected(alternative, http2) {
            // Several origins may share an alternative and its connection.
            self.coalesce(alternative).await;
        }
        let used = match (&alternative.via, &head.authority) {
            (Some(via), Some(authority)) => via.alt_used(authority).ok(),
            _ => None,
        };
        let ready = if self.connects_meanwhile(key, alternative, http2) {
            None
        } else {
            let ready = self.ready(alternative, http2).await;
            if ready.is_err() {
                known.failed(alternative);
            }
            ready.ok()
        };
        let (Some(ready), Some(used)) = (ready, used) else {
            return self
                .dispatch_on(key, None, head, body, on_informational)
                .await;
        };
        let copy = match body.length() {
            Some(length) if length <= RETRY_COPY => body.try_clone().map(|b| (head.clone(), b)),
            _ => None,
        };
        // Another body may be what failed.
        let in_memory = body.try_clone().is_some();
        head.headers.insert(HeaderName::ALT_USED, used);
        let result = self
            .dispatch_on(alternative, Some(ready), head, body, on_informational)
            .await;
        let again = match &result {
            // It did not act on the request, whatever the method (§6).
            Ok(response) if response.status() == StatusCode::MISDIRECTED_REQUEST => {
                known.misdirected(alternative);
                true
            }
            Ok(_) => {
                known.succeeded(alternative);
                false
            }
            #[cfg(feature = "h2")]
            Err(error) if crate::client::h2::is_refused(error) => {
                known.failed(alternative);
                true
            }
            Err(error) if is_broken(error) => {
                if in_memory {
                    known.failed(alternative);
                }
                copy.as_ref()
                    .is_some_and(|(head, _)| head.method.is_idempotent())
            }
            Err(_) => false,
        };
        match copy {
            Some((head, body)) if again => {
                drop(result);
                self.dispatch_on(key, None, head, body, on_informational)
                    .await
            }
            _ => result,
        }
    }

    /// Whether a request can go to the origin `key` while the client
    /// connects to `alternative` (§2.4): there is a connection to the
    /// former and none to the latter, which is on its way then.
    fn connects_meanwhile(&self, key: &Key, alternative: &Key, http2: bool) -> bool {
        #[cfg(feature = "h2")]
        if self.inner.config.https_http2.is_some() {
            // Nobody would find a connection that is not kept.
            let kept = self.inner.config.max_idle_per_host > 0
                || protocol(alternative) == Some(ApplicationProtocol::Http2);
            return kept
                && !self.is_connected(alternative, http2)
                && self.is_connected(key, http2)
                && self.attempt(alternative).is_ok();
        }
        // Without HTTP/2, connecting is up to the requests themselves.
        let _ = (key, alternative, http2);
        false
    }

    /// Whether there is a connection to `key` for a request.
    #[cfg(feature = "h2")]
    fn is_connected(&self, key: &Key, http2: bool) -> bool {
        self.inner.h2.live(key).is_some() || (!http2 && self.inner.pool.has(key))
    }

    /// A connection to `key` for a request, which must be HTTP/2 with
    /// `http2`.
    async fn ready(&self, key: &Key, http2: bool) -> Result<Ready, Error> {
        #[cfg(feature = "h2")]
        if self.inner.config.https_http2.is_some() {
            return self.ready_negotiated(key, http2, true, true).await;
        }
        let _ = http2;
        match self.inner.pool.take(key) {
            Some(pooled) => Ok(Ready::Http1(pooled, true)),
            None => Ok(Ready::Http1(self.connect_tls(key).await?, false)),
        }
    }
}

/// Whether `error` means that the connection failed, rather than the
/// request.
fn is_broken(error: &Error) -> bool {
    match error.kind() {
        ErrorKind::Io(_) | ErrorKind::Tls(_) | ErrorKind::Timeout | ErrorKind::ConnectionClosed => {
            true
        }
        ErrorKind::Http1(error) => !matches!(error.kind(), whitetext_h1::ErrorKind::User(_)),
        #[cfg(feature = "h2")]
        ErrorKind::Http2(_) => true,
        _ => false,
    }
}
