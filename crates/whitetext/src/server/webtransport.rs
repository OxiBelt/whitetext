//! WebTransport on the connections of a server
//! (draft-ietf-webtrans-http2-16).

use whitetext_core::RequestHead;
use whitetext_core::webtransport::{Config as SessionConfig, is_request};

use super::security::Security;
use super::{Builder, Config};
use crate::webtransport::Carrier;

/// How much keying material tells whether a connection has any.
const PROBE: usize = 32;

impl Builder {
    /// Accepts WebTransport sessions on HTTP/2 connections over TLS (default
    /// off), and turns HTTP/2 on: such a request reaches the service, which
    /// takes it with [`webtransport::Accept`]. `config` is what a client may
    /// send in each session before the application takes it.
    ///
    /// The server announces WebTransport and the windows of `config` in the
    /// settings of the connections that can carry sessions: those of
    /// [`tls`](Self::tls) with TLS 1.3, or with TLS 1.2 and the extended
    /// master secret (§7). They also accept other extended `CONNECT`
    /// requests then. On every other connection, a request for a session is
    /// malformed and its stream reset with `PROTOCOL_ERROR`.
    ///
    /// Each session holds what its windows let the client send, its buffer of
    /// datagrams and some output, and a connection carries as many sessions
    /// as it has streams. A service that takes sessions of anybody should
    /// have low windows, and refuse sessions beyond a number of its own.
    ///
    /// [`webtransport::Accept`]: crate::webtransport::Accept
    pub fn webtransport(mut self, config: SessionConfig) -> Self {
        self.config.webtransport = Some(config);
        self.http2(true)
    }
}

impl Config {
    /// The settings of sessions, if the server accepts them at all.
    fn sessions(&self) -> Option<SessionConfig> {
        self.webtransport.clone().or_else(|| {
            let mut config = SessionConfig::default();
            config.windows = self.http2.as_ref()?.webtransport?;
            Some(config)
        })
    }

    /// `http2` for one connection, which can carry sessions or not.
    pub(super) fn http2_for(
        &self,
        http2: &whitetext_h2::Config,
        carries_sessions: bool,
    ) -> whitetext_h2::Config {
        let mut http2 = http2.clone();
        let sessions = self.sessions().filter(|_| carries_sessions);
        http2.webtransport = sessions.map(|config| config.windows);
        http2
    }

    /// What links the sessions on a connection over `io` to it, if it can
    /// carry any.
    pub(super) fn carrier<T>(&self, security: &Security<T>, io: &T) -> Option<Carrier> {
        let sessions = self.sessions().filter(|_| security.carries_sessions(io));
        sessions.map(Carrier::new)
    }

    /// Whether `head` asks for a session on a connection that must not
    /// carry it (§7), such as one in cleartext.
    pub(super) fn refuses_session(&self, carrier: Option<&Carrier>, head: &RequestHead) -> bool {
        carrier.is_none() && is_request(head) && self.sessions().is_some()
    }
}

impl<T> Security<T> {
    /// Whether the connection can carry WebTransport sessions: it has
    /// keying material of its own, which TLS 1.2 only has with the extended
    /// master secret (§7).
    pub(super) fn carries_sessions(&self, io: &T) -> bool {
        self.export(io, &[], PROBE).is_some()
    }
}
