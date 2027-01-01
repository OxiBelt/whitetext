//! `https`: connections over TLS, on which ALPN selects HTTP/2 or
//! HTTP/1.1.
//!
//! A request goes to the host's HTTP/2 connection if there is one, then to
//! an idle HTTP/1.1 connection, and otherwise opens a connection. Which
//! protocol the server speaks is only known once the handshake is done, so
//! requests that need a new connection to the same host at the same time
//! wait for one attempt together: with HTTP/2 they share its connection
//! (RFC 9113 §9.1), and with HTTP/1.1 one of them takes it and the others
//! open their own.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Waker};
use std::time::Duration;

use browntls::ClientConfig;
use browntls::pki_types::ServerName;
use browntls::tokio::TlsConnector;
use browntls::tokio::client::TlsStream;
use tokio::io::AsyncWrite;
use tokio::net::TcpStream;
use whitetext_core::{Authority, RequestHead, Response};

use super::dial::Dial;
use super::pool::{Key, Pooled};
use super::stream::Stream;
use super::{Builder, Client, Config, Inner, OnInformational};
use crate::body::Body;
use crate::error::{Error, ErrorKind};
#[cfg(feature = "secondary-certificates")]
use crate::tls::SecondaryVerifier;
use crate::tls::{ApplicationProtocol, ServerIdentity, TlsError, TlsInfo};

#[cfg(feature = "alt-svc")]
mod alternatives;
#[cfg(feature = "h2")]
mod attempts;
#[cfg(feature = "h2")]
mod coalescing;
#[cfg(feature = "secondary-certificates")]
mod secondary;

#[cfg(feature = "h2")]
pub use coalescing::Coalescing;
#[cfg(feature = "h2")]
pub(super) use coalescing::Reach;
mod early;

/// The TLS settings of a [`Builder`].
#[derive(Clone, Debug, Default)]
pub(super) struct Settings {
    /// What the application configured.
    given: Option<Arc<ClientConfig>>,
    /// Whether requests may go out in early data.
    early_data: bool,
    /// The verifier of the secondary certificates of servers, and of all
    /// others then.
    #[cfg(feature = "secondary-certificates")]
    secondary: Option<Arc<dyn browntls::client::danger::ServerCertVerifier>>,
}

impl Builder {
    /// Supports `https` with the TLS configuration `config`, which decides
    /// what certificates are trusted: nothing is by default, since browntls
    /// loads no certificates by itself. Without this, a request for `https`
    /// fails with [`ErrorKind::UnsupportedScheme`].
    ///
    /// A connection carries HTTP/2 or HTTP/1.1, as the server selects by
    /// ALPN ([`https_http2`](Self::https_http2)), and the server's
    /// certificate must be valid for the host of the request (RFC 9110
    /// §4.3.4). The client sets the ALPN protocols of `config` itself. It
    /// turns client authentication after the handshake off, which HTTP/2
    /// forbids (RFC 9113 §9.2.3), and early data (0-RTT), which can be
    /// replayed, unless `Builder::early_data` (feature `early-data`) turns
    /// it on.
    pub fn tls(mut self, config: ClientConfig) -> Self {
        self.config.tls.given = Some(Arc::new(config));
        self
    }

    /// Whether `https` connections offer HTTP/2 (`h2`) next to HTTP/1.1
    /// (default on). Requests to a host whose server selects it share one
    /// connection, and requests refused unprocessed are sent again, as
    /// [`http2_prior_knowledge`](Self::http2_prior_knowledge) describes;
    /// that setting is for `http` only.
    #[cfg(feature = "h2")]
    pub fn https_http2(mut self, enabled: bool) -> Self {
        let current = self.config.https_http2.take();
        self.config.https_http2 =
            enabled.then(|| current.unwrap_or_else(|| http2_config(Default::default())));
        self
    }

    /// Whether WebSocket connections and tunnels to `https` (and `wss`)
    /// targets are streams of the origin's HTTP/2 connection, opened with
    /// an extended `CONNECT` (RFC 8441), rather than HTTP/1.1 connections
    /// of their own (default off). The server must then select HTTP/2 and
    /// enable the extended `CONNECT`: with one that does not, they fail,
    /// and nothing falls back to HTTP/1.1. A server that selects HTTP/1.1
    /// fails them with [`TlsError::UnsupportedProtocol`].
    #[cfg(feature = "extended-connect")]
    pub fn https_extended_connect(mut self, enabled: bool) -> Self {
        self.config.https_extended_connect = enabled;
        self
    }

    /// The HTTP/2 settings and limits of `https` connections, and offers
    /// HTTP/2 on them. `Config::initial_origin` is not used: the client
    /// sets it for each connection as [`coalescing`](Self::coalescing)
    /// needs it.
    #[cfg_attr(
        feature = "secondary-certificates",
        doc = "Nor is `Config::server_certificates`, see \
               [`secondary_certificates`](Self::secondary_certificates)."
    )]
    #[cfg(feature = "h2")]
    pub fn https_http2_config(mut self, config: whitetext_h2::Config) -> Self {
        self.config.https_http2 = Some(http2_config(config));
        self
    }
}

/// `config` for HTTP/2 over TLS, before a connection has what
/// `Inner::prepare_sharing` sets for it.
#[cfg(feature = "h2")]
#[cfg_attr(
    not(any(feature = "origin-frame", feature = "secondary-certificates")),
    allow(unused_mut)
)]
pub(super) fn http2_config(mut config: whitetext_h2::Config) -> whitetext_h2::Config {
    #[cfg(feature = "origin-frame")]
    {
        config.initial_origin = None;
    }
    #[cfg(feature = "secondary-certificates")]
    {
        config.server_certificates = false;
    }
    config
}

/// The TLS settings of a client, made of the configuration given.
#[derive(Debug)]
pub(super) struct Tls {
    connector: TlsConnector,
    /// The same for connections that open with a request in early data, if
    /// requests may go out in it.
    early: Option<TlsConnector>,
    /// What checks the secondary certificates of servers, if the client
    /// takes them.
    #[cfg(feature = "secondary-certificates")]
    secondary: Option<SecondaryVerifier>,
    /// The connection attempts in progress.
    #[cfg(feature = "h2")]
    attempts: attempts::Attempts,
}

impl Tls {
    /// Those of `config`, if it has a TLS configuration, with what HTTP
    /// needs: the ALPN protocols, early data only where a request goes out
    /// in it (RFC 8470), and no client authentication after the handshake,
    /// which HTTP/2 forbids (RFC 9113 §9.2.3).
    pub(super) fn new(config: &Config) -> Option<Self> {
        let mut tls = ClientConfig::clone(config.tls.given.as_ref()?);
        #[cfg(feature = "h2")]
        let http2 = config.https_http2.is_some();
        #[cfg(not(feature = "h2"))]
        let http2 = false;
        tls.alpn_protocols = ApplicationProtocol::PREFERENCE
            .into_iter()
            .filter(|p| http2 || *p != ApplicationProtocol::Http2)
            .map(|p| p.id().to_vec())
            .collect();
        tls.enable_early_data = false;
        tls.enable_post_handshake_auth = false;
        #[cfg(feature = "secondary-certificates")]
        let secondary = {
            let verifier = config.tls.secondary.clone();
            verifier.map(|verifier| SecondaryVerifier::install(&mut tls, verifier))
        };
        // The copy shares the store of TLS sessions.
        let early = config.tls.early_data.then(|| {
            let mut tls = tls.clone();
            tls.enable_early_data = true;
            TlsConnector::from(Arc::new(tls)).early_data(true)
        });
        Some(Self {
            early,
            connector: TlsConnector::from(Arc::new(tls)),
            #[cfg(feature = "secondary-certificates")]
            secondary,
            #[cfg(feature = "h2")]
            attempts: attempts::Attempts::default(),
        })
    }
}

/// A TLS stream after its handshake, which closes with an alert.
#[derive(Debug)]
pub(super) struct TlsIo {
    stream: TlsStream<TcpStream>,
    info: Arc<TlsInfo>,
    /// Makes the credentials that are for this connection only.
    #[cfg(feature = "concealed")]
    signer: super::concealed::Signer,
    /// Whether dropping it sends the closure alert.
    alert: bool,
}

impl TlsIo {
    pub(super) fn info(&self) -> &Arc<TlsInfo> {
        &self.info
    }

    /// The address of the server.
    #[cfg(feature = "h2")]
    fn remote(&self) -> std::io::Result<SocketAddr> {
        self.stream.get_ref().0.peer_addr()
    }

    #[cfg(feature = "webtransport")]
    pub(super) fn connection(&self) -> &browntls::ClientConnection {
        self.stream.get_ref().1
    }

    pub(super) fn stream(&mut self) -> &mut TlsStream<TcpStream> {
        &mut self.stream
    }

    /// Adds the credentials that are for this connection only to `head`, a
    /// request about to go out on it; tells whether it did.
    #[cfg(feature = "concealed")]
    pub(super) fn authorize(&mut self, head: &mut RequestHead) -> bool {
        let host = head
            .headers
            .get(whitetext_core::HeaderName::HOST)
            .filter(|_| self.info.protocol() == ApplicationProtocol::Http11)
            .and_then(|host| Authority::from_bytes(host.as_bytes()).ok());
        self.signer.authorize(self.stream.get_ref().1, head, host)
    }

    /// Leaves the closure alert to a protocol that takes over the
    /// connection: one that ends without shutting it down closes it
    /// without the alert, which tells the peer that it was cut short.
    #[cfg(any(feature = "ws", feature = "capsule"))]
    pub(super) fn hand_over(&mut self) {
        self.alert = false;
    }
}

impl Drop for TlsIo {
    /// A client sends a closure alert before it closes a connection (RFC
    /// 9112 §9.8), as far as the transport takes it at once: connections
    /// are dropped where nothing can wait.
    fn drop(&mut self) {
        if !self.alert {
            return;
        }
        let mut cx = Context::from_waker(Waker::noop());
        let _ = Pin::new(&mut self.stream).poll_shutdown(&mut cx);
    }
}

/// A connection that a request can go out on.
// It only passes from one function to the next.
#[allow(clippy::large_enum_variant)]
#[cfg_attr(not(any(feature = "alt-svc", feature = "h2")), allow(dead_code))]
pub(super) enum Ready {
    /// One for HTTP/1.1, with whether it was used before.
    Http1(Pooled, bool),
    #[cfg(feature = "h2")]
    Http2(super::h2::Live),
    /// One that carries the request already, in early data.
    #[cfg(feature = "h2")]
    Sent(early::Sent),
}

/// The name that the certificate of the server at `key` must be valid for:
/// that of the origin, also for an alternative service (RFC 7838 §2.1).
pub(super) fn server_name(key: &Key) -> Result<ServerName<'static>, Error> {
    let invalid = || Error::new(ErrorKind::InvalidUri);
    let host = if key.host.contains(':') {
        format!("[{}]", key.host)
    } else {
        key.host.clone()
    };
    let authority = Authority::from_bytes(host.as_bytes()).map_err(|_| invalid())?;
    match ServerIdentity::of(&authority).map_err(|_| invalid())? {
        ServerIdentity::Dns(name) => ServerName::try_from(name).map_err(|_| invalid()),
        ServerIdentity::Ip(ip) => Ok(ServerName::IpAddress(ip.into())),
    }
}

impl Inner {
    /// Opens a TLS connection to `key` that offers every protocol of the
    /// client, within the connect timeout. It goes to one of `addresses`,
    /// if the host was looked up before.
    #[cfg(feature = "h2")]
    async fn connect_tls(&self, key: &Key, addresses: &[SocketAddr]) -> Result<Box<TlsIo>, Error> {
        let connect = async {
            // Before anything goes to the network.
            server_name(key)?;
            let tcp = connect_tcp(&self.config.dial, key, addresses).await?;
            self.handshake(key, tcp, false).await
        };
        self.within_connect_timeout(key, connect).await
    }

    /// How long connecting to `key` may take. An alternative service that
    /// does not answer must not hold up requests for ever, since the origin
    /// may (RFC 7838 §2.4).
    fn connect_timeout(&self, key: &Key) -> Option<Duration> {
        #[cfg(feature = "alt-svc")]
        if key.via.is_some() {
            let limit = self.config.connect_timeout;
            return limit.or(Some(alternatives::CONNECT_TIMEOUT));
        }
        let _ = key;
        self.config.connect_timeout
    }

    /// Runs `connect` within the connect timeout of `key`.
    async fn within_connect_timeout<T>(
        &self,
        key: &Key,
        connect: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        match self.connect_timeout(key) {
            Some(timeout) => tokio::time::timeout(timeout, connect)
                .await
                .map_err(|_| ErrorKind::Timeout)?,
            None => connect.await,
        }
    }

    /// Runs the TLS handshake for `key` over `tcp`. With `http1`, only
    /// HTTP/1.1 is on offer, and for an alternative service only its
    /// protocol, which the server must then select (RFC 7838 §2.4).
    async fn handshake(&self, key: &Key, tcp: TcpStream, http1: bool) -> Result<Box<TlsIo>, Error> {
        let Some(tls) = &self.tls else {
            return Err(ErrorKind::UnsupportedScheme.into());
        };
        let stream = connect(&tls.connector, key, tcp, http1).await?;
        self.secured(key, stream, http1)
    }

    /// Checks what the handshake of `stream`, a connection to `key`,
    /// negotiated.
    fn secured(
        &self,
        key: &Key,
        stream: TlsStream<TcpStream>,
        http1: bool,
    ) -> Result<Box<TlsIo>, Error> {
        let connection = stream.get_ref().1;
        let asked = match server_name(key)? {
            ServerName::DnsName(name) if self.sends_server_name() => Some(name.as_ref().to_owned()),
            _ => None,
        };
        let info = Arc::new(TlsInfo::of_client(connection, asked)?);
        if only(key, http1).is_some_and(|only| info.protocol() != only) {
            return Err(TlsError::UnsupportedProtocol.into());
        }
        Ok(Box::new(TlsIo {
            stream,
            info,
            #[cfg(feature = "concealed")]
            signer: super::concealed::Signer::new(&self.config.concealed),
            alert: true,
        }))
    }

    /// Whether handshakes tell the server its name.
    fn sends_server_name(&self) -> bool {
        self.tls
            .as_ref()
            .is_some_and(|tls| tls.connector.config().enable_sni)
    }
}

/// Connects to the server at `key`, whose host has `addresses` if it was
/// looked up before.
async fn connect_tcp(
    dial: &Dial,
    key: &Key,
    addresses: &[SocketAddr],
) -> std::io::Result<TcpStream> {
    if addresses.is_empty() {
        return dial.connect(key.address()).await;
    }
    dial.connect_to(addresses).await
}

/// Starts TLS with `connector` for `key` over `tcp`, and completes the
/// handshake unless early data can go out first. With `http1`, only
/// HTTP/1.1 is on offer, and for an alternative service only its protocol.
async fn connect(
    connector: &TlsConnector,
    key: &Key,
    tcp: TcpStream,
    http1: bool,
) -> Result<TlsStream<TcpStream>, Error> {
    let name = server_name(key)?;
    let _ = tcp.set_nodelay(true);
    Ok(match only(key, http1) {
        Some(protocol) => {
            let alpn = vec![protocol.id().to_vec()];
            connector.with_alpn(alpn).connect(name, tcp).await?
        }
        None => connector.connect(name, tcp).await?,
    })
}

/// The one protocol on offer to `key`, which the server must then select,
/// if there is only one: HTTP/1.1 with `http1`, and that of an alternative
/// service (RFC 7838 §2.4).
fn only(key: &Key, http1: bool) -> Option<ApplicationProtocol> {
    let only = http1.then_some(ApplicationProtocol::Http11);
    #[cfg(feature = "alt-svc")]
    let only = only.or(alternatives::protocol(key));
    let _ = key;
    only
}

impl Client {
    /// Sends a prepared `https` request to the server, or to an
    /// alternative service of the origin.
    pub(super) async fn dispatch_tls(
        &self,
        key: &Key,
        head: RequestHead,
        body: Body,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        #[cfg(feature = "alt-svc")]
        if let Some(alternative) = self.alternative(key, &head) {
            return self
                .dispatch_alternative(key, &alternative, head, body, on_informational)
                .await;
        }
        self.dispatch_on(key, None, head, body, on_informational)
            .await
    }

    /// Sends a prepared request to the server at `key`, on `first` if there
    /// is one.
    async fn dispatch_on(
        &self,
        key: &Key,
        first: Option<Ready>,
        head: RequestHead,
        body: Body,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        #[cfg(feature = "h2")]
        if self.inner.config.https_http2.is_some() {
            return self
                .dispatch_negotiated(key, first, head, body, on_informational)
                .await;
        }
        // An extended CONNECT needs HTTP/2.
        if head.protocol.is_some() {
            return Err(TlsError::UnsupportedProtocol.into());
        }
        let first = match first {
            Some(Ready::Http1(pooled, reused)) => Some((pooled, reused)),
            _ => None,
        };
        if first.is_none() && self.may_go_early(key, &head, &body) && !self.inner.pool.has(key) {
            return self.dispatch_http1_early(key, head, on_informational).await;
        }
        self.dispatch_http1(key, first, head, body, on_informational)
            .await
    }

    /// Opens a TLS connection for HTTP/1.1 only.
    pub(super) async fn connect_tls(&self, key: &Key) -> Result<Pooled, Error> {
        let connect = async {
            // Before anything goes to the network.
            server_name(key)?;
            let tcp = self.inner.config.dial.connect(key.address()).await?;
            self.secure(key, tcp).await
        };
        self.inner.within_connect_timeout(key, connect).await
    }

    /// Makes `tcp`, a connection to `key`, one for HTTP/1.1 over TLS.
    pub(super) async fn secure(&self, key: &Key, tcp: TcpStream) -> Result<Pooled, Error> {
        let io = self.inner.handshake(key, tcp, true).await?;
        Ok(self.inner.pooled(Stream::Tls(io)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_settings_are_turned_off() {
        let mut given = ClientConfig::builder()
            .with_root_certificates(Arc::new(browntls::RootCertStore::empty()))
            .with_no_client_auth();
        given.enable_early_data = true;
        given.enable_post_handshake_auth = true;
        given.alpn_protocols = vec![b"other".to_vec()];
        let client = Client::builder().tls(given).build();
        let config = client.inner.tls.as_ref().unwrap().connector.config();
        assert!(!config.enable_early_data);
        assert!(client.inner.tls.as_ref().unwrap().early.is_none());
        assert!(!config.enable_post_handshake_auth);
        assert_eq!(config.alpn_protocols.last().unwrap(), b"http/1.1");
        let count = if cfg!(feature = "h2") { 2 } else { 1 };
        assert_eq!(config.alpn_protocols.len(), count);
    }

    #[test]
    fn server_names() {
        let key = |host: &str| Key::new(true, host.into(), 443);
        let dns = ServerName::try_from("example.com").unwrap();
        assert_eq!(server_name(&key("example.com")).unwrap(), dns);
        assert_eq!(server_name(&key("example.com.")).unwrap(), dns);
        for ip in ["192.0.2.1", "2001:db8::1"] {
            let name = server_name(&key(ip)).unwrap();
            assert!(matches!(name, ServerName::IpAddress(_)), "{name:?}");
        }
        assert!(server_name(&key("a_b.example")).is_err());
    }
}
