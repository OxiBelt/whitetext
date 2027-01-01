//! Serving HTTPS: HTTP/1.1 and HTTP/2 (`h2`) over TLS.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use browntls::ServerConfig;
use browntls::tokio::TlsAcceptor;
use browntls::tokio::server::TlsStream;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use super::security::Security;
use super::{Config, Service, Upgraded};
use crate::error::{Error, ErrorKind};
use crate::tls::{ApplicationProtocol, TlsError, TlsInfo};

/// How long a TLS handshake may take unless configured.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

type TlsUpgradeHook = Arc<dyn Fn(Upgraded<TlsStream<TcpStream>>) + Send + Sync>;

/// The TLS settings of a server.
#[derive(Clone)]
pub(super) struct TlsSettings {
    /// What the application configured.
    pub(super) given: Option<Arc<ServerConfig>>,
    /// The acceptor made of it once every setting is known.
    acceptor: Option<TlsAcceptor>,
    pub(super) handshake_timeout: Option<Duration>,
    /// The certificates that clients of HTTP/2 get after the handshake.
    #[cfg(feature = "secondary-certificates")]
    pub(super) secondary: Option<crate::tls::SecondaryCertificates>,
    pub(super) on_upgrade: Option<TlsUpgradeHook>,
}

impl Default for TlsSettings {
    fn default() -> Self {
        Self {
            given: None,
            acceptor: None,
            handshake_timeout: Some(HANDSHAKE_TIMEOUT),
            #[cfg(feature = "secondary-certificates")]
            secondary: None,
            on_upgrade: None,
        }
    }
}

impl std::fmt::Debug for TlsSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut f = f.debug_struct("TlsSettings");
        f.field("enabled", &self.given.is_some())
            .field("handshake_timeout", &self.handshake_timeout);
        #[cfg(feature = "secondary-certificates")]
        f.field("secondary", &self.secondary);
        f.field("on_upgrade", &self.on_upgrade.is_some()).finish()
    }
}

impl TlsSettings {
    /// Makes the acceptor of the configuration given, for HTTP.
    pub(super) fn prepare(&mut self, http2: bool) {
        self.acceptor = self
            .given
            .as_ref()
            .map(|given| TlsAcceptor::from(Arc::new(for_http(given, http2))));
    }

    pub(super) fn acceptor(&self) -> Option<&TlsAcceptor> {
        self.acceptor.as_ref()
    }
}

#[cfg(feature = "origin-frame")]
impl super::Builder {
    /// Tells clients which origins they may send requests for on an HTTP/2
    /// connection over TLS, with an `ORIGIN` frame (RFC 8336) before
    /// anything else. `None` (the default) sends no frame, and leaves it to
    /// clients to find out (RFC 9113 §9.1.1).
    ///
    /// A client then uses a connection for these origins, if the
    /// certificate is valid for their hosts, and for the one it connected
    /// to: the server name it asked for, at the port of the server. So an
    /// empty list keeps connections to one origin. If the server is reached
    /// at another port than its origins have, behind a port mapping or as
    /// an alternative service (RFC 7838) say, list every origin (§2.3):
    /// a client may not use it for the others.
    ///
    /// Origins other than `http` and `https` ones are left out, and those
    /// with a host longer than a domain name can be. The service
    /// still gets every request, also for origins that are not listed, and
    /// can answer those with 421 (Misdirected Request).
    pub fn origins(mut self, origins: Option<Vec<whitetext_core::origin::Origin>>) -> Self {
        self.config.origins = origins.map(|origins| {
            origins
                .iter()
                .filter_map(|o| whitetext_h2::origin::parse(o.to_string().as_bytes()))
                .filter(|o| o.len() <= whitetext_h2::origin::OriginSet::MAX_ORIGIN_LEN)
                .collect()
        });
        self
    }
}

#[cfg(feature = "secondary-certificates")]
impl super::Builder {
    /// Proves to clients on HTTP/2 connections over TLS that the server has
    /// `certificates` besides the one of the handshake
    /// (draft-ietf-httpbis-secondary-server-certs-03), so that they can send
    /// requests for the hosts of all of them on one connection. `None` (the
    /// default) does not.
    ///
    /// Only clients that support it get them, right after their settings. It
    /// takes a signature for each certificate and connection, and clients
    /// may refuse to take many: whitetext ones take 100. A certificate chain
    /// has to fit in one frame, so in 16 KiB with most clients, and is left
    /// out if it does not.
    ///
    /// The service gets requests for all these hosts, and answers those that
    /// it does not serve with 421 (Misdirected Request). One that compares
    /// the host with [`TlsInfo::is_for`] would refuse those on a shared
    /// connection. Clients still look up the hosts in the DNS, unless
    /// `Builder::origins` (feature `origin-frame`) lists their origins and
    /// the client trusts that.
    ///
    /// The draft has no code points yet, so only clients that use the same
    /// experimental ones support it.
    pub fn secondary_certificates(
        mut self,
        certificates: Option<crate::tls::SecondaryCertificates>,
    ) -> Self {
        self.config.tls.secondary = certificates;
        self
    }
}

/// Lists `origins` in as many `ORIGIN` frames as they take.
#[cfg(feature = "origin-frame")]
fn send_origins(conn: &mut whitetext_h2::Connection, origins: &[String]) {
    // What every client takes (RFC 9113 §4.2).
    const MAX_PAYLOAD: usize = 16_384;
    let mut frame = Vec::new();
    let mut len = 0;
    for origin in origins {
        let entry = 2 + origin.len();
        if len + entry > MAX_PAYLOAD && !frame.is_empty() {
            let _ = conn.send_origin(&frame);
            frame.clear();
            len = 0;
        }
        frame.push(origin.as_str());
        len += entry;
    }
    // It fails only on a connection that already did.
    let _ = conn.send_origin(&frame);
}

/// `given` with what HTTP needs: the ALPN protocols, no early data, and
/// client authentication during the handshake only.
fn for_http(given: &ServerConfig, http2: bool) -> ServerConfig {
    let mut config = given.clone();
    config.alpn_protocols = ApplicationProtocol::PREFERENCE
        .into_iter()
        .filter(|p| http2 || *p != ApplicationProtocol::Http2)
        .map(|p| p.id().to_vec())
        .collect();
    config.max_early_data_size = 0;
    config.external_psk_replay_policy = None;
    // Deferred, it would leave a client that must authenticate
    // unauthenticated: HTTP/2 forbids to ask later (RFC 9113 §9.2.3), and
    // nothing here would.
    config.request_client_auth_after_handshake = false;
    config
}

/// Serves one TLS connection with `service` until it closes, and returns
/// the stream if it switched protocols.
///
/// `stream` comes from a handshake that the application ran, for example
/// to choose the configuration by the server name; [`Server`] runs its own
/// when [`Builder::tls`] is set, and this function ignores the TLS settings
/// of `config`. The connection speaks what ALPN selected: HTTP/2 for `h2`,
/// HTTP/1.1 for `http/1.1` or no selection. So the TLS configuration should
/// offer `h2` only if `config` has HTTP/2 on. It should also ask for client
/// certificates during the handshake: with
/// `request_client_auth_after_handshake`, even a client that must
/// authenticate is served without a certificate, which only an empty
/// [`TlsInfo::peer_certificates`] tells.
///
/// Fails with [`ErrorKind::Tls`] when ALPN selected another protocol, when
/// the connection carries early data or is still in its handshake, and when
/// `h2` was negotiated with a TLS version or cipher suite that RFC 9113
/// §9.2 prohibits: the client then gets a `GOAWAY` with
/// `INADEQUATE_SECURITY`.
///
/// Otherwise it is like [`serve_connection`].
///
/// [`Server`]: super::Server
/// [`Builder::tls`]: super::Builder::tls
/// [`serve_connection`]: super::serve_connection
pub async fn serve_tls_connection<'a, T, S>(
    mut stream: TlsStream<T>,
    service: &'a S,
    config: &'a Config,
) -> Result<Option<Upgraded<TlsStream<T>>>, Error>
where
    T: AsyncRead + AsyncWrite + Unpin,
    S: Service + ?Sized,
{
    let info = if stream.early_data().is_some() {
        Err(TlsError::HandshakeIncomplete)
    } else {
        TlsInfo::of_server(stream.get_ref().1)
    };
    let info = match info {
        Ok(info) => info,
        // The stream is dropped rather than shut down: a shutdown would
        // wait for the rest of the handshake.
        Err(TlsError::HandshakeIncomplete) => return Err(TlsError::HandshakeIncomplete.into()),
        Err(error) => return refuse(stream, config, error).await,
    };
    match info.protocol() {
        ApplicationProtocol::Http11 => {
            let security = Security::tls(info);
            super::conn::serve_http1(stream, service, config, security, (Vec::new(), None)).await
        }
        #[cfg(feature = "h2")]
        ApplicationProtocol::Http2 => {
            let Some(http2) = &config.http2 else {
                return refuse(stream, config, TlsError::UnsupportedProtocol).await;
            };
            let adequate = info.check_http2();
            let security = Security::tls(info);
            #[cfg(feature = "webtransport")]
            let http2 = config.http2_for(http2, security.carries_sessions(&stream));
            #[cfg(not(feature = "webtransport"))]
            let http2 = http2.clone();
            #[cfg(feature = "secondary-certificates")]
            let http2 = {
                let mut http2 = http2;
                http2.server_certificates = config.tls.secondary.is_some();
                http2
            };
            let mut conn = whitetext_h2::Connection::server(http2);
            if adequate.is_err() {
                let code = whitetext_h2::frame::ErrorCode::INADEQUATE_SECURITY;
                conn.abort(code, "TLS parameters");
            }
            #[cfg(feature = "origin-frame")]
            if let Some(origins) = &config.origins {
                send_origins(&mut conn, origins);
            }
            let served = super::h2::serve(stream, service, config, security, conn, &[]).await;
            adequate?;
            served.map(|()| None)
        }
        #[cfg(not(feature = "h2"))]
        ApplicationProtocol::Http2 => refuse(stream, config, TlsError::UnsupportedProtocol).await,
    }
}

/// Closes a connection that cannot be served.
async fn refuse<T, U>(
    mut stream: TlsStream<T>,
    config: &Config,
    error: TlsError,
) -> Result<U, Error>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    super::conn::shutdown(&mut stream, config).await;
    Err(error.into())
}

/// Runs `future` for at most `limit`.
async fn within<F: Future>(limit: Option<Duration>, future: F) -> Result<F::Output, Error> {
    match limit {
        Some(limit) => tokio::time::timeout(limit, future)
            .await
            .map_err(|_| ErrorKind::Timeout.into()),
        None => Ok(future.await),
    }
}

/// Serves a connection that the server accepted, from its TLS handshake.
/// Errors end the connection only.
pub(super) async fn serve_accepted<S: Service>(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    peer: SocketAddr,
    service: Arc<S>,
    config: &Config,
) -> Result<(), Error> {
    #[cfg(feature = "forwarded")]
    let local = stream.local_addr().ok();
    #[cfg(not(feature = "forwarded"))]
    let _ = peer;
    let stream = within(config.tls.handshake_timeout, acceptor.accept(stream)).await??;
    #[cfg(feature = "forwarded")]
    let upgraded = match &config.forwarded {
        Some(forwarding) => {
            let service = super::forwarded::Forwarder {
                forwarding: forwarding.clone().secure(true),
                peer: Some(peer),
                local,
                inner: service,
            };
            serve_tls_connection(stream, &service, config).await?
        }
        None => serve_tls_connection(stream, &*service, config).await?,
    };
    #[cfg(not(feature = "forwarded"))]
    let upgraded = serve_tls_connection(stream, &*service, config).await?;
    let Some(upgraded) = upgraded else {
        return Ok(());
    };
    #[cfg(any(feature = "ws", feature = "capsule"))]
    let upgraded = match upgraded.hand_over() {
        super::Delivery::Taken => return Ok(()),
        super::Delivery::Refused(mut io) => {
            super::conn::shutdown(&mut io, config).await;
            return Ok(());
        }
        super::Delivery::Unclaimed(upgraded) => upgraded,
    };
    match &config.tls.on_upgrade {
        Some(hook) => hook(upgraded),
        // Closed with a closure alert, which a server must try to send (RFC
        // 9112 §9.8).
        None => {
            let mut io = upgraded.io;
            super::conn::shutdown(&mut io, config).await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use browntls::pki_types::UnixTime;
    use browntls::psk::{ExternalPskReplayDecision, ExternalPskReplayKey, ExternalPskReplayPolicy};
    use browntls::server::{ClientHello, ResolvesServerCert};
    use browntls::sign::CertifiedKey;

    use super::*;

    #[derive(Debug)]
    struct Everything;

    impl ResolvesServerCert for Everything {
        fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            None
        }
    }

    impl ExternalPskReplayPolicy for Everything {
        fn check_and_mark(
            &self,
            _: &ExternalPskReplayKey,
            _: UnixTime,
        ) -> ExternalPskReplayDecision {
            ExternalPskReplayDecision::FirstUse
        }
    }

    /// What a client learns from a server with `origins`.
    #[cfg(feature = "origin-frame")]
    fn learned(origins: &[&str]) -> (usize, Vec<String>) {
        use whitetext_core::origin::Origin;
        use whitetext_h2::{Connection, Event};

        let origins = origins
            .iter()
            .map(|o| Origin::parse(o.as_bytes()).unwrap())
            .chain([Origin::opaque()])
            .collect();
        let config = super::super::Server::builder()
            .origins(Some(origins))
            .config();
        let mut server = Connection::server(whitetext_h2::Config::default());
        send_origins(&mut server, config.origins.as_ref().unwrap());
        let mut config = whitetext_h2::Config::default();
        config.initial_origin = Some("https://a.example:8443".into());
        let mut client = Connection::client(config);
        client.recv(server.pending_transmit()).unwrap();
        let mut changes = 0;
        while let Some(event) = client.poll_event() {
            changes += usize::from(event == Event::OriginSetChanged);
        }
        let set = client.origin_set().unwrap();
        (changes, set.origins().map(str::to_owned).collect())
    }

    #[cfg(feature = "origin-frame")]
    #[test]
    fn clients_learn_the_origins() {
        assert_eq!(learned(&[]), (1, vec!["https://a.example:8443".into()]));
        let too_long = format!("https://{}", "a".repeat(300));
        let (changes, origins) =
            learned(&["https://B.example:443", "ftp://c.example:21", &too_long]);
        assert_eq!(changes, 1);
        assert_eq!(origins, ["https://a.example:8443", "https://b.example"]);
        // More than one frame holds.
        let many: Vec<_> = (0..100)
            .map(|i| format!("https://{i}.{}", "a".repeat(200)))
            .collect();
        let many: Vec<_> = many.iter().map(String::as_str).collect();
        let (changes, origins) = learned(&many);
        assert_eq!((changes, origins.len()), (2, 101));
    }

    #[test]
    fn unsafe_settings_are_turned_off() {
        let mut given = ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Everything));
        given.max_early_data_size = 1024;
        given.external_psk_replay_policy = Some(Arc::new(Everything));
        given.request_client_auth_after_handshake = true;
        for http2 in [false, true] {
            let config = for_http(&given, http2);
            assert_eq!(config.max_early_data_size, 0);
            assert!(config.external_psk_replay_policy.is_none());
            assert!(!config.request_client_auth_after_handshake);
            assert_eq!(config.alpn_protocols.len(), 1 + usize::from(http2));
        }
    }
}
