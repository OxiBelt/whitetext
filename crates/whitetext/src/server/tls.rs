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
    pub(super) on_upgrade: Option<TlsUpgradeHook>,
}

impl Default for TlsSettings {
    fn default() -> Self {
        Self {
            given: None,
            acceptor: None,
            handshake_timeout: Some(HANDSHAKE_TIMEOUT),
            on_upgrade: None,
        }
    }
}

impl std::fmt::Debug for TlsSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsSettings")
            .field("enabled", &self.given.is_some())
            .field("handshake_timeout", &self.handshake_timeout)
            .field("on_upgrade", &self.on_upgrade.is_some())
            .finish()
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
            let mut conn = whitetext_h2::Connection::server(http2.clone());
            let adequate = info.check_http2();
            if adequate.is_err() {
                let code = whitetext_h2::frame::ErrorCode::INADEQUATE_SECURITY;
                conn.abort(code, "TLS parameters");
            }
            let security = Security::tls(info);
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
