//! Opening WebTransport sessions (draft-ietf-webtrans-http2-16).

use whitetext_core::webtransport::{
    Config, Role, Session, UPGRADE_TOKEN, available_protocols_value, check_response,
    selected_protocol,
};
use whitetext_core::{
    HeaderName, Method, Protocol, Request, RequestHead, ResponseHead, Scheme, Uri,
};

use super::{Builder, Client};
use crate::body::Body;
use crate::error::{Error, ErrorKind};
use crate::tunnel::Transport;
use crate::webtransport::WebTransport;

/// Pieces of capsules buffered in the request body of a session.
const TUNNEL_CHANNEL: usize = 4;

impl Builder {
    /// The settings of WebTransport sessions
    /// ([`Client::webtransport`]): what a server may send in each before
    /// the application takes it. The default is that of [`Config`].
    ///
    /// With this, the windows go in the settings of HTTP/2 connections over
    /// TLS, where a server learns of them before the first session, and
    /// take the place of `Config::webtransport` in
    /// [`https_http2_config`](Self::https_http2_config). Without it, a
    /// server may open streams one round trip after it accepted a session.
    pub fn webtransport(mut self, config: Config) -> Self {
        self.config.webtransport = Some(config);
        self
    }
}

impl super::builder::Config {
    /// Puts the windows of sessions in the settings of the connections that
    /// carry them.
    pub(super) fn announce_webtransport(&mut self) {
        if let (Some(config), Some(http2)) = (&self.webtransport, &mut self.https_http2) {
            http2.webtransport = Some(config.windows);
        }
    }
}

impl Client {
    /// Opens a WebTransport session for `uri`, as
    /// [`webtransport_with`](Self::webtransport_with) does without header
    /// fields or application protocols.
    ///
    /// ```no_run
    /// # async fn run(tls: whitetext::tls::browntls::ClientConfig)
    /// #     -> Result<(), Box<dyn std::error::Error>> {
    /// use tokio::io::{AsyncReadExt, AsyncWriteExt};
    /// use whitetext::client::Client;
    ///
    /// let client = Client::builder().tls(tls).build();
    /// let session = client.webtransport("https://example.com/echo").await?;
    /// let (mut send, mut recv) = session.open_bi().await?;
    /// send.write_all(b"hello").await?;
    /// send.finish()?;
    /// let mut answer = Vec::new();
    /// recv.read_to_end(&mut answer).await?;
    /// session.send_datagram(b"bye").await?;
    /// session.close(0, "done");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn webtransport(&self, uri: &str) -> Result<WebTransport, Error> {
        let uri = Uri::from_bytes(uri.as_bytes()).map_err(|_| ErrorKind::InvalidUri)?;
        let head = RequestHead::from_uri(Method::CONNECT, uri);
        let (session, _) = self.webtransport_with(head, &[]).await?;
        Ok(session)
    }

    /// Opens a WebTransport session with the request made of `head`, for an
    /// `https` URI, which may carry fields such as `Origin`. Returns the
    /// session with the server's response.
    ///
    /// `protocols` are the application protocols that the client offers,
    /// the most preferred first (§3.3), of printable ASCII characters:
    /// [`WebTransport::protocol`] tells which the server chose, if it did.
    /// If it chose another one, the session ends and this fails with
    /// [`ErrorKind::WebTransportProtocol`].
    ///
    /// The request is an extended `CONNECT` on the HTTP/2 connection to the
    /// host, which other requests share. So this needs a TLS configuration
    /// ([`Builder::tls`]), HTTP/2 ([`Builder::https_http2`], on by
    /// default), and a server that selects it, or it fails with
    /// [`ErrorKind::UnsupportedScheme`] or
    /// [`TlsError::UnsupportedProtocol`](crate::tls::TlsError::UnsupportedProtocol).
    /// It fails with `SendError::WebTransportDisabled` if the settings of the
    /// server do not enable WebTransport, with
    /// [`TlsError::NoExporter`](crate::tls::TlsError::NoExporter) on a TLS
    /// 1.2 connection without the extended master secret (§7), and with
    /// [`ErrorKind::TunnelRefused`] if the final response has another status
    /// than 2xx: a redirect is not followed. The method of `head` and its
    /// fields for WebTransport and capsules are replaced. Only connecting
    /// has a time limit; wrap the call in `tokio::time::timeout` to bound
    /// the rest.
    pub async fn webtransport_with(
        &self,
        mut head: RequestHead,
        protocols: &[&str],
    ) -> Result<(WebTransport, ResponseHead), Error> {
        if head.scheme != Some(Scheme::HTTPS) {
            return Err(ErrorKind::UnsupportedScheme.into());
        }
        let invalid = |_| Error::new(ErrorKind::InvalidUri);
        head.method = Method::CONNECT;
        head.protocol = Some(Protocol::from_bytes(UPGRADE_TOKEN.as_bytes()).map_err(invalid)?);
        for name in [
            HeaderName::CAPSULE_PROTOCOL,
            HeaderName::WEBTRANSPORT_INIT,
            HeaderName::WT_AVAILABLE_PROTOCOLS,
        ] {
            head.headers.remove(name);
        }
        // The settings of the connection count only if the server
        // acknowledged them by its response (§4.3.1).
        let config = self.inner.config.webtransport.as_ref();
        let windows = config.map_or_else(|| Config::default().windows, |c| c.windows);
        head.headers
            .append(HeaderName::WEBTRANSPORT_INIT, windows.to_init_value());
        if !protocols.is_empty() {
            let value = available_protocols_value(protocols.iter().copied())
                .map_err(|_| ErrorKind::InvalidProtocolName)?;
            head.headers
                .append(HeaderName::WT_AVAILABLE_PROTOCOLS, value);
        }

        let (sender, body) = Body::channel(TUNNEL_CHANNEL);
        let response = self.request(Request::new(head, body)).await?;
        let (head, mut incoming) = response.into_parts();
        if !head.status.is_success() {
            return Err(ErrorKind::TunnelRefused(Box::new(head)).into());
        }
        if !check_response(&head) {
            return Err(whitetext_core::capsule::CapsuleError::Malformed.into());
        }
        let protocol = selected_protocol(&head.headers).filter(|_| !protocols.is_empty());
        if let Some(protocol) = &protocol
            && !protocols.contains(&protocol.as_str())
        {
            // Dropping the bodies resets the stream.
            return Err(ErrorKind::WebTransportProtocol(protocol.clone()).into());
        }
        let mut link = incoming
            .take_webtransport()
            .ok_or(ErrorKind::ConnectionClosed)?;
        let limits = link.established().await?;
        let session = Session::new(
            Role::Client,
            link.config.clone(),
            limits.local,
            limits.remote,
        );
        let transport = Transport::Tunnel(incoming, sender);
        let session = WebTransport::linked(session, transport, link, protocol);
        Ok((session, head))
    }
}
