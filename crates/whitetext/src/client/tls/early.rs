//! Requests in TLS early data (0-RTT, RFC 8470).
//!
//! A new connection that resumes a TLS session can carry a request right
//! after its `ClientHello`, a round trip before the handshake is done. Such
//! a request can be replayed, so only the request that a connection is
//! opened for goes out in early data, and only if its method is safe and it
//! has no content. Everything after it waits for the handshake.
//!
//! The server may refuse early data as a whole: the request is then sent
//! again, on the same connection, as if that was new (§4), maybe with
//! another protocol than the one it went out with. Or the server refuses
//! the request with 425 (Too Early): it is then sent again after the
//! handshake (§5.2).

use std::io;
use std::net::SocketAddr;

use browntls::tokio::client::{EarlyDataOutcome, TlsStream};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
#[cfg(feature = "h2")]
use tokio::sync::oneshot;
#[cfg(feature = "h2")]
use whitetext_core::Method;
use whitetext_core::{HeaderMap, HeaderName, Request, RequestHead, Response, StatusCode};
use whitetext_h1::conn::ClientConnection;
#[cfg(feature = "h2")]
use whitetext_h2::Connection;

use super::{TlsIo, connect, connect_tcp, server_name};
use crate::body::Body;
#[cfg(feature = "early-data")]
use crate::client::Builder;
#[cfg(feature = "h2")]
use crate::client::h2;
use crate::client::pool::{Key, Pooled};
use crate::client::stream::Stream;
use crate::client::{Client, Inner, OnInformational, exchange};
use crate::error::{Error, ErrorKind};
use crate::tls::ApplicationProtocol;

#[cfg(feature = "early-data")]
impl Builder {
    /// Whether requests may go out in TLS early data (0-RTT, RFC 8470;
    /// default off), which saves a round trip on a connection to a server
    /// that the client was connected to before.
    ///
    /// **Early data can be replayed**: an attacker who copies it can make
    /// the server, or another one with the same certificate, process the
    /// request again, and it is not forward secret (RFC 8446 §2.3). So the
    /// client sends in it only the request that it opens a connection for,
    /// if its method is safe ([`Method::is_safe`]) and it has no content.
    /// Leave this off if a server has `GET` resources that change
    /// something, or if requests carry credentials that need forward
    /// secrecy.
    ///
    /// It takes TLS 1.3, a server that accepts early data, and a TLS
    /// session of an earlier connection, which the store of the
    /// configuration ([`tls`](Self::tls)) keeps (`ClientConfig::resumption`).
    /// Without them the request waits for the handshake, as it does if it
    /// does not fit in what the server accepts, or if `ConcealedKeys`
    /// authenticate it, which takes a complete handshake. Alternative
    /// services (RFC 7838) get no early data.
    ///
    /// A server that refuses the early data gets the request again after
    /// the handshake, and so does one that answers 425 (Too Early), once:
    /// the second answer goes to the caller. If a connection that opens
    /// with early data fails before its handshake is done, or turns out not
    /// to be needed because another HTTP/2 connection to the host opened
    /// meanwhile, the request goes out on another one, not in early data.
    /// In each case the server may see the request twice.
    ///
    /// A gateway must not use early data for a request unless that arrived
    /// in early data or with an `Early-Data` field (§4): it should forward
    /// other requests with a client that has this off. The 425 for a
    /// request with that field goes to the caller, since a gateway must
    /// forward it (§5.2).
    ///
    /// [`Method::is_safe`]: crate::Method::is_safe
    pub fn early_data(mut self, enabled: bool) -> Self {
        self.config.tls.early_data = enabled;
        self
    }
}

/// A connection whose early data, one request, the server accepted: the
/// response to it comes next.
pub(super) enum InFlight {
    Http1(ClientConnection),
    #[cfg(feature = "h2")]
    Http2(Box<h2::First>),
}

/// Where the response to a request that went out in early data comes from.
#[cfg(feature = "h2")]
#[derive(Debug)]
pub(in crate::client) enum Sent {
    /// An HTTP/1.1 connection of its own.
    Http1(Box<Pooled>),
    /// The HTTP/2 connection opened for it.
    Http2(h2::Live, oneshot::Receiver<h2::Outcome>),
}

#[cfg(feature = "h2")]
impl Sent {
    /// The HTTP/2 connection that the request went out on.
    pub(super) fn http2(&self) -> Option<&h2::Live> {
        match self {
            Self::Http1(_) => None,
            Self::Http2(live, _) => Some(live),
        }
    }
}

impl InFlight {
    /// Puts `head`, a request without content, on a new connection that
    /// speaks what `alpn` selects, with the bytes to send. `None` if the
    /// client would not use that protocol, or cannot send the request:
    /// sending it after the handshake tells why.
    /// With `http1`, only HTTP/1.1 is on offer.
    fn new(
        inner: &Inner,
        (key, remote): (&Key, SocketAddr),
        alpn: Option<&[u8]>,
        http1: bool,
        head: &RequestHead,
    ) -> Option<(Self, Vec<u8>)> {
        #[cfg(not(feature = "h2"))]
        let _ = (http1, key, remote);
        match ApplicationProtocol::negotiated(alpn).ok()? {
            ApplicationProtocol::Http11 => {
                let mut conn = inner.http1();
                conn.send_request(head.clone()).ok()?;
                conn.finish(&HeaderMap::new()).ok()?;
                let bytes = conn.take_output();
                Some((Self::Http1(conn), bytes))
            }
            #[cfg(feature = "h2")]
            ApplicationProtocol::Http2 if !http1 => {
                let mut config = inner.config.https_http2.clone()?;
                inner.set_initial_origin(key, remote, &mut config);
                let mut conn = Connection::client(config);
                let id = conn.send_request(head, true).ok()?;
                let bytes = conn.pending_transmit().to_vec();
                conn.consume_transmit(bytes.len());
                let first = h2::First {
                    conn,
                    id,
                    no_content: head.method == Method::HEAD,
                    on_informational: None,
                };
                Some((Self::Http2(Box::new(first)), bytes))
            }
            // Not on offer.
            ApplicationProtocol::Http2 => None,
        }
    }
}

impl Client {
    /// Whether a request may go out in early data: only one that does no
    /// harm when it is replayed (RFC 8470 §4), and whose credentials do not
    /// come from the complete handshake. An alternative service may be
    /// another server than the one that the TLS session is from, so it gets
    /// none.
    pub(super) fn may_go_early(&self, key: &Key, head: &RequestHead, body: &Body) -> bool {
        if key.is_alternative() {
            return false;
        }
        #[cfg(feature = "concealed")]
        if self.inner.config.concealed.covers(head) {
            return false;
        }
        self.inner.tls.as_ref().is_some_and(|t| t.early.is_some())
            && head.method.is_safe()
            && head.protocol.is_none()
            && body.is_empty()
    }

    /// Sends a prepared request without content on a new HTTP/1.1
    /// connection, in early data if possible.
    pub(super) async fn dispatch_http1_early(
        &self,
        key: &Key,
        head: RequestHead,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        let (io, in_flight) = self.inner.connect_tls_early(key, &[], true, &head).await?;
        let mut pooled = self.inner.pooled(Stream::Tls(io));
        // Nothing else was on offer.
        let Some(InFlight::Http1(conn)) = in_flight else {
            let request = Request::new(head, Body::empty());
            let slot = self.pool_slot(key);
            return exchange::run(pooled, request, slot, on_informational.cloned()).await;
        };
        pooled.conn = conn;
        let response = self.resume(key, pooled, &head, on_informational).await?;
        if !is_too_early(&head, &response) {
            return Ok(response);
        }
        drop(response);
        self.dispatch_http1(key, None, head, Body::empty(), on_informational)
            .await
    }

    /// Waits for the response to `head`, which went out in early data.
    #[cfg(feature = "h2")]
    pub(super) async fn response(
        &self,
        key: &Key,
        head: &RequestHead,
        sent: Sent,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        match sent {
            Sent::Http1(pooled) => self.resume(key, *pooled, head, on_informational).await,
            Sent::Http2(_, outcome) => match outcome.await {
                Ok(h2::Outcome::Done(result)) => result,
                _ => Err(ErrorKind::ConnectionClosed.into()),
            },
        }
    }

    /// Takes the response to `head`, which was sent on `pooled`.
    async fn resume(
        &self,
        key: &Key,
        pooled: Pooled,
        head: &RequestHead,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        exchange::resume(
            pooled,
            head.method.clone(),
            self.pool_slot(key),
            on_informational.cloned(),
        )
        .await
    }
}

impl Inner {
    /// Opens a TLS connection to `key`, within the connect timeout, and
    /// sends `head`, a request without content, in early data if there is a
    /// TLS session for it. Returns the connection after its handshake, and
    /// what it carries if the server accepted the request; otherwise it is
    /// a new connection. With `http1`, only HTTP/1.1 is on offer. The
    /// connection goes to one of `addresses`, if there are any.
    pub(super) async fn connect_tls_early(
        &self,
        key: &Key,
        addresses: &[SocketAddr],
        http1: bool,
        head: &RequestHead,
    ) -> Result<(Box<TlsIo>, Option<InFlight>), Error> {
        let Some(connector) = self.tls.as_ref().and_then(|tls| tls.early.as_ref()) else {
            return Err(ErrorKind::UnsupportedScheme.into());
        };
        let open = async {
            // Before anything goes to the network.
            server_name(key)?;
            let tcp = connect_tcp(&self.config.dial, key, addresses).await?;
            let stream = connect(connector, key, tcp, http1).await?;
            if stream.early_data_outcome() != EarlyDataOutcome::Pending {
                return Ok((self.secured(key, stream, http1)?, None));
            }
            match self.send_early(key, stream, http1, head).await {
                Ok((stream, in_flight)) => Ok((self.secured(key, stream, http1)?, in_flight)),
                // A server that went back to TLS 1.2 fails such a handshake
                // (RFC 8446 §D.3), and others may not cope with early data.
                Err(_) => {
                    let tcp = connect_tcp(&self.config.dial, key, addresses).await?;
                    Ok((self.handshake(key, tcp, http1).await?, None))
                }
            }
        };
        self.within_connect_timeout(key, open).await
    }

    /// Sends `head` on `stream`, which waits for early data, if it fits,
    /// and completes the handshake.
    async fn send_early(
        &self,
        key: &Key,
        mut stream: TlsStream<TcpStream>,
        http1: bool,
        head: &RequestHead,
    ) -> io::Result<(TlsStream<TcpStream>, Option<InFlight>)> {
        // What the session was used with is what the server has to select
        // to accept the early data (RFC 8446 §4.2.10).
        let alpn = stream.get_ref().1.early_data_alpn().map(<[u8]>::to_vec);
        let mut in_flight = None;
        let peer = (key, stream.get_ref().0.peer_addr()?);
        if let Some((sent, bytes)) = InFlight::new(self, peer, alpn.as_deref(), http1, head) {
            let early = stream.get_mut().1.early_data();
            if early.is_some_and(|early| bytes.len() <= early.bytes_left()) {
                stream.write_all(&bytes).await?;
                in_flight = Some(sent);
            }
        }
        if !matches!(
            stream.finish_early_data().await?,
            EarlyDataOutcome::Accepted { .. }
        ) {
            // The server read none of it: the connection is new.
            stream.acknowledge_rejected_early_data();
            return Ok((stream, None));
        }
        if stream.get_ref().1.alpn_protocol() != alpn.as_deref() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((stream, in_flight))
    }
}

/// Whether `response` asks to send the request `head`, which went out in
/// early data, again after the handshake (RFC 8470 §5.2). One with an
/// `Early-Data` field could be a replay on an earlier hop, which only the
/// client there can send again.
pub(super) fn is_too_early(head: &RequestHead, response: &Response<Body>) -> bool {
    response.status() == StatusCode::TOO_EARLY && !head.headers.contains(HeaderName::EARLY_DATA)
}
