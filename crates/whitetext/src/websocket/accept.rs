//! Accepting WebSocket connections in a server's service.

use std::fmt;
use std::future::{Future, IntoFuture};
use std::pin::Pin;

use tokio::sync::oneshot;
use whitetext_core::{Request, RequestHead, Response};
use whitetext_ws::conn::Connection;
use whitetext_ws::handshake::ServerHandshake;

use super::{Config, Io, Transport, WebSocket};
#[cfg(feature = "permessage-deflate")]
use super::{DeflateConfig, DeflateParams};
use crate::body::Body;
use crate::error::{Error, ErrorKind};

/// Frames buffered in the response body of an HTTP/2 WebSocket.
const TUNNEL_CHANNEL: usize = 4;

/// A client's opening handshake that a service read (§4.2.1, RFC 8441 §5).
///
/// The service answers with the response of [`accept`](Self::accept),
/// and a task of its own awaits the [`Upgrade`], which yields the
/// [`WebSocket`] once the server sent that response. Over HTTP/1.1 the
/// connection is handed over after the 101 response, so a service that
/// awaits the `Upgrade` before it returns the response waits forever;
/// with [`serve_connection`](crate::server::serve_connection), hand the
/// [`Upgraded`](crate::server::Upgraded) it returns over with
/// [`Upgraded::deliver`](crate::server::Upgraded::deliver).
pub struct Accept {
    handshake: ServerHandshake,
    head: RequestHead,
    body: Body,
    config: Config,
    #[cfg(feature = "permessage-deflate")]
    deflate: Option<DeflateConfig>,
}

impl fmt::Debug for Accept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut f = f.debug_struct("Accept");
        f.field("handshake", &self.handshake)
            .field("head", &self.head)
            .field("config", &self.config);
        #[cfg(feature = "permessage-deflate")]
        f.field("deflate", &self.deflate);
        f.finish_non_exhaustive()
    }
}

impl Accept {
    /// Whether `head` asks for a WebSocket connection, valid or not: route
    /// such a request to [`read`](Self::read). An HTTP/1.0 `Upgrade` does
    /// not count, since a server MUST ignore it (RFC 9110 §7.8).
    pub fn is_websocket(head: &RequestHead) -> bool {
        ServerHandshake::is_websocket(head)
    }

    /// Reads the opening handshake of `request`: an HTTP/1.1 `GET` with
    /// `Upgrade: websocket`, or an extended `CONNECT` with the `websocket`
    /// protocol over HTTP/2. An invalid one gets the response that refuses
    /// it: 426 (Upgrade Required) with the supported version for another
    /// WebSocket version, 400 otherwise.
    pub fn read(request: Request<Body>) -> Result<Self, Response<Body>> {
        let (head, body) = request.into_parts();
        match ServerHandshake::read(&head) {
            Ok(handshake) => Ok(Self {
                handshake,
                head,
                body,
                config: Config::default(),
                #[cfg(feature = "permessage-deflate")]
                deflate: None,
            }),
            Err(error) => Err(Response::new(error.response(), Body::empty())),
        }
    }

    /// The request.
    pub fn head(&self) -> &RequestHead {
        &self.head
    }

    /// The subprotocols the client offered, in its order of preference.
    pub fn protocols(&self) -> impl Iterator<Item = &str> {
        self.handshake.protocols()
    }

    /// The limits of the connection.
    pub fn config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }

    /// The extensions the client offered, in its order of preference
    /// (§9.1), as [`whitetext::ws::extension::Extension`]s; empty if its
    /// `Sec-WebSocket-Extensions` is not valid.
    ///
    /// [`whitetext::ws::extension::Extension`]: whitetext_ws::extension::Extension
    pub fn extensions(&self) -> &[whitetext_ws::extension::Extension] {
        self.handshake.extensions()
    }

    /// Accepts `permessage-deflate` (RFC 7692) with `config` if the client
    /// offered it acceptably, to compress messages; it is declined
    /// otherwise.
    #[cfg(feature = "permessage-deflate")]
    pub fn deflate(mut self, config: DeflateConfig) -> Self {
        self.deflate = Some(config);
        self
    }

    /// Accepts the connection with `protocol`, one of the subprotocols the
    /// client offered, or none: the response to answer with (101 over
    /// HTTP/1.1, 200 over HTTP/2, §4.2.2) and the [`Upgrade`] that yields
    /// the [`WebSocket`]. Add fields such as cookies to the response
    /// before sending it. Fails with [`ErrorKind::WebSocketHandshake`] for
    /// a protocol the client did not offer.
    pub fn accept(self, protocol: Option<&str>) -> Result<(Response<Body>, Upgrade), Error> {
        #[cfg_attr(not(feature = "permessage-deflate"), allow(unused_mut))]
        let mut head = self.handshake.response(protocol)?;
        #[cfg(feature = "permessage-deflate")]
        let deflate = self.deflate.and_then(|config| {
            let params = self.handshake.accept_deflate(&config)?;
            params.apply(&mut head);
            Some((params, config))
        });
        let (body, inner) = if self.handshake.is_extended_connect() {
            let (sender, out) = Body::channel(TUNNEL_CHANNEL);
            (out, Inner::Ready(Transport::Tunnel(self.body, sender)))
        } else {
            let (claim, handover) = oneshot::channel();
            (Body::upgrade(claim), Inner::Pending(handover))
        };
        let upgrade = Upgrade {
            inner,
            protocol: protocol.map(String::from),
            config: self.config,
            #[cfg(feature = "permessage-deflate")]
            deflate,
        };
        Ok((Response::new(head, body), upgrade))
    }
}

/// The [`WebSocket`] of an accepted handshake, once the response is sent:
/// `.await` it in a task of its own. It fails with
/// [`ErrorKind::ConnectionClosed`] if the connection closed before.
pub struct Upgrade {
    inner: Inner,
    protocol: Option<String>,
    config: Config,
    #[cfg(feature = "permessage-deflate")]
    deflate: Option<(DeflateParams, DeflateConfig)>,
}

enum Inner {
    /// The HTTP/1.1 connection, once its 101 response is written.
    Pending(oneshot::Receiver<(Box<dyn Io>, Vec<u8>)>),
    /// The HTTP/2 stream's bodies.
    Ready(Transport),
}

impl fmt::Debug for Upgrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let carrier = match self.inner {
            Inner::Pending(_) => "http/1.1",
            Inner::Ready(_) => "h2",
        };
        let mut f = f.debug_struct("Upgrade");
        f.field("carrier", &carrier)
            .field("protocol", &self.protocol)
            .field("config", &self.config);
        #[cfg(feature = "permessage-deflate")]
        f.field("deflate", &self.deflate);
        f.finish()
    }
}

impl IntoFuture for Upgrade {
    type Output = Result<WebSocket, Error>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move {
            let transport = match self.inner {
                Inner::Pending(handover) => {
                    let (io, input) = handover
                        .await
                        .map_err(|_| Error::new(ErrorKind::ConnectionClosed))?;
                    Transport::Io(io, input)
                }
                Inner::Ready(transport) => transport,
            };
            let conn = Connection::server(self.config);
            #[cfg(feature = "permessage-deflate")]
            if let Some((params, config)) = self.deflate {
                let conn = conn.with_deflate(&params, &config);
                return Ok(
                    WebSocket::start(conn, transport, self.protocol).with_deflate(Some(params))
                );
            }
            Ok(WebSocket::start(conn, transport, self.protocol))
        })
    }
}
