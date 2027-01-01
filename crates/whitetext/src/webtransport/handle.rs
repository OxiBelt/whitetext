//! The handle of a session.

use std::fmt;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use whitetext_core::webtransport::{
    CloseReason, DatagramError, Direction, Session, StreamError, StreamId, exporter_context,
};
use whitetext_h2::webtransport::SessionLimits;

use super::carrier::{Export, Link};
use super::driver;
use super::shared::Handle;
use super::stream::{RecvStream, SendStream};
use crate::error::{Error, ErrorKind};
use crate::tls::TlsError;
use crate::tunnel::Transport;

/// The most keying material that TLS 1.3 exports at once with SHA-256.
const MAX_EXPORT: usize = 255 * 32;

/// A WebTransport session on Tokio.
///
/// Either end opens streams, with [`open_bi`](Self::open_bi) and
/// [`open_uni`](Self::open_uni), and takes those of the other with
/// [`accept_bi`](Self::accept_bi) and [`accept_uni`](Self::accept_uni);
/// datagrams go with [`send_datagram`](Self::send_datagram) and
/// [`recv_datagram`](Self::recv_datagram). All work at the same time on
/// clones of the session. It ends with [`close`](Self::close), or with code
/// 0 when the last clone and the last of its streams are dropped, after
/// sending what was written.
///
/// A task of its own moves the session, so nothing has to be polled for the
/// others to go on. What the peer sends waits until it is taken, up to the
/// windows of the [`Config`](super::Config): take the streams that the peer
/// opens, or do not allow them.
///
/// Once the session is over, everything fails with
/// [`ErrorKind::WebTransport`], which tells how it ended, except that the
/// streams and the datagrams that came before are still there.
#[derive(Clone)]
pub struct WebTransport {
    handle: Handle,
    connection: Option<Connection>,
}

/// What a session knows of the HTTP/2 connection that it is on.
#[derive(Clone, Debug)]
struct Connection {
    id: u32,
    protocol: Option<String>,
    exports: mpsc::Sender<Export>,
}

impl fmt::Debug for WebTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebTransport")
            .field("id", &self.id())
            .field("protocol", &self.protocol())
            .finish_non_exhaustive()
    }
}

impl WebTransport {
    /// Runs `session`, which was just established, over `transport`, in a
    /// task that this starts.
    ///
    /// It is for applications that speak HTTP/2 themselves, such as with
    /// `whitetext_h2::Connection`, or that carry sessions over something
    /// else: `transport` is the data stream of the extended `CONNECT`
    /// request. A session that ends shuts the transport down, and reads it to
    /// its end for up to 10 seconds. After an error of the peer or of the
    /// transport it is dropped without shutting it down, which the
    /// application has to turn into a reset of the HTTP/2 stream.
    ///
    /// ```
    /// use tokio::io::{AsyncReadExt, AsyncWriteExt};
    /// use whitetext::webtransport::{Config, Limits, Role, Session, WebTransport};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let (a, b) = tokio::io::duplex(1024);
    /// let none = Limits::default();
    /// let session = |role| Session::new(role, Config::default(), none, none);
    /// let client = WebTransport::new(session(Role::Client), a);
    /// let server = WebTransport::new(session(Role::Server), b);
    ///
    /// let mut out = client.open_uni().await?;
    /// out.write_all(b"hello").await?;
    /// out.finish()?;
    ///
    /// let mut data = Vec::new();
    /// server.accept_uni().await?.read_to_end(&mut data).await?;
    /// assert_eq!(data, b"hello");
    /// # Ok(())
    /// # }
    /// ```
    pub fn new<T>(session: Session, transport: T) -> Self
    where
        T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let handle = Handle::new(session);
        let transport = Transport::Io(Box::new(transport), Vec::new());
        tokio::spawn(driver::run(handle.shared(), transport, None));
        Self {
            handle,
            connection: None,
        }
    }

    /// Runs the session `session` of `link`, for the application protocol
    /// `protocol`, over `transport`.
    pub(crate) fn linked(
        session: Session,
        transport: Transport,
        link: Link,
        protocol: Option<String>,
    ) -> Self {
        let handle = Handle::new(session);
        tokio::spawn(driver::run(handle.shared(), transport, Some(link.goaway)));
        Self {
            handle,
            connection: Some(Connection {
                id: link.id.value(),
                protocol,
                exports: link.exports,
            }),
        }
    }

    /// The session's ID, which is that of its HTTP/2 stream; `None` for one
    /// made with [`new`](Self::new).
    pub fn id(&self) -> Option<u32> {
        self.connection.as_ref().map(|c| c.id)
    }

    /// The application protocol that the server chose of those that the
    /// client offered (§3.3), if any.
    pub fn protocol(&self) -> Option<&str> {
        self.connection.as_ref()?.protocol.as_deref()
    }

    /// Opens a stream for both ends to send on, once the peer allows
    /// another one. The peer learns of it at once.
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream), Error> {
        let id = self.open(Direction::Bidirectional).await?;
        Ok(self.both(id))
    }

    /// Opens a stream for this end to send on, once the peer allows another
    /// one. The peer learns of it at once.
    pub async fn open_uni(&self) -> Result<SendStream, Error> {
        let id = self.open(Direction::Unidirectional).await?;
        Ok(SendStream::new(self.handle.clone(), id))
    }

    /// The next stream that the peer opened for both ends to send on.
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), Error> {
        let id = self.accept(Direction::Bidirectional).await?;
        Ok(self.both(id))
    }

    /// The next stream that the peer opened for itself to send on.
    pub async fn accept_uni(&self) -> Result<RecvStream, Error> {
        let id = self.accept(Direction::Unidirectional).await?;
        Ok(RecvStream::new(self.handle.clone(), id))
    }

    fn both(&self, id: StreamId) -> (SendStream, RecvStream) {
        (
            SendStream::new(self.handle.clone(), id),
            RecvStream::new(self.handle.clone(), id),
        )
    }

    async fn open(&self, direction: Direction) -> Result<StreamId, Error> {
        self.handle
            .wait(self.handle.available(direction), |state| {
                match state.session.open(direction) {
                    Ok(id) => Some(Ok(id)),
                    Err(StreamError::Blocked) => None,
                    Err(_) => Some(Err(ended(&state.session))),
                }
            })
            .await
    }

    async fn accept(&self, direction: Direction) -> Result<StreamId, Error> {
        self.handle
            .wait(self.handle.opened(direction), |state| {
                let id = state.session.accept(direction);
                id.map(Ok).or_else(|| if_ended(&state.session))
            })
            .await
    }

    /// Sends a datagram, once there is room. The peer may drop it if it
    /// does not take its datagrams in time. Fails with
    /// [`ErrorKind::WebTransportDatagram`] if it is longer than
    /// [`MAX_DATAGRAM_SIZE`](super::MAX_DATAGRAM_SIZE).
    pub async fn send_datagram(&self, payload: &[u8]) -> Result<(), Error> {
        self.handle
            .wait(&self.handle.datagram_room, |state| {
                match state.session.send_datagram(payload) {
                    Ok(()) => Some(Ok(())),
                    Err(DatagramError::Blocked) => None,
                    Err(DatagramError::SessionClosed) => Some(Err(ended(&state.session))),
                    Err(error) => Some(Err(ErrorKind::WebTransportDatagram(error).into())),
                }
            })
            .await
    }

    /// The next datagram of the peer.
    pub async fn recv_datagram(&self) -> Result<Vec<u8>, Error> {
        self.handle
            .wait(&self.handle.datagram, |state| {
                let datagram = state.session.recv_datagram();
                datagram.map(Ok).or_else(|| if_ended(&state.session))
            })
            .await
    }

    /// Asks the peer to end the session soon (§6.13). It goes on, and both
    /// ends may still open streams.
    pub fn drain(&self) {
        self.handle.lock().session.drain();
    }

    /// Waits until the peer asks to end the session soon, itself or by
    /// closing the HTTP/2 connection (`GOAWAY`), or until the session is
    /// over.
    pub async fn draining(&self) {
        self.handle
            .wait(&self.handle.draining, |state| {
                let over = state.is_draining() || state.session.close_reason().is_some();
                over.then_some(())
            })
            .await;
    }

    /// Ends the session and all its streams, with a code and a message for
    /// the peer's application (§6.12), of which at most
    /// [`MAX_REASON_LEN`](super::MAX_REASON_LEN) bytes are sent. What was
    /// written goes out before, but the peer need not read it any more. A
    /// session that is over stays as it is.
    pub fn close(&self, code: u32, reason: &str) {
        self.handle.lock().session.close(code, reason);
    }

    /// Waits for the end of the session.
    pub async fn closed(&self) -> CloseReason {
        self.handle.closed().await
    }

    /// How the session ended, or `None` while it goes on.
    pub fn close_reason(&self) -> Option<CloseReason> {
        self.handle.lock().session.close_reason().cloned()
    }

    /// Exports `len` bytes of keying material of the TLS connection for this
    /// session (§5.3), which both ends get for the same `label` and
    /// `context`, and no other session gets.
    ///
    /// `label` has 1 to 255 bytes and `context` at most 255. Fails with
    /// [`TlsError::NoExporter`] if they have not, for more than 8160 bytes,
    /// or if the session is not on a connection of this crate, and with
    /// [`ErrorKind::ConnectionClosed`] once the connection is gone.
    pub async fn export_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, Error> {
        let refused = || Error::from(TlsError::NoExporter);
        let connection = self.connection.as_ref().ok_or_else(refused)?;
        let context = exporter_context(u64::from(connection.id), label, context)
            .filter(|_| len <= MAX_EXPORT)
            .ok_or_else(refused)?;
        let (reply, material) = oneshot::channel();
        let export = Export {
            context,
            len,
            reply,
        };
        let gone = || Error::new(ErrorKind::ConnectionClosed);
        connection.exports.send(export).await.map_err(|_| gone())?;
        material.await.map_err(|_| gone())?.ok_or_else(refused)
    }
}

/// The error of an operation on a session that is over.
fn ended(session: &Session) -> Error {
    let reason = session.close_reason().cloned();
    ErrorKind::WebTransport(reason.unwrap_or(CloseReason::Aborted)).into()
}

fn if_ended<T>(session: &Session) -> Option<Result<T, Error>> {
    session.close_reason().map(|_| Err(ended(session)))
}

impl Link {
    /// Waits until the session is established. Fails if its stream ended
    /// before.
    pub(crate) async fn established(&mut self) -> Result<SessionLimits, Error> {
        let limits = (&mut self.limits).await;
        limits.map_err(|_| ErrorKind::ConnectionClosed.into())
    }
}
