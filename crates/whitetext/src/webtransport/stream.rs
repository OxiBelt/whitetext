//! The streams of a session.

use std::fmt;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use whitetext_core::webtransport::{StreamError, StreamId};

use super::shared::Handle;

/// `error` as one of I/O, which holds it.
fn io_error(error: StreamError) -> io::Error {
    let kind = match error {
        StreamError::Reset(_) => io::ErrorKind::ConnectionReset,
        StreamError::Stopped(_) => io::ErrorKind::BrokenPipe,
        StreamError::SessionClosed => io::ErrorKind::ConnectionAborted,
        _ => io::ErrorKind::NotConnected,
    };
    io::Error::new(kind, error)
}

/// The side of a WebTransport stream that this end sends on.
///
/// Data goes out as the peer allows, without a flush. Shutting it down
/// ([`finish`](Self::finish)) ends the stream; dropping it before resets the
/// stream with code 0, so that the peer does not take the data for complete.
///
/// The errors of [`AsyncWrite`] hold a [`StreamError`]: `Stopped` if the
/// peer does not want the data (`BrokenPipe`), `SessionClosed` once the
/// session is over (`ConnectionAborted`), and `NoStream` after the end
/// (`NotConnected`).
pub struct SendStream {
    session: Handle,
    id: StreamId,
}

/// The side of a WebTransport stream that the peer sends on.
///
/// Dropping it before the end tells the peer with code 0 that this end does
/// not want the rest ([`stop`](Self::stop)).
///
/// The errors of [`AsyncRead`] hold a [`StreamError`]: `Reset` if the peer
/// gave the stream up (`ConnectionReset`), and `SessionClosed` once the
/// session is over (`ConnectionAborted`). What arrived before can be read
/// first.
pub struct RecvStream {
    session: Handle,
    id: StreamId,
    /// The end was read, which reads as the end from then on.
    ended: bool,
}

impl fmt::Debug for SendStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SendStream").field(&self.id).finish()
    }
}

impl fmt::Debug for RecvStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RecvStream").field(&self.id).finish()
    }
}

impl SendStream {
    pub(super) fn new(session: Handle, id: StreamId) -> Self {
        Self { session, id }
    }

    /// The stream's ID, which is that of its other side as well.
    pub fn id(&self) -> StreamId {
        self.id
    }

    /// Ends the stream after what was written.
    pub fn finish(&mut self) -> Result<(), StreamError> {
        self.session.lock().session.finish(self.id)
    }

    /// Gives the stream up, with a code for the peer's application. It does
    /// nothing after the end.
    pub fn reset(&mut self, code: u32) {
        self.session.lock().session.reset(self.id, code);
    }

    /// Waits until the peer does not want the data any more: the code that
    /// it gave. `None` once the session is over.
    ///
    /// A peer can only stop a stream that did not end, so this waits for
    /// the end of the session after [`finish`](Self::finish).
    pub async fn stopped(&mut self) -> Option<u32> {
        poll_fn(|cx| {
            let mut state = self.session.lock();
            if let Some(code) = state.session.stopped(self.id) {
                return Poll::Ready(Some(code));
            }
            if state.session.close_reason().is_some() {
                return Poll::Ready(None);
            }
            state.writing.insert(self.id, cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.session.lock();
        match state.session.write(self.id, data) {
            Err(StreamError::Blocked) => {
                state.writing.insert(self.id, cx.waker().clone());
                Poll::Pending
            }
            result => Poll::Ready(result.map_err(io_error)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(match self.finish() {
            // It ended before.
            Ok(()) | Err(StreamError::NoStream) => Ok(()),
            Err(error) => Err(io_error(error)),
        })
    }
}

impl Drop for SendStream {
    fn drop(&mut self) {
        let mut state = self.session.lock();
        state.writing.remove(&self.id);
        state.session.reset(self.id, 0);
    }
}

impl RecvStream {
    pub(super) fn new(session: Handle, id: StreamId) -> Self {
        Self {
            session,
            id,
            ended: false,
        }
    }

    /// The stream's ID, which is that of its other side as well.
    pub fn id(&self) -> StreamId {
        self.id
    }

    /// Tells the peer, with a code for its application, not to send more,
    /// and drops what arrived. It does nothing after the end.
    pub fn stop(&mut self, code: u32) {
        self.session.lock().session.stop(self.id, code);
    }
}

impl AsyncRead for RecvStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.ended || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = this.session.lock();
        match state.session.read(this.id, buf.initialize_unfilled()) {
            Ok(n) => {
                buf.advance(n);
                this.ended = n == 0;
                Poll::Ready(Ok(()))
            }
            Err(StreamError::Blocked) => {
                state.reading.insert(this.id, cx.waker().clone());
                Poll::Pending
            }
            Err(error) => Poll::Ready(Err(io_error(error))),
        }
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        let mut state = self.session.lock();
        state.reading.remove(&self.id);
        state.session.stop(self.id, 0);
    }
}
