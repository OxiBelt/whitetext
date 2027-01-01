//! What the connections of a client run over: TCP, or TLS on it.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use whitetext_core::RequestHead;

use crate::body::Body;

/// The transport of a connection.
#[derive(Debug)]
pub(super) enum Stream {
    Tcp(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<super::tls::TlsIo>),
}

impl Stream {
    /// The transport for a protocol that takes over the connection.
    #[cfg(any(feature = "ws", feature = "capsule"))]
    pub(super) fn into_io(self) -> Box<dyn crate::tunnel::Io> {
        match self {
            // Resetting it needs the connection itself.
            Self::Tcp(tcp) => Box::new(tcp),
            #[cfg(feature = "tls")]
            Self::Tls(mut io) => {
                io.hand_over();
                Box::new(Self::Tls(io))
            }
        }
    }

    /// Adds the credentials that are for this connection only to `head`, a
    /// request about to go out on it; tells whether it added an
    /// `Authorization` field. A request that then goes out on another
    /// connection has to lose it.
    pub(super) fn authorize(&mut self, head: &mut RequestHead) -> bool {
        match self {
            #[cfg(feature = "concealed")]
            Self::Tls(io) => io.authorize(head),
            _ => {
                let _ = head;
                false
            }
        }
    }

    /// Notes the TLS connection on the body of a response that came over
    /// it.
    pub(super) fn mark(&self, body: &mut Body) {
        match self {
            Self::Tcp(_) => {
                let _ = body;
            }
            #[cfg(feature = "tls")]
            Self::Tls(io) => body.set_tls(std::sync::Arc::clone(io.info())),
        }
    }

    /// Exports keying material for a WebTransport session with `context`,
    /// if the connection has any that is its own.
    #[cfg(feature = "webtransport")]
    pub(super) fn export(&self, context: &[u8], len: usize) -> Option<Vec<u8>> {
        let Self::Tls(io) = self else {
            return None;
        };
        let label = whitetext_core::webtransport::EXPORTER_LABEL.as_bytes();
        io.connection()
            .export_keying_material(vec![0; len], label, Some(context))
            .ok()
    }

    /// Fails if `head` asks for a WebTransport session, which must not go
    /// out on this connection (draft-ietf-webtrans-http2-16 §7).
    #[cfg(feature = "webtransport")]
    pub(super) fn check_webtransport(&self, head: &RequestHead) -> Result<(), crate::Error> {
        // The keying material of TLS 1.2 is only exported with the extended
        // master secret.
        if whitetext_core::webtransport::is_request(head) && self.export(&[], 32).is_none() {
            return Err(crate::tls::TlsError::NoExporter.into());
        }
        Ok(())
    }
}

/// Runs `$body` with `$io` pinned to the transport.
macro_rules! with_io {
    ($self:expr, $io:ident => $body:expr) => {
        match $self.get_mut() {
            Stream::Tcp(io) => {
                let $io = Pin::new(io);
                $body
            }
            #[cfg(feature = "tls")]
            Stream::Tls(io) => {
                let $io = Pin::new(io.stream());
                $body
            }
        }
    };
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        with_io!(self, io => io.poll_read(cx, buf))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        with_io!(self, io => io.poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        with_io!(self, io => io.poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        with_io!(self, io => io.poll_shutdown(cx))
    }
}
