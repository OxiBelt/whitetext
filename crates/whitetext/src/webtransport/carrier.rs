//! What an HTTP/2 connection and the WebTransport sessions on it tell each
//! other besides the data of their streams.

use std::collections::BTreeMap;
use std::task::{Context, Poll};

use tokio::sync::{mpsc, oneshot, watch};
use whitetext_core::webtransport::Config;
use whitetext_h2::Connection;
use whitetext_h2::frame::StreamId;
use whitetext_h2::webtransport::SessionLimits;

use crate::body::Body;

/// A session's link to its connection.
#[derive(Debug)]
pub(crate) struct Link {
    /// The stream of the session, whose ID is that of the session.
    pub(crate) id: StreamId,
    /// The settings that the connection has for its sessions.
    pub(crate) config: Config,
    /// Comes once the session is established. It never does if the stream
    /// ends before.
    pub(crate) limits: oneshot::Receiver<SessionLimits>,
    /// Becomes true when the peer sends `GOAWAY`.
    pub(crate) goaway: watch::Receiver<bool>,
    pub(crate) exports: mpsc::Sender<Export>,
}

/// A request for keying material of the TLS connection (§5.3).
#[derive(Debug)]
pub(crate) struct Export {
    pub(crate) context: Vec<u8>,
    pub(crate) len: usize,
    pub(crate) reply: oneshot::Sender<Option<Vec<u8>>>,
}

/// The connection's end of the links of its sessions.
#[derive(Debug)]
pub(crate) struct Carrier {
    config: Config,
    /// Sessions that are not established yet.
    pending: BTreeMap<StreamId, oneshot::Sender<SessionLimits>>,
    goaway: watch::Sender<bool>,
    exports: (mpsc::Sender<Export>, mpsc::Receiver<Export>),
}

impl Carrier {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            config,
            pending: BTreeMap::new(),
            goaway: watch::Sender::new(false),
            exports: mpsc::channel(1),
        }
    }

    /// Links the session on the stream `id`, which `body` carries.
    pub(crate) fn link(&mut self, id: StreamId, body: &mut Body) {
        let (tx, limits) = oneshot::channel();
        self.pending.insert(id, tx);
        body.set_webtransport(Link {
            id,
            config: self.config.clone(),
            limits,
            goaway: self.goaway.subscribe(),
            exports: self.exports.0.clone(),
        });
    }

    /// Says that the response on the stream `id` was sent or arrived, which
    /// establishes a session if it accepts one.
    pub(crate) fn on_response(&mut self, conn: &Connection, id: StreamId) {
        if let Some(tx) = self.pending.remove(&id)
            && let Some(limits) = conn.webtransport_limits(id)
        {
            let _ = tx.send(limits);
        }
    }

    /// Gives up the sessions that are not established on streams that are
    /// over, of which `is_open` tells.
    pub(crate) fn keep(&mut self, is_open: impl Fn(StreamId) -> bool) {
        self.pending.retain(|&id, _| is_open(id));
    }

    /// Says that the peer sent `GOAWAY`, which asks the sessions to end soon
    /// (§6.13).
    pub(crate) fn on_goaway(&self) {
        self.goaway.send_replace(true);
    }

    /// Answers requests for keying material with `export`, which makes as
    /// many bytes as it is told for a context.
    pub(crate) fn poll_exports(
        &mut self,
        cx: &mut Context<'_>,
        export: impl Fn(&[u8], usize) -> Option<Vec<u8>>,
    ) {
        // The channel never closes, since this holds a sender.
        while let Poll::Ready(Some(request)) = self.exports.1.poll_recv(cx) {
            let _ = request.reply.send(export(&request.context, request.len));
        }
    }
}
