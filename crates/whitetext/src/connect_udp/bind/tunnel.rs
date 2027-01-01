//! UDP payloads to and from any number of peers over a bound tunnel.

use std::collections::VecDeque;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::Instant;
use whitetext_core::capsule::{Capsule, DATAGRAM, Event};
use whitetext_core::connect_udp::bind::{
    BindCapsule, BindError, BindViolation, COMPRESSION_ACK, COMPRESSION_ASSIGN, COMPRESSION_CLOSE,
    Context, ContextEvent, Contexts, Datagram, MAX_DATAGRAM,
};

use crate::capsule::{Receiver, Sender, Tunnel};
use crate::connect_udp::UdpTunnel;
use crate::error::{Error, ErrorKind};

/// How many contexts of both ends together the client and the server of
/// this crate keep open in a tunnel (§9), unless told otherwise.
pub const DEFAULT_MAX_CONTEXTS: usize = 1024;

/// How many UDP payloads wait to be written.
const QUEUE: usize = 16;
/// How many capsules wait to be written (§9).
const MAX_BACKLOG: usize = 1024;
/// How long the receiving half waits for the peer to read its answers,
/// before the tunnel fails.
const BACKLOG_TIMEOUT: Duration = Duration::from_secs(10);

/// Whether to accept a context that the other end opens.
type Allow = Box<dyn Fn(Option<SocketAddr>) -> bool + Send + Sync>;

/// A bound UDP tunnel through a proxy
/// (draft-ietf-masque-connect-udp-listen-16): UDP payloads to and from any
/// number of peers, which send to a public address of the proxy.
///
/// The client opens one with
/// [`Client::bind_udp`](crate::client::Client::bind_udp). At first nobody
/// reaches it: it [`open`](Self::open)s a compressed context for each peer
/// that it wants to talk to, whose packets then travel without the peer's
/// address, or the uncompressed context, which lets every peer in (§8.1).
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::client::Client;
/// use whitetext::connect_udp::Template;
/// use whitetext::connect_udp::bind::BoundEvent;
///
/// let template = Template::parse(
///     "http://proxy.example:8080/.well-known/masque/udp/{target_host}/{target_port}/",
/// )?;
/// let mut tunnel = Client::new().bind_udp(&template).await?;
/// println!("peers reach this end at {:?}", tunnel.public_addresses());
/// // Let every peer in, and answer each.
/// tunnel.open(None).await?;
/// while let Some(event) = tunnel.recv().await {
///     if let BoundEvent::Datagram(peer, payload) = event? {
///         tunnel.send(peer, &payload).await?;
///     }
/// }
/// # Ok(())
/// # }
/// ```
///
/// A Tokio task of the tunnel writes to the stream, so that registrations
/// of the other end are answered while the application only receives. They
/// are answered in [`recv`](Self::recv), which must therefore be called.
/// Dropping the tunnel, or its sending half, without
/// [`finish`](Self::finish) aborts it.
#[derive(Debug)]
pub struct BoundTunnel {
    sender: BoundSender,
    receiver: BoundReceiver,
}

/// The tunnel that a proxy opened for a client that asked for a bound one
/// but takes a plain one too: see
/// [`Client::bind_udp_with`](crate::client::Client::bind_udp_with).
#[derive(Debug)]
pub enum Binding {
    /// A bound tunnel.
    Bound(BoundTunnel),
    /// A tunnel to the target alone, since the proxy does not serve bound
    /// ones.
    Plain(UdpTunnel),
}

/// What arrives over a [`BoundTunnel`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BoundEvent {
    /// A UDP payload from this peer, or at a proxy for it.
    Datagram(SocketAddr, Vec<u8>),
    /// A UDP payload from the target of the request (Context ID 0, §3), or
    /// at a proxy for it.
    Target(Vec<u8>),
    /// The other end opened, accepted, refused or closed a context.
    Context(ContextEvent),
}

impl BoundTunnel {
    /// The bound tunnel over the capsules of `tunnel`, with the end, the
    /// scope and the limit of `contexts`, none of which is open yet. It
    /// must be called on a Tokio runtime.
    ///
    /// `tunnel` should take capsules of [`MAX_DATAGRAM`] bytes
    /// ([`Config::max_value_len`](crate::capsule::Config::max_value_len));
    /// longer datagrams than it takes are dropped.
    pub fn new(tunnel: Tunnel, contexts: Contexts) -> Self {
        let (sender, receiver) = tunnel.split();
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                contexts,
                backlog: VecDeque::new(),
                full_since: None,
                closed: false,
                finished: false,
                error: None,
            }),
            wake: Notify::new(),
            room: Notify::new(),
        });
        let (queue, outgoing) = mpsc::channel(QUEUE);
        let writer = tokio::spawn(write(sender, Arc::clone(&shared), outgoing));
        let abort = writer.abort_handle();
        Self {
            sender: BoundSender {
                shared: Arc::clone(&shared),
                queue,
                writer,
            },
            receiver: BoundReceiver {
                inner: receiver,
                shared,
                writer: abort,
                allow: Box::new(|_| true),
                failed: false,
            },
        }
    }

    /// Which contexts of the other end to accept: see
    /// [`BoundReceiver::allow`].
    pub fn allow(
        mut self,
        allow: impl Fn(Option<SocketAddr>) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.receiver.allow = Box::new(allow);
        self
    }

    /// The addresses of the proxy that reach the client: see
    /// [`BoundSender::public_addresses`].
    pub fn public_addresses(&self) -> Vec<SocketAddr> {
        self.sender.public_addresses()
    }

    /// The open contexts: see [`BoundSender::contexts`].
    pub fn contexts(&self) -> Vec<Context> {
        self.sender.contexts()
    }

    /// Opens a context: see [`BoundSender::open`].
    pub async fn open(&self, peer: Option<SocketAddr>) -> Result<Context, Error> {
        self.sender.open(peer).await
    }

    /// Closes a context: see [`BoundSender::close`].
    pub async fn close(&self, id: u64) -> Result<bool, Error> {
        self.sender.close(id).await
    }

    /// Sends a UDP payload: see [`BoundSender::send`].
    pub async fn send(&self, peer: SocketAddr, payload: &[u8]) -> Result<(), Error> {
        self.sender.send(peer, payload).await
    }

    /// Sends a UDP payload to the target of the request: see
    /// [`BoundSender::send_to_target`].
    pub async fn send_to_target(&self, payload: &[u8]) -> Result<(), Error> {
        self.sender.send_to_target(payload).await
    }

    /// The next event: see [`BoundReceiver::recv`].
    pub async fn recv(&mut self) -> Option<Result<BoundEvent, Error>> {
        self.receiver.recv().await
    }

    /// Ends this direction of the tunnel: see [`BoundSender::finish`].
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.sender.finish().await
    }

    /// The sending and the receiving half, for separate tasks.
    pub fn split(self) -> (BoundSender, BoundReceiver) {
        (self.sender, self.receiver)
    }
}

/// What the halves of a tunnel and its writer share.
#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    /// Wakes the writer for capsules.
    wake: Notify,
    /// Wakes who waits for the writer to take the backlog.
    room: Notify,
}

#[derive(Debug)]
struct State {
    contexts: Contexts,
    /// Capsules to be written before any datagram encoded later.
    backlog: VecDeque<BindCapsule>,
    /// Since when the receiving half finds the backlog full, while the
    /// writer takes nothing of it.
    full_since: Option<Instant>,
    /// Whether nothing can be sent any more.
    closed: bool,
    /// Whether that is since everything was written and the stream ended.
    finished: bool,
    /// The error that it is for, until the application learns it.
    error: Option<Error>,
}

impl State {
    /// The contexts, while something can be sent.
    fn open(&mut self) -> Result<&mut Contexts, Error> {
        if self.closed {
            return Err(self.failure());
        }
        Ok(&mut self.contexts)
    }

    /// Why nothing can be sent any more.
    fn failure(&mut self) -> Error {
        self.error
            .take()
            .unwrap_or_else(|| ErrorKind::ConnectionClosed.into())
    }
}

impl Shared {
    /// The state, whose methods leave it whole even if one panicked.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `make` on the open contexts, once there is room for the
    /// capsule that it may give.
    async fn send<T>(
        &self,
        make: impl FnOnce(&mut Contexts) -> Result<(T, Option<BindCapsule>), Error>,
    ) -> Result<T, Error> {
        loop {
            let room = self.room.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            {
                let mut state = self.lock();
                let full = state.backlog.len() >= MAX_BACKLOG;
                let contexts = state.open()?;
                if !full {
                    let (made, capsule) = make(contexts)?;
                    state.backlog.extend(capsule);
                    drop(state);
                    self.wake.notify_one();
                    return Ok(made);
                }
            }
            room.await;
        }
    }

    /// Waits until there is room for the answers to another capsule. Fails
    /// when the writer takes nothing for [`BACKLOG_TIMEOUT`], however often
    /// this is called meanwhile.
    async fn room_for_answers(&self) -> Result<(), BindViolation> {
        loop {
            let room = self.room.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            let since = {
                let mut state = self.lock();
                if state.closed || state.backlog.len() < MAX_BACKLOG {
                    return Ok(());
                }
                *state.full_since.get_or_insert_with(Instant::now)
            };
            if tokio::time::timeout_at(since + BACKLOG_TIMEOUT, room)
                .await
                .is_err()
            {
                return Err(BindViolation::BACKLOG);
            }
        }
    }

    /// Ends the sending side, without an error to tell.
    fn close(&self) {
        self.end(|_| {});
    }

    /// Ends the sending side for `error`.
    fn fail(&self, error: Error) {
        self.end(|state| state.error = Some(error));
    }

    /// How the sending side ended, for [`BoundSender::finish`].
    fn outcome(&self) -> Result<(), Error> {
        let mut state = self.lock();
        if state.finished {
            Ok(())
        } else {
            Err(state.failure())
        }
    }

    fn end(&self, how: impl FnOnce(&mut State)) {
        let mut state = self.lock();
        how(&mut state);
        state.closed = true;
        state.backlog = VecDeque::new();
        drop(state);
        self.room.notify_waiters();
    }
}

/// What the writer is asked for, besides the backlog.
enum Outgoing {
    Datagram(SocketAddr, Vec<u8>),
    Target(Vec<u8>),
    Finish(oneshot::Sender<Result<(), Error>>),
}

/// Writes the capsules and datagrams of a tunnel until it is finished or
/// the sending half is gone.
///
/// Datagrams are encoded here rather than when they are queued, under one
/// lock with the capsules before them: so none is written ahead of the
/// capsule that opens its context, or after the one that closes it (§3.3).
async fn write(mut sender: Sender, shared: Arc<Shared>, mut queue: mpsc::Receiver<Outgoing>) {
    loop {
        let next = tokio::select! {
            next = queue.recv() => match next {
                Some(next) => Some(next),
                None => return shared.close(),
            },
            () = shared.wake.notified() => None,
        };
        let mut finish = None;
        let encoded = {
            let mut state = shared.lock();
            let mut out = Vec::new();
            let capsules = std::mem::take(&mut state.backlog);
            state.full_since = None;
            let mut written = capsules.iter().try_for_each(|capsule| {
                let capsule = capsule.to_capsule()?;
                capsule.encode(&mut out).map_err(Error::from)
            });
            let mut datagram = Vec::new();
            // The context of a queued datagram may be closed by now: then
            // it is dropped.
            let encoded = match next {
                Some(Outgoing::Datagram(peer, payload)) => {
                    state.contexts.encode(peer, &payload, &mut datagram)
                }
                Some(Outgoing::Target(payload)) => {
                    state.contexts.encode_to_target(&payload, &mut datagram)
                }
                Some(Outgoing::Finish(done)) => {
                    finish = Some(done);
                    Err(BindError::NoContext)
                }
                None => Err(BindError::NoContext),
            };
            if encoded.is_ok() && written.is_ok() {
                written = Capsule::datagram(datagram)
                    .encode(&mut out)
                    .map_err(Error::from);
            }
            written.map(|()| out)
        };
        shared.room.notify_waiters();
        let result = match encoded {
            Ok(out) if out.is_empty() => Ok(()),
            Ok(out) => sender.send_encoded(&out).await,
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            return match finish {
                Some(done) => {
                    shared.close();
                    let _ = done.send(Err(error));
                }
                None => shared.fail(error),
            };
        }
        if let Some(done) = finish {
            shared.close();
            let finished = sender.finish().await;
            shared.lock().finished = finished.is_ok();
            let _ = done.send(finished);
            return;
        }
    }
}

/// The sending half of a [`BoundTunnel`].
///
/// Its calls are cancel safe: a cancelled one did all of its work or
/// nothing. Payloads that were taken are written in turn; an error in
/// writing them comes from a later call.
#[derive(Debug)]
pub struct BoundSender {
    shared: Arc<Shared>,
    queue: mpsc::Sender<Outgoing>,
    writer: JoinHandle<()>,
}

impl Drop for BoundSender {
    fn drop(&mut self) {
        // It may be waiting for a peer that reads nothing.
        self.writer.abort();
        self.shared.close();
    }
}

impl BoundSender {
    /// The addresses of the proxy that reach the client (§7). It is empty at
    /// a client whose proxy did not tell a valid list.
    pub fn public_addresses(&self) -> Vec<SocketAddr> {
        self.shared.lock().contexts.public_addresses().to_vec()
    }

    /// The open contexts of both ends.
    pub fn contexts(&self) -> Vec<Context> {
        self.shared.lock().contexts.iter().collect()
    }

    /// Opens a compressed context for `peer`, or with `None` the
    /// uncompressed one, through which every peer reaches the client.
    ///
    /// It can be used at once; that the other end accepted it, or refused
    /// it, comes as a [`BoundEvent::Context`]. Open the contexts of long
    /// exchanges early, since they change the size of the datagrams that
    /// fit (§10). Fails with [`ErrorKind::Bind`] as [`Contexts::open`]
    /// does.
    pub async fn open(&self, peer: Option<SocketAddr>) -> Result<Context, Error> {
        let open = |contexts: &mut Contexts| {
            let (context, capsule) = contexts.open(peer)?;
            Ok((context, Some(capsule)))
        };
        self.shared.send(open).await
    }

    /// Closes the context `id`, whichever end opened it; `false` when it is
    /// not open. A client that closes the uncompressed context hears only
    /// from the peers that have a context of their own (§8.1).
    pub async fn close(&self, id: u64) -> Result<bool, Error> {
        let close = |contexts: &mut Contexts| {
            let capsule = contexts.close(id);
            Ok((capsule.is_some(), capsule))
        };
        self.shared.send(close).await
    }

    /// Sends a UDP payload, which may be empty, to `peer`, or at a proxy to
    /// the client as one that came from `peer`: in the context of the peer
    /// or in the uncompressed one ([`Contexts::encode`]).
    ///
    /// Fails with [`ErrorKind::Bind`] when neither is open
    /// ([`BindError::NoContext`]), when the proxy has no address of the
    /// peer's IP version, or for a payload longer than 65,527 bytes; the
    /// tunnel goes on. It waits while the other end does not read.
    pub async fn send(&self, peer: SocketAddr, payload: &[u8]) -> Result<(), Error> {
        self.shared.lock().open()?.check(peer, payload)?;
        self.queue(Outgoing::Datagram(peer, payload.to_vec())).await
    }

    /// Sends a UDP payload to the target of the request, or at a proxy to
    /// the client as one that came from there, in Context ID 0 (§3). Fails
    /// as [`send`](Self::send) does, always in a tunnel for `*`.
    pub async fn send_to_target(&self, payload: &[u8]) -> Result<(), Error> {
        self.shared.lock().open()?.check_target(payload)?;
        self.queue(Outgoing::Target(payload.to_vec())).await
    }

    async fn queue(&self, outgoing: Outgoing) -> Result<(), Error> {
        if self.queue.send(outgoing).await.is_err() {
            return Err(self.shared.lock().failure());
        }
        Ok(())
    }

    /// Ends this direction of the tunnel once everything is written, as
    /// [`Sender::finish`] does. Events keep arriving, but registrations of
    /// the other end are no longer answered.
    pub async fn finish(&mut self) -> Result<(), Error> {
        let (done, finished) = oneshot::channel();
        if self.queue.send(Outgoing::Finish(done)).await.is_err() {
            // It ended before: finished, or with an error.
            return self.shared.outcome();
        }
        finished.await.unwrap_or_else(|_| self.shared.outcome())
    }
}

/// The receiving half of a [`BoundTunnel`].
pub struct BoundReceiver {
    inner: Receiver,
    shared: Arc<Shared>,
    writer: AbortHandle,
    allow: Allow,
    failed: bool,
}

impl fmt::Debug for BoundReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundReceiver")
            .field("inner", &self.inner)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl BoundReceiver {
    /// Which contexts of the other end to accept: one for the given peer,
    /// or for `None` the uncompressed one. All by default. A proxy has to
    /// refuse the peers that it would not open a plain tunnel to, and check
    /// the peer of every [`BoundEvent::Datagram`] too (§9). The contexts of
    /// both ends count towards one limit ([`Contexts::new`]), so what is
    /// accepted here leaves less room for [`BoundSender::open`].
    pub fn allow(&mut self, allow: impl Fn(Option<SocketAddr>) -> bool + Send + Sync + 'static) {
        self.allow = Box::new(allow);
    }

    /// The next payload or change of contexts, or `None` once the other end
    /// ended the tunnel.
    ///
    /// Contexts that the other end opens are answered here. When it breaks
    /// the protocol ([`Contexts::receive`], [`Contexts::decode`]), or does
    /// not read the answers for ten seconds while 1024 wait, that fails
    /// with [`ErrorKind::BindViolation`]. Otherwise it fails as
    /// [`Receiver::recv`] does. An error aborts the stream (§3, §9): the
    /// calls of the sending half fail from then on, and this one returns
    /// `None`. It is cancel safe.
    pub async fn recv(&mut self) -> Option<Result<BoundEvent, Error>> {
        if self.failed {
            return None;
        }
        loop {
            let read = match self.next().await? {
                Ok(event) => self.read(event).map_err(Error::from),
                Err(error) => Err(error),
            };
            match read {
                Ok(None) => {}
                Ok(Some(event)) => return Some(Ok(event)),
                Err(error) => {
                    self.failed = true;
                    self.shared.close();
                    // It drops its half of the stream, unfinished.
                    self.writer.abort();
                    return Some(Err(error));
                }
            }
        }
    }

    /// The next capsule, once there is room for the answers to it.
    async fn next(&mut self) -> Option<Result<Event, Error>> {
        if let Err(violation) = self.shared.room_for_answers().await {
            return Some(Err(violation.into()));
        }
        self.inner.recv().await
    }

    /// The event of a capsule, if it is one.
    fn read(&self, event: Event) -> Result<Option<BoundEvent>, BindViolation> {
        let mut capsule = match event {
            Event::Capsule(capsule) => capsule,
            // Too long for any context, or for a payload of a context that
            // is not known, since the datagram was not kept.
            Event::Skipped {
                capsule_type: DATAGRAM,
                length,
            } if length > MAX_DATAGRAM as u64 => return Err(BindViolation::TOO_LONG),
            Event::Skipped {
                capsule_type: COMPRESSION_ASSIGN | COMPRESSION_ACK | COMPRESSION_CLOSE,
                ..
            } => return Err(BindViolation::TOO_LONG),
            Event::Skipped { .. } => return Ok(None),
        };
        if capsule.capsule_type == DATAGRAM {
            let (peer, len) = match self.shared.lock().contexts.decode(&capsule.value)? {
                None => return Ok(None),
                Some(Datagram::Target(payload)) => (None, payload.len()),
                Some(Datagram::Peer(peer, payload)) => (Some(peer), payload.len()),
            };
            let start = capsule.value.len() - len;
            capsule.value.drain(..start);
            return Ok(Some(match peer {
                None => BoundEvent::Target(capsule.value),
                Some(peer) => BoundEvent::Datagram(peer, capsule.value),
            }));
        }
        let Some(capsule) = BindCapsule::decode(&capsule)? else {
            // Capsules of other types are dropped (RFC 9297 §3.2).
            return Ok(None);
        };
        let mut state = self.shared.lock();
        let received = state.contexts.receive(&capsule, &self.allow)?;
        if !received.replies.is_empty() && !state.closed {
            state.backlog.extend(received.replies);
            drop(state);
            self.shared.wake.notify_one();
        }
        Ok(received.event.map(BoundEvent::Context))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;
    use whitetext_core::connect_udp::bind::{BindScope, Role};

    use super::*;
    use crate::capsule::Config;
    use crate::tunnel::Transport;

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::from(([198, 51, 100, 7], port))
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_reads_no_answers_fails_the_tunnel() {
        // The other end takes 64 bytes and no more.
        let (io, other) = tokio::io::duplex(64);
        let (_unread, mut other) = tokio::io::split(other);
        let transport = Transport::Io(Box::new(io), Vec::new());
        let contexts = Contexts::new(Role::Client, &BindScope::Any, 8);
        let mut client = BoundTunnel::new(Tunnel::new(transport, Config::default()), contexts);
        client.open(Some(peer(1))).await.unwrap();
        client.send(peer(1), &[0; 100]).await.unwrap();
        // The writer is stuck in the datagram once this one is taken.
        while client.sender.queue.capacity() < QUEUE {
            tokio::task::yield_now().await;
        }
        tokio::spawn(async move {
            // Each asks for a refusal, since the uncompressed context is
            // closed.
            for id in 0_u64.. {
                let assign = BindCapsule::Assign(Context {
                    id: 2 * id + 1,
                    peer: Some(peer(2)),
                });
                let mut out = Vec::new();
                assign.to_capsule().unwrap().encode(&mut out).unwrap();
                if other.write_all(&out).await.is_err() {
                    break;
                }
            }
        });
        let mut refused = 0;
        let error = loop {
            // As when an application waits for something else too.
            let recv = tokio::time::timeout(Duration::from_secs(1), client.recv());
            let Ok(event) = recv.await else {
                continue;
            };
            match event.unwrap() {
                Ok(BoundEvent::Context(ContextEvent::Refused(_))) => refused += 1,
                Ok(event) => panic!("{event:?}"),
                Err(error) => break error,
            }
        };
        assert_eq!(refused, MAX_BACKLOG);
        assert!(matches!(
            error.kind(),
            ErrorKind::BindViolation(BindViolation::BACKLOG)
        ));
        assert!(client.recv().await.is_none());
        // The sending half learns that the tunnel is gone.
        let (mut sender, _receiver) = client.split();
        let limit = Duration::from_secs(1);
        let open = tokio::time::timeout(limit, sender.open(None)).await;
        assert!(open.unwrap().is_err());
        assert!(sender.send(peer(1), b"x").await.is_err());
        let finish = tokio::time::timeout(limit, sender.finish()).await;
        assert!(finish.unwrap().is_err());
    }

    /// A capsule that no client takes: a context with an ID of its own.
    fn violation() -> Vec<u8> {
        let assign = BindCapsule::Assign(Context {
            id: 2,
            peer: Some(peer(2)),
        });
        let mut out = Vec::new();
        assign.to_capsule().unwrap().encode(&mut out).unwrap();
        out
    }

    #[tokio::test(start_paused = true)]
    async fn finish_tells_whether_everything_was_written() {
        let limit = Duration::from_secs(1);
        // The other end takes everything, or 64 bytes and no more.
        for (room, written) in [(4096, true), (64, false)] {
            let (io, mut other) = tokio::io::duplex(room);
            let transport = Transport::Io(Box::new(io), Vec::new());
            let contexts = Contexts::new(Role::Client, &BindScope::Any, 8);
            let tunnel = BoundTunnel::new(Tunnel::new(transport, Config::default()), contexts);
            let (mut sender, mut receiver) = tunnel.split();
            sender.open(Some(peer(1))).await.unwrap();
            sender.send(peer(1), &[0; 100]).await.unwrap();
            let finish = tokio::time::timeout(limit, sender.finish()).await;
            assert_eq!(finish.is_ok_and(|finish| finish.is_ok()), written);
            other.write_all(&violation()).await.unwrap();
            assert!(receiver.recv().await.unwrap().is_err());
            for _ in 0..2 {
                let finish = tokio::time::timeout(limit, sender.finish()).await;
                assert_eq!(finish.unwrap().is_ok(), written);
            }
        }
    }
}
