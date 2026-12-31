//! The state of a WebTransport session.

mod recv;
mod send;
#[cfg(test)]
mod tests;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::{
    Capsule, Decoder, Direction, Limits, Role, SessionError, StreamId, encode_datagram,
    truncate_reason,
};
use recv::{Credit, RecvHalf};
use send::SendHalf;

/// The longest datagram that a [`Session`] sends.
pub const MAX_DATAGRAM_SIZE: usize = 65_535;

/// With this much output waiting, stream data and datagrams are refused and
/// the peer gets no more credit.
const HIGH_WATER: usize = 64 * 1024;
/// Writers that were refused are told once no more than this is left.
const LOW_WATER: usize = HIGH_WATER / 2;
/// The most closed streams whose `WT_STOP_SENDING` is remembered.
const MAX_REMEMBERED: usize = 1024;
/// What a datagram in the queue counts besides its payload.
const DATAGRAM_OVERHEAD: usize = 32;

/// What an endpoint lets the peer of a [`Session`] do.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// The flow control windows that the session keeps open: how much data
    /// may be on its way or unread, in the session and on each stream, and
    /// how many streams of the peer may be open.
    ///
    /// `max_data` is about how much memory the data of a session can take.
    /// Each stream takes a little as well, and a peer can open all that it
    /// may at once, so keep the limits of streams low too, also those of the
    /// settings (`local` of [`Session::new`]).
    pub windows: Limits,
    /// The longest datagram that is accepted; longer ones are dropped.
    pub max_datagram_size: usize,
    /// How many bytes of datagrams wait for
    /// [`recv_datagram`](Session::recv_datagram), each counted with 32
    /// more; the oldest are dropped beyond.
    pub datagram_buffer: usize,
}

impl Default for Config {
    /// 1 MiB of data, 256 KiB on each stream, 100 streams of each kind, and
    /// 256 KiB of datagrams of any length up to [`MAX_DATAGRAM_SIZE`].
    fn default() -> Self {
        Self {
            windows: Limits {
                max_data: 1 << 20,
                max_stream_data_uni: 256 << 10,
                max_stream_data_bidi_local: 256 << 10,
                max_stream_data_bidi_remote: 256 << 10,
                max_streams_uni: 100,
                max_streams_bidi: 100,
            },
            max_datagram_size: MAX_DATAGRAM_SIZE,
            datagram_buffer: 256 << 10,
        }
    }
}

/// What happened in a [`Session`].
///
/// Each says that something is worth another try, and comes again only
/// after a try that found nothing: read, write, accept or open until
/// [`StreamError::Blocked`] or `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SessionEvent {
    /// The peer opened a stream: see [`Session::accept`].
    Opened(Direction),
    /// A stream has data, or its end or reset, to
    /// [`read`](Session::read).
    Readable(StreamId),
    /// A stream that refused data takes some again, or the peer does not
    /// want it any more ([`StreamError::Stopped`]).
    Writable(StreamId),
    /// The peer allows more streams, after [`Session::open`] failed.
    StreamsAvailable(Direction),
    /// A datagram arrived.
    Datagram,
    /// Datagrams can be sent again, after one was refused.
    DatagramWritable,
    /// The peer asks to end the session soon (§6.13).
    Draining,
    /// The session ended: see [`Session::close_reason`].
    Closed,
}

/// How a session ended.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CloseReason {
    /// This end closed it.
    Local {
        /// The application's error code.
        code: u32,
        /// Its message.
        reason: String,
    },
    /// The peer closed it. Without a `WT_CLOSE_SESSION` capsule, that is
    /// code 0 and no message.
    Remote {
        /// The application's error code.
        code: u32,
        /// Its message.
        reason: String,
    },
    /// The peer broke the protocol, and the HTTP/2 stream is to be reset.
    Error(SessionError),
    /// The HTTP/2 stream or connection failed ([`Session::abort`]).
    Aborted,
}

impl fmt::Display for CloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (who, code, reason) = match self {
            Self::Local { code, reason } => ("this end", code, reason),
            Self::Remote { code, reason } => ("the peer", code, reason),
            Self::Error(error) => return error.fmt(f),
            Self::Aborted => return f.write_str("the HTTP/2 stream of the session failed"),
        };
        write!(f, "session closed by {who} with code {code}")?;
        if !reason.is_empty() {
            write!(f, ": {reason:?}")?;
        }
        Ok(())
    }
}

/// Why something did not work with a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StreamError {
    /// Not now: an event tells when to try again.
    Blocked,
    /// The peer reset the stream with this code: there is no more data.
    Reset(u32),
    /// The peer does not want the data of the stream and gave this code.
    /// The stream was reset with it.
    Stopped(u32),
    /// The session ended.
    SessionClosed,
    /// There is no such stream, it does not go this way, or this side of
    /// it is over.
    NoStream,
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blocked => f.write_str("blocked"),
            Self::Reset(code) => write!(f, "stream reset by the peer with code {code}"),
            Self::Stopped(code) => write!(f, "stream stopped by the peer with code {code}"),
            Self::SessionClosed => f.write_str("session closed"),
            Self::NoStream => f.write_str("no such stream"),
        }
    }
}

impl core::error::Error for StreamError {}

/// Why a datagram was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DatagramError {
    /// Too much output waits: [`SessionEvent::DatagramWritable`] tells when
    /// to try again.
    Blocked,
    /// It is longer than [`MAX_DATAGRAM_SIZE`].
    TooLarge,
    /// The session ended.
    SessionClosed,
}

impl fmt::Display for DatagramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Blocked => "blocked",
            Self::TooLarge => "datagram too large",
            Self::SessionClosed => "session closed",
        })
    }
}

impl core::error::Error for DatagramError {}

/// A stream that is not over in both directions.
#[derive(Debug)]
struct Stream {
    send: SendHalf,
    recv: RecvHalf,
}

/// The streams of one direction that this end opens.
#[derive(Debug, Default)]
struct Own {
    opened: u64,
    /// How many of them the peer knows of.
    announced: u64,
    /// The peer's limit.
    max: u64,
    /// [`Session::open`] failed since the limit last changed.
    blocked: bool,
}

/// The streams of one direction that the peer opens.
#[derive(Debug)]
struct Theirs {
    opened: u64,
    /// `consumed` counts those that are over.
    credit: Credit,
    accept: VecDeque<StreamId>,
}

/// One end of a WebTransport session, without I/O: its streams and
/// datagrams, their flow control and its end.
///
/// The transport is the data stream of an extended `CONNECT` request. Give
/// what arrives on it to [`recv`](Self::recv) and its end to
/// [`recv_end`](Self::recv_end), and after anything that was done with the
/// session send its [`output`](Self::output).
/// [`poll_event`](Self::poll_event) tells what happened.
///
/// ```
/// use whitetext_core::webtransport::{
///     Config, Direction, Limits, Role, Session, StreamError,
/// };
///
/// // Neither end sent limits in settings: capsules raise them from 0.
/// let new = |role| Session::new(role, Config::default(), Limits::default(), Limits::default());
/// let (mut client, mut server) = (new(Role::Client), new(Role::Server));
/// # fn exchange(a: &mut Session, b: &mut Session) {
/// #     for _ in 0..4 {
/// #         let bytes = a.output().to_vec();
/// #         a.consume(bytes.len());
/// #         b.recv(&bytes).unwrap();
/// #         core::mem::swap(&mut *a, &mut *b);
/// #     }
/// # }
/// exchange(&mut client, &mut server);
///
/// let id = client.open(Direction::Bidirectional)?;
/// // The server learns of the stream, and lets the client send on it.
/// exchange(&mut client, &mut server);
/// assert_eq!(client.write(id, b"ping")?, 4);
/// client.finish(id)?;
/// exchange(&mut client, &mut server);
///
/// assert_eq!(server.accept(Direction::Bidirectional), Some(id));
/// let mut buf = [0; 16];
/// assert_eq!(server.read(id, &mut buf)?, 4);
/// assert_eq!(server.read(id, &mut buf)?, 0); // the end
/// assert_eq!(&buf[..4], b"ping");
/// # Ok::<(), StreamError>(())
/// ```
///
/// Memory is bounded by the [`Config`], or by limits in settings that are
/// greater, for what the peer sends, and by about 64 KiB of output, beyond
/// which writes are refused, for what it does not read.
#[derive(Debug)]
pub struct Session {
    role: Role,
    config: Config,
    decoder: Decoder,
    streams: BTreeMap<StreamId, Stream>,
    /// By [`Direction`].
    own: [Own; 2],
    theirs: [Theirs; 2],
    /// The limits that this end and the peer started with.
    local: Limits,
    remote: Limits,
    /// Credit for the data of all streams.
    credit: Credit,
    /// How much data the peer sent.
    received: u64,
    /// Streams whose credit may be due.
    credit_due: BTreeSet<StreamId>,
    sent: u64,
    max_data: u64,
    /// The limit for which `WT_DATA_BLOCKED` was sent.
    data_blocked: Option<u64>,
    /// Streams that wait for room in the output or the session's limit.
    writers: VecDeque<StreamId>,
    /// Some of them were refused for lack of room.
    output_blocked: bool,
    datagram_blocked: bool,
    /// Streams that are over and got a `WT_STOP_SENDING`.
    stopped: BTreeSet<StreamId>,
    datagrams: VecDeque<Vec<u8>>,
    datagrams_size: usize,
    draining: bool,
    out: Vec<u8>,
    /// How much of `out` is sent.
    out_sent: usize,
    events: VecDeque<SessionEvent>,
    closed: Option<CloseReason>,
}

impl Session {
    /// The end `role` of a session that was just established.
    ///
    /// `local` are the limits that this end gave the peer when the session
    /// started, in settings that the peer acknowledged in time and in the
    /// `WebTransport-Init` field of its request (§4.3), and `remote` those
    /// that the peer gave. Where the windows of `config` are larger than
    /// `local`, capsules raise the limits at once.
    pub fn new(role: Role, config: Config, local: Limits, remote: Limits) -> Self {
        let windows = config.windows;
        let theirs = |max, window| Theirs {
            opened: 0,
            credit: Credit::streams(max, window),
            accept: VecDeque::new(),
        };
        let own = |max| Own {
            max: u64::min(max, super::MAX_STREAMS),
            ..Own::default()
        };
        Self {
            role,
            decoder: Decoder::new(config.max_datagram_size),
            streams: BTreeMap::new(),
            own: [own(remote.max_streams_bidi), own(remote.max_streams_uni)],
            theirs: [
                theirs(local.max_streams_bidi, windows.max_streams_bidi),
                theirs(local.max_streams_uni, windows.max_streams_uni),
            ],
            local,
            remote,
            credit: Credit::data(local.max_data, windows.max_data),
            received: 0,
            credit_due: BTreeSet::new(),
            sent: 0,
            max_data: remote.max_data,
            data_blocked: None,
            writers: VecDeque::new(),
            output_blocked: false,
            datagram_blocked: false,
            stopped: BTreeSet::new(),
            datagrams: VecDeque::new(),
            datagrams_size: 0,
            draining: false,
            out: Vec::new(),
            out_sent: 0,
            events: VecDeque::new(),
            closed: None,
            config,
        }
    }

    /// Which end this is.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<SessionEvent> {
        self.events.pop_front()
    }

    /// The bytes to send on the transport. [`consume`](Self::consume) those
    /// that were sent. Once the session [is closed](Self::close_reason) and
    /// there are none left, the transport is to be ended, except for
    /// [`CloseReason::Error`], where it is to be reset.
    pub fn output(&mut self) -> &[u8] {
        if self.closed.is_none() {
            self.announce_streams();
            self.give_credit();
        }
        &self.out[self.out_sent..]
    }

    /// Drops the first `n` bytes of the [`output`](Self::output), which were
    /// sent.
    pub fn consume(&mut self, n: usize) {
        self.out_sent = self.out_sent.saturating_add(n).min(self.out.len());
        let left = self.out.len() - self.out_sent;
        if left == 0 {
            self.out.clear();
            self.out_sent = 0;
        } else if self.out_sent >= left {
            self.out.drain(..self.out_sent);
            self.out_sent = 0;
        }
        if left <= LOW_WATER {
            if core::mem::take(&mut self.output_blocked) {
                self.wake_writers();
            }
            if core::mem::take(&mut self.datagram_blocked) {
                self.events.push_back(SessionEvent::DatagramWritable);
            }
        }
    }

    /// Whether more output may be made.
    fn has_room(&self) -> bool {
        self.out.len() - self.out_sent < HIGH_WATER
    }

    /// Sends a datagram, which the peer may drop if it has no room.
    pub fn send_datagram(&mut self, payload: &[u8]) -> Result<(), DatagramError> {
        if self.closed.is_some() {
            return Err(DatagramError::SessionClosed);
        }
        if payload.len() > MAX_DATAGRAM_SIZE {
            return Err(DatagramError::TooLarge);
        }
        if !self.has_room() {
            self.datagram_blocked = true;
            return Err(DatagramError::Blocked);
        }
        encode_datagram(payload, &mut self.out);
        Ok(())
    }

    /// The next datagram of the peer, if one waits.
    pub fn recv_datagram(&mut self) -> Option<Vec<u8>> {
        let datagram = self.datagrams.pop_front()?;
        self.datagrams_size -= datagram.len() + DATAGRAM_OVERHEAD;
        Some(datagram)
    }

    /// Asks the peer to end the session soon (§6.13), which goes on.
    pub fn drain(&mut self) {
        if self.closed.is_none() {
            Capsule::DrainSession.encode(&mut self.out);
        }
    }

    /// Whether the peer asked to end the session soon.
    pub fn is_draining(&self) -> bool {
        self.draining
    }

    /// Ends the session and all its streams, with a code and a message for
    /// the peer's application (§6.12), of which at most
    /// [`MAX_REASON_LEN`](super::MAX_REASON_LEN) bytes are sent. A session
    /// that ended already stays as it is.
    pub fn close(&mut self, code: u32, reason: &str) {
        if self.closed.is_some() {
            return;
        }
        let reason = String::from(truncate_reason(reason));
        let capsule = Capsule::CloseSession {
            code,
            reason: reason.clone(),
        };
        capsule.encode(&mut self.out);
        self.end(CloseReason::Local { code, reason });
    }

    /// Says that the transport failed: it was reset, or its connection was
    /// lost.
    pub fn abort(&mut self) {
        self.out.clear();
        self.out_sent = 0;
        if self.closed.is_none() {
            self.end(CloseReason::Aborted);
        }
    }

    /// How the session ended, or `None` while it goes on.
    ///
    /// Data that arrived before can still be read then.
    pub fn close_reason(&self) -> Option<&CloseReason> {
        self.closed.as_ref()
    }

    fn end(&mut self, reason: CloseReason) {
        self.closed = Some(reason);
        self.events.push_back(SessionEvent::Closed);
    }

    /// Forgets the stream if it is over in both directions, and lets the
    /// peer open another one for one of its own.
    fn retire(&mut self, id: StreamId) {
        let Some(stream) = self.streams.get(&id) else {
            return;
        };
        if !stream.send.is_done() || !stream.recv.is_done() {
            return;
        }
        if stream.send.stop_received {
            self.stopped.insert(id);
            if self.stopped.len() > MAX_REMEMBERED {
                self.stopped.pop_first();
            }
        }
        if stream.send.queued {
            self.writers.retain(|&writer| writer != id);
        }
        self.streams.remove(&id);
        self.credit_due.remove(&id);
        if id.initiator() != self.role {
            self.theirs[id.direction() as usize].credit.consumed += 1;
        }
    }
}

/// The limit in `limits`, which the end `giver` gave, for the data that the
/// other end sends on the stream `id`.
fn stream_limit(limits: &Limits, giver: Role, id: StreamId) -> u64 {
    if id.direction() == Direction::Unidirectional {
        limits.max_stream_data_uni
    } else if id.initiator() == giver {
        limits.max_stream_data_bidi_local
    } else {
        limits.max_stream_data_bidi_remote
    }
}
