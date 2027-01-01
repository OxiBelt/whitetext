//! WebTransport over HTTP/2 (draft-ietf-webtrans-http2-16), without I/O.
//!
//! A WebTransport session gives a client and a server many independent
//! streams, in one or both directions, and datagrams. Over HTTP/2 it is the
//! data stream of one extended `CONNECT` request (RFC 8441) with the
//! upgrade token `webtransport`, and everything in it is a capsule
//! ([`crate::capsule`], RFC 9297): [`Capsule`]s modeled on the frames of
//! QUIC (§6), stream data in `WT_STREAM` and datagrams in `DATAGRAM`.
//!
//! [`Session`] is one end of a session with all its streams, their flow
//! control and datagrams. It is made of parts that can be used alone:
//!
//! - [`Decoder`] reads the capsules as their bytes arrive, without
//!   buffering stream data, and [`Capsule::encode`], [`encode_stream`] and
//!   [`encode_datagram`] write them.
//! - [`StreamId`] tells who opened a stream and its direction (§5.2).
//! - [`Limits`] are the initial flow control limits, which come in HTTP/2
//!   settings (§4.3.1) and the `WebTransport-Init` field (§4.3.2).
//! - [`available_protocols`] and [`selected_protocol`] read the fields that
//!   negotiate an application protocol (§3.3).
//! - [`check_request`] and [`check_response`] check the messages that start
//!   a session (§3.2).
//! - [`exporter_context`] is the context with which a session derives its
//!   own TLS keying material (§5.3).
//!
//! ```
//! use whitetext_core::webtransport::{
//!     Decoder, Direction, Event, Role, StreamId, encode_stream,
//! };
//!
//! let id = StreamId::new(Role::Client, Direction::Bidirectional, 0).unwrap();
//! let mut wire = Vec::new();
//! encode_stream(id, b"hello", true, &mut wire);
//!
//! let mut decoder = Decoder::new(1500);
//! let mut input = wire.as_slice();
//! let first = decoder.decode(&mut input)?;
//! assert_eq!(first, Some(Event::Stream { id, length: 5, fin: true }));
//! let second = decoder.decode(&mut input)?;
//! assert_eq!(second, Some(Event::Data { id, data: b"hello", fin: true }));
//! assert_eq!(decoder.decode(&mut input)?, None);
//! decoder.finish()?; // nothing truncated
//! # Ok::<(), whitetext_core::webtransport::SessionError>(())
//! ```
//!
//! A session needs TLS 1.3, or TLS 1.2 with the extended master secret
//! (§7), and a server has to check the `Origin` of requests (§3.2): both
//! are for the endpoint to see to.

mod capsules;
mod decode;
mod fields;
mod session;
#[cfg(test)]
mod tests;

use alloc::vec::Vec;
use core::fmt;

use crate::capsule::varint;

pub use capsules::{
    Capsule, DRAIN_SESSION, MAX_REASON_LEN, PADDING, encode_datagram, encode_stream,
    truncate_reason,
};
pub use decode::{Decoder, Event};
pub use fields::{
    InvalidInit, InvalidProtocolName, available_protocols, available_protocols_value,
    check_request, check_response, is_request, protocol_value, selected_protocol,
};
pub use session::{
    CloseReason, Config, DatagramError, MAX_DATAGRAM_SIZE, Session, SessionEvent, StreamError,
};

/// The upgrade token of WebTransport over HTTP/2 (§11.1).
pub const UPGRADE_TOKEN: &str = "webtransport";

/// The most streams of one kind that a session can have (§6.7): 2^60, as
/// their IDs end at 2^62 - 1.
pub const MAX_STREAMS: u64 = 1 << 60;

/// The label of the TLS exporter of a session (§5.3).
pub const EXPORTER_LABEL: &str = "EXPORTER-WebTransport";

/// Which end of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// The end that sent the `CONNECT` request.
    Client,
    /// The end that accepted it.
    Server,
}

impl Role {
    /// The other end.
    pub const fn peer(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

/// Whether a stream carries data one way or both ways.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Direction {
    /// Both ends send.
    Bidirectional,
    /// Only the end that opened it sends.
    Unidirectional,
}

/// The ID of a stream in its session (§5.2), as in QUIC (RFC 9000 §2.1).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(u64);

impl StreamId {
    /// The ID of the stream number `index`, from 0, among those of
    /// `direction` that `initiator` opens; `None` from [`MAX_STREAMS`] on.
    pub const fn new(initiator: Role, direction: Direction, index: u64) -> Option<Self> {
        if index >= MAX_STREAMS {
            return None;
        }
        let initiator = match initiator {
            Role::Client => 0,
            Role::Server => 1,
        };
        let direction = match direction {
            Direction::Bidirectional => 0,
            Direction::Unidirectional => 2,
        };
        Some(Self(index << 2 | direction | initiator))
    }

    /// The ID with this number, or `None` above 2^62 - 1.
    pub const fn from_u64(id: u64) -> Option<Self> {
        if id > varint::MAX {
            return None;
        }
        Some(Self(id))
    }

    /// The number.
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Who opens the stream.
    pub const fn initiator(self) -> Role {
        if self.0 & 1 == 0 {
            Role::Client
        } else {
            Role::Server
        }
    }

    /// Whether it goes one way or both ways.
    pub const fn direction(self) -> Direction {
        if self.0 & 2 == 0 {
            Direction::Bidirectional
        } else {
            Direction::Unidirectional
        }
    }

    /// Its number, from 0, among the streams of its kind.
    pub const fn index(self) -> u64 {
        self.0 >> 2
    }

    /// Whether the end `role` sends on the stream.
    pub fn sends(self, role: Role) -> bool {
        self.direction() == Direction::Bidirectional || self.initiator() == role
    }
}

impl fmt::Debug for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StreamId({})", self.0)
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The flow control limits that one end gives the other when a session
/// starts (§4.3). The default is 0 for each, what a peer has that sent
/// neither settings nor a field: it waits for capsules then.
///
/// The names are from the view of the end that gives them, as in the
/// settings: `local` streams are those that it opens.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Limits {
    /// How much stream data the receiver of the limits may send in the
    /// session (`WT_MAX_DATA`).
    pub max_data: u64,
    /// How much it may send on each unidirectional stream that it opens.
    pub max_stream_data_uni: u64,
    /// How much it may send on each bidirectional stream that the giver of
    /// the limits opens.
    pub max_stream_data_bidi_local: u64,
    /// How much it may send on each bidirectional stream that it opens.
    pub max_stream_data_bidi_remote: u64,
    /// How many unidirectional streams it may open.
    pub max_streams_uni: u64,
    /// How many bidirectional streams it may open.
    pub max_streams_bidi: u64,
}

impl Limits {
    /// The greater of both for each limit, which applies when they come in
    /// settings and in a field (§4.3).
    pub fn max(self, other: Self) -> Self {
        Self {
            max_data: self.max_data.max(other.max_data),
            max_stream_data_uni: self.max_stream_data_uni.max(other.max_stream_data_uni),
            max_stream_data_bidi_local: self
                .max_stream_data_bidi_local
                .max(other.max_stream_data_bidi_local),
            max_stream_data_bidi_remote: self
                .max_stream_data_bidi_remote
                .max(other.max_stream_data_bidi_remote),
            max_streams_uni: self.max_streams_uni.max(other.max_streams_uni),
            max_streams_bidi: self.max_streams_bidi.max(other.max_streams_bidi),
        }
    }
}

/// The kinds of session errors (§3.4), which end a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SessionErrorKind {
    /// `WT_ERROR`: an error without a kind of its own, such as a malformed
    /// capsule.
    General,
    /// `WT_STREAM_STATE_ERROR`: a capsule for a stream that is in no state
    /// for it.
    StreamState,
    /// `WT_FLOW_CONTROL_ERROR`: a flow control limit was violated.
    FlowControl,
}

/// The peer broke the protocol: the session ends, and its HTTP/2 stream is
/// reset (§3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionError {
    kind: SessionErrorKind,
    reason: &'static str,
}

impl SessionError {
    /// An error of `kind`.
    pub const fn new(kind: SessionErrorKind, reason: &'static str) -> Self {
        Self { kind, reason }
    }

    pub(super) const fn general(reason: &'static str) -> Self {
        Self::new(SessionErrorKind::General, reason)
    }

    pub(super) const fn stream_state(reason: &'static str) -> Self {
        Self::new(SessionErrorKind::StreamState, reason)
    }

    pub(super) const fn flow_control(reason: &'static str) -> Self {
        Self::new(SessionErrorKind::FlowControl, reason)
    }

    /// The kind.
    pub const fn kind(&self) -> SessionErrorKind {
        self.kind
    }

    /// What the peer did.
    pub const fn reason(&self) -> &'static str {
        self.reason
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            SessionErrorKind::General => "WebTransport error",
            SessionErrorKind::StreamState => "WebTransport stream state error",
            SessionErrorKind::FlowControl => "WebTransport flow control error",
        };
        write!(f, "{kind}: {}", self.reason)
    }
}

impl core::error::Error for SessionError {}

/// The context of the TLS exporter with which the session `session_id`, the
/// ID of its HTTP/2 stream, derives keying material for `label` and
/// `context` of the application (§5.3). The label of the exporter is
/// [`EXPORTER_LABEL`]. `None` if `label` is empty, or either is longer than
/// 255 bytes.
///
/// It keeps the sessions of one TLS connection apart, which may belong to
/// applications that do not trust each other.
pub fn exporter_context(session_id: u64, label: &[u8], context: &[u8]) -> Option<Vec<u8>> {
    if label.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(10 + label.len() + context.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    for part in [label, context] {
        out.push(u8::try_from(part.len()).ok()?);
        out.extend_from_slice(part);
    }
    Some(out)
}
