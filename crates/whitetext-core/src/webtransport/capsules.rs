//! The capsules of WebTransport over HTTP/2 (§6), except for stream data.

use alloc::string::String;
use alloc::vec::Vec;

use super::{Direction, MAX_STREAMS, SessionError, StreamId};
use crate::capsule::{self, varint};

/// The `PADDING` capsule type (§6.1).
pub const PADDING: u64 = 0x190B_4D38;
pub(super) const RESET_STREAM: u64 = 0x190B_4D39;
pub(super) const STOP_SENDING: u64 = 0x190B_4D3A;
/// `WT_STREAM` that ends the stream: the lowest bit is `FIN`.
pub(super) const STREAM_FIN: u64 = 0x190B_4D3B;
pub(super) const STREAM: u64 = 0x190B_4D3C;
pub(super) const MAX_DATA: u64 = 0x190B_4D3D;
pub(super) const MAX_STREAM_DATA: u64 = 0x190B_4D3E;
pub(super) const MAX_STREAMS_BIDI: u64 = 0x190B_4D3F;
pub(super) const MAX_STREAMS_UNI: u64 = 0x190B_4D40;
pub(super) const DATA_BLOCKED: u64 = 0x190B_4D41;
pub(super) const STREAM_DATA_BLOCKED: u64 = 0x190B_4D42;
pub(super) const STREAMS_BLOCKED_BIDI: u64 = 0x190B_4D43;
pub(super) const STREAMS_BLOCKED_UNI: u64 = 0x190B_4D44;
/// `WT_CLOSE_SESSION` (draft-ietf-webtrans-http3-17 §6).
pub(super) const CLOSE_SESSION: u64 = 0x2843;
/// The `WT_DRAIN_SESSION` capsule type (draft-ietf-webtrans-http3-17
/// §4.7).
pub const DRAIN_SESSION: u64 = 0x78ae;

/// The longest message of a `WT_CLOSE_SESSION`, in bytes (§6.12).
pub const MAX_REASON_LEN: usize = 1024;

/// A capsule other than `WT_STREAM`, `DATAGRAM` and `PADDING`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Capsule {
    /// `WT_RESET_STREAM` (§6.2): the sender gives its side of a stream up.
    ResetStream {
        /// The stream.
        id: StreamId,
        /// The application's error code.
        code: u32,
        /// How many bytes the sender sent on the stream.
        reliable_size: u64,
    },
    /// `WT_STOP_SENDING` (§6.3): the sender reads the stream no more.
    StopSending {
        /// The stream.
        id: StreamId,
        /// The application's error code.
        code: u32,
    },
    /// `WT_MAX_DATA` (§6.5): how much stream data the receiver may send in
    /// the session, all in all.
    MaxData(u64),
    /// `WT_MAX_STREAM_DATA` (§6.6): how much it may send on one stream.
    MaxStreamData {
        /// The stream.
        id: StreamId,
        /// The limit in bytes, from the start of the stream.
        max: u64,
    },
    /// `WT_MAX_STREAMS` (§6.7): how many streams it may open, closed ones
    /// included.
    MaxStreams {
        /// The kind of streams.
        direction: Direction,
        /// The limit, at most [`MAX_STREAMS`].
        max: u64,
    },
    /// `WT_DATA_BLOCKED` (§6.8): the sender has data for which the limit of
    /// the session, this one, leaves no room.
    DataBlocked(u64),
    /// `WT_STREAM_DATA_BLOCKED` (§6.9): the same for the limit of a stream.
    StreamDataBlocked {
        /// The stream.
        id: StreamId,
        /// The limit.
        max: u64,
    },
    /// `WT_STREAMS_BLOCKED` (§6.10): the sender wants to open a stream
    /// beyond the limit, this one.
    StreamsBlocked {
        /// The kind of streams.
        direction: Direction,
        /// The limit, at most [`MAX_STREAMS`].
        max: u64,
    },
    /// `WT_CLOSE_SESSION` (§6.12): the session ends.
    CloseSession {
        /// The application's error code.
        code: u32,
        /// Its message, at most [`MAX_REASON_LEN`] bytes.
        reason: String,
    },
    /// `WT_DRAIN_SESSION` (§6.13): the application should end the session
    /// soon.
    DrainSession,
}

impl Capsule {
    /// Appends the capsule to `out`. A number above 2^62 - 1, which none can
    /// carry, is written as that, and a longer message is cut
    /// ([`truncate_reason`]).
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            &Self::ResetStream {
                id,
                code,
                reliable_size,
            } => integers(
                RESET_STREAM,
                &[id.as_u64(), u64::from(code), reliable_size],
                out,
            ),
            &Self::StopSending { id, code } => {
                integers(STOP_SENDING, &[id.as_u64(), u64::from(code)], out);
            }
            &Self::MaxData(max) => integers(MAX_DATA, &[max], out),
            &Self::MaxStreamData { id, max } => {
                integers(MAX_STREAM_DATA, &[id.as_u64(), max], out);
            }
            &Self::MaxStreams { direction, max } => {
                let capsule_type = match direction {
                    Direction::Bidirectional => MAX_STREAMS_BIDI,
                    Direction::Unidirectional => MAX_STREAMS_UNI,
                };
                integers(capsule_type, &[max], out);
            }
            &Self::DataBlocked(max) => integers(DATA_BLOCKED, &[max], out),
            &Self::StreamDataBlocked { id, max } => {
                integers(STREAM_DATA_BLOCKED, &[id.as_u64(), max], out);
            }
            &Self::StreamsBlocked { direction, max } => {
                let capsule_type = match direction {
                    Direction::Bidirectional => STREAMS_BLOCKED_BIDI,
                    Direction::Unidirectional => STREAMS_BLOCKED_UNI,
                };
                integers(capsule_type, &[max], out);
            }
            Self::CloseSession { code, reason } => {
                let reason = truncate_reason(reason).as_bytes();
                header(CLOSE_SESSION, 4 + reason.len(), out);
                out.extend_from_slice(&code.to_be_bytes());
                out.extend_from_slice(reason);
            }
            Self::DrainSession => header(DRAIN_SESSION, 0, out),
        }
    }

    /// Whether a capsule of this type is read whole by
    /// [`decode`](Self::decode), and the longest value it can have.
    pub(super) fn max_len(capsule_type: u64) -> Option<usize> {
        Some(match capsule_type {
            RESET_STREAM => 24,
            STOP_SENDING | MAX_STREAM_DATA | STREAM_DATA_BLOCKED => 16,
            MAX_DATA | MAX_STREAMS_BIDI | MAX_STREAMS_UNI | DATA_BLOCKED | STREAMS_BLOCKED_BIDI
            | STREAMS_BLOCKED_UNI => 8,
            CLOSE_SESSION => 4 + MAX_REASON_LEN,
            DRAIN_SESSION => 0,
            _ => return None,
        })
    }

    /// Reads a capsule of a type that [`max_len`](Self::max_len) knows.
    pub(super) fn decode(capsule_type: u64, value: &[u8]) -> Result<Self, SessionError> {
        let mut input = value;
        let capsule = match capsule_type {
            RESET_STREAM => Self::ResetStream {
                id: stream_id(&mut input)?,
                code: error_code(&mut input)?,
                reliable_size: integer(&mut input)?,
            },
            STOP_SENDING => Self::StopSending {
                id: stream_id(&mut input)?,
                code: error_code(&mut input)?,
            },
            MAX_DATA => Self::MaxData(integer(&mut input)?),
            MAX_STREAM_DATA => Self::MaxStreamData {
                id: stream_id(&mut input)?,
                max: integer(&mut input)?,
            },
            MAX_STREAMS_BIDI => Self::MaxStreams {
                direction: Direction::Bidirectional,
                max: streams(&mut input)?,
            },
            MAX_STREAMS_UNI => Self::MaxStreams {
                direction: Direction::Unidirectional,
                max: streams(&mut input)?,
            },
            DATA_BLOCKED => Self::DataBlocked(integer(&mut input)?),
            STREAM_DATA_BLOCKED => Self::StreamDataBlocked {
                id: stream_id(&mut input)?,
                max: integer(&mut input)?,
            },
            STREAMS_BLOCKED_BIDI => Self::StreamsBlocked {
                direction: Direction::Bidirectional,
                max: streams(&mut input)?,
            },
            STREAMS_BLOCKED_UNI => Self::StreamsBlocked {
                direction: Direction::Unidirectional,
                max: streams(&mut input)?,
            },
            CLOSE_SESSION => {
                let (code, reason) = input.split_first_chunk().ok_or(MALFORMED)?;
                input = &[];
                let reason = core::str::from_utf8(reason)
                    .map_err(|_| SessionError::general("WT_CLOSE_SESSION message is not UTF-8"))?;
                Self::CloseSession {
                    code: u32::from_be_bytes(*code),
                    reason: String::from(reason),
                }
            }
            DRAIN_SESSION => Self::DrainSession,
            _ => return Err(MALFORMED),
        };
        if !input.is_empty() {
            return Err(MALFORMED);
        }
        Ok(capsule)
    }
}

/// A value holds more or fewer bytes than its fields (RFC 9297 §3.3).
pub(super) const MALFORMED: SessionError = SessionError::general("malformed capsule");

fn integer(input: &mut &[u8]) -> Result<u64, SessionError> {
    let (value, n) = varint::decode(input).ok_or(MALFORMED)?;
    *input = &input[n..];
    Ok(value)
}

fn stream_id(input: &mut &[u8]) -> Result<StreamId, SessionError> {
    integer(input).map(StreamId)
}

fn error_code(input: &mut &[u8]) -> Result<u32, SessionError> {
    u32::try_from(integer(input)?)
        .map_err(|_| SessionError::general("application error code above 0xffffffff"))
}

fn streams(input: &mut &[u8]) -> Result<u64, SessionError> {
    let max = integer(input)?;
    if max > MAX_STREAMS {
        return Err(SessionError::flow_control("stream limit above 2^60"));
    }
    Ok(max)
}

/// Appends a type and a length, which the callers keep in range.
fn header(capsule_type: u64, len: usize, out: &mut Vec<u8>) {
    varint::encode(capsule_type, out);
    varint::encode(len as u64, out);
}

fn integers(capsule_type: u64, values: &[u64], out: &mut Vec<u8>) {
    let values = values.iter().map(|&v| v.min(varint::MAX));
    let len = values.clone().filter_map(varint::encoded_len).sum();
    header(capsule_type, len, out);
    for value in values {
        varint::encode(value, out);
    }
}

/// Appends a `WT_STREAM` capsule with `data` for the stream `id`, which
/// with `fin` is the last one (§6.4). Without data and `fin`, it only opens
/// the stream, and is allowed for nothing else.
pub fn encode_stream(id: StreamId, data: &[u8], fin: bool, out: &mut Vec<u8>) {
    let capsule_type = if fin { STREAM_FIN } else { STREAM };
    let id_len = varint::encoded_len(id.as_u64()).unwrap_or(8);
    header(capsule_type, id_len + data.len(), out);
    varint::encode(id.as_u64(), out);
    out.extend_from_slice(data);
}

/// Appends a `DATAGRAM` capsule with `payload` (§6.11).
pub fn encode_datagram(payload: &[u8], out: &mut Vec<u8>) {
    header(capsule::DATAGRAM, payload.len(), out);
    out.extend_from_slice(payload);
}

/// The start of `reason` that a `WT_CLOSE_SESSION` can carry: at most
/// [`MAX_REASON_LEN`] bytes of whole characters (§6.12).
pub fn truncate_reason(reason: &str) -> &str {
    &reason[..reason.floor_char_boundary(MAX_REASON_LEN)]
}
