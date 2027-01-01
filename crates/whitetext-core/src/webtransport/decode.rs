//! Reading the capsules of a session as their bytes arrive.

use alloc::vec::Vec;

use super::capsules::{MALFORMED, STREAM, STREAM_FIN};
use super::{Capsule, SessionError, StreamId};
use crate::capsule::{DATAGRAM, varint};

/// What a [`Decoder`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event<'a> {
    /// The start of a `WT_STREAM` capsule (§6.4).
    Stream {
        /// The stream.
        id: StreamId,
        /// How much data the capsule has, which follows in
        /// [`Data`](Self::Data).
        length: u64,
        /// Whether the stream ends after it.
        fin: bool,
    },
    /// Data of the `WT_STREAM` capsule that started last. A capsule without
    /// data has this event, with none, only if it ends the stream.
    Data {
        /// The stream.
        id: StreamId,
        /// The data.
        data: &'a [u8],
        /// Whether the stream ends here.
        fin: bool,
    },
    /// The payload of a `DATAGRAM` capsule (§6.11).
    Datagram(Vec<u8>),
    /// A datagram longer than the limit of the decoder, which is dropped.
    DatagramTooLarge {
        /// Its length.
        length: u64,
    },
    /// Another capsule of WebTransport.
    Capsule(Capsule),
}

/// Where the decoder is.
#[derive(Clone, Debug)]
enum State {
    /// In the type and length of a capsule.
    Header,
    /// In the stream ID of a `WT_STREAM` value with `left` bytes.
    StreamId { left: u64, fin: bool },
    /// In its data.
    Data { id: StreamId, left: u64, fin: bool },
    /// In a value of `length` bytes that is read whole.
    Value { capsule_type: u64, length: usize },
    /// In a value that is not read.
    Skip { left: u64 },
}

/// Reads the capsules of a session (§6) as their bytes arrive.
///
/// Stream data is handed out as it comes, never buffered, whatever the
/// length of its capsule. Datagrams are buffered up to a limit. `PADDING`
/// (§6.1) and capsules of unknown types are skipped (RFC 9297 §3.2).
#[derive(Clone, Debug)]
pub struct Decoder {
    state: State,
    /// The part of a header, a stream ID or a value that arrived.
    buf: Vec<u8>,
    max_datagram_size: usize,
}

impl Decoder {
    /// A decoder that drops datagrams of more than `max_datagram_size`
    /// bytes.
    pub fn new(max_datagram_size: usize) -> Self {
        Self {
            state: State::Header,
            buf: Vec::new(),
            max_datagram_size,
        }
    }

    /// Reads from the start of `input`, taking what it used, up to the next
    /// event; `None` once all of `input` is used. After an error the session
    /// is over, and the decoder is not to be used again.
    pub fn decode<'a>(&mut self, input: &mut &'a [u8]) -> Result<Option<Event<'a>>, SessionError> {
        loop {
            match self.state {
                State::Header => {
                    let Some(([capsule_type, length], _)) = self.varints(input) else {
                        return Ok(None);
                    };
                    self.state = self.value(capsule_type, length)?;
                    if let State::Skip { left } = self.state
                        && capsule_type == DATAGRAM
                    {
                        return Ok(Some(Event::DatagramTooLarge { length: left }));
                    }
                }
                State::StreamId { left, fin } => {
                    // No more of the input than belongs to the capsule.
                    let missing = left - self.buf.len() as u64;
                    let mut value = *input;
                    if let Ok(missing) = usize::try_from(missing) {
                        value = &value[..missing.min(value.len())];
                    }
                    let available = value.len();
                    let id = self.varints(&mut value);
                    *input = &input[available - value.len()..];
                    let Some(([id], taken)) = id else {
                        if self.buf.len() as u64 == left {
                            return Err(MALFORMED);
                        }
                        return Ok(None);
                    };
                    let id = StreamId(id);
                    let length = left - taken as u64;
                    self.state = if length > 0 || fin {
                        State::Data {
                            id,
                            left: length,
                            fin,
                        }
                    } else {
                        State::Header
                    };
                    return Ok(Some(Event::Stream { id, length, fin }));
                }
                State::Data { id, left, fin } => {
                    if left > 0 && input.is_empty() {
                        return Ok(None);
                    }
                    let data = take(input, left);
                    let left = left - data.len() as u64;
                    self.state = match left {
                        0 => State::Header,
                        _ => State::Data { id, left, fin },
                    };
                    return Ok(Some(Event::Data {
                        id,
                        data,
                        fin: fin && left == 0,
                    }));
                }
                State::Value {
                    capsule_type,
                    length,
                } => {
                    let missing = (length - self.buf.len()) as u64;
                    self.buf.extend_from_slice(take(input, missing));
                    if self.buf.len() < length {
                        return Ok(None);
                    }
                    self.state = State::Header;
                    let value = core::mem::take(&mut self.buf);
                    return Ok(Some(if capsule_type == DATAGRAM {
                        Event::Datagram(value)
                    } else {
                        Event::Capsule(Capsule::decode(capsule_type, &value)?)
                    }));
                }
                State::Skip { left } => {
                    let left = left - take(input, left).len() as u64;
                    if left > 0 {
                        self.state = State::Skip { left };
                        return Ok(None);
                    }
                    self.state = State::Header;
                }
            }
        }
    }

    /// Reads `N` integers, and how many bytes they took, once they are all
    /// there.
    fn varints<const N: usize>(&mut self, input: &mut &[u8]) -> Option<([u64; N], usize)> {
        loop {
            let mut values = [0; N];
            let mut taken = 0;
            let complete = values.iter_mut().all(|value| {
                varint::decode(&self.buf[taken..])
                    .map(|(n, len)| {
                        *value = n;
                        taken += len;
                    })
                    .is_some()
            });
            if complete {
                self.buf.clear();
                return Some((values, taken));
            }
            let (&byte, rest) = input.split_first()?;
            self.buf.push(byte);
            *input = rest;
        }
    }

    /// What follows the type and length of a capsule.
    fn value(&self, capsule_type: u64, length: u64) -> Result<State, SessionError> {
        let max = match capsule_type {
            STREAM | STREAM_FIN => {
                if length == 0 {
                    return Err(MALFORMED);
                }
                let fin = capsule_type == STREAM_FIN;
                return Ok(State::StreamId { left: length, fin });
            }
            DATAGRAM => self.max_datagram_size,
            _ => match Capsule::max_len(capsule_type) {
                Some(max) => max,
                None => return Ok(State::Skip { left: length }),
            },
        };
        match usize::try_from(length) {
            Ok(length) if length <= max => Ok(State::Value {
                capsule_type,
                length,
            }),
            _ if capsule_type == DATAGRAM => Ok(State::Skip { left: length }),
            _ => Err(MALFORMED),
        }
    }

    /// Checks, once the peer closed its side of the HTTP/2 stream, that no
    /// capsule was cut short (RFC 9297 §3.3).
    pub fn finish(&self) -> Result<(), SessionError> {
        match self.state {
            State::Header if self.buf.is_empty() => Ok(()),
            _ => Err(SessionError::general("session ended inside a capsule")),
        }
    }
}

/// Takes at most `n` bytes off the start of `input`.
fn take<'a>(input: &mut &'a [u8], n: u64) -> &'a [u8] {
    let n = usize::try_from(n).unwrap_or(usize::MAX).min(input.len());
    let (taken, rest) = input.split_at(n);
    *input = rest;
    taken
}
