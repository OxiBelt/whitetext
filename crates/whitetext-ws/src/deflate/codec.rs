//! The compression and decompression of messages (RFC 7692 §6 and §7.2),
//! for [`Connection`](crate::conn::Connection).

use alloc::vec::Vec;

use titanium_press::deflate::{Deflater, Inflater, Level, Status};

use super::{Config, MAX_WINDOW_BITS, Params};
use crate::conn::Role;

/// The empty stored block that a sync flush ends with: a sender removes
/// it from each message, and a receiver appends it again (§7.2.1,
/// §7.2.2).
const TAIL: [u8; 4] = [0x00, 0x00, 0xff, 0xff];

/// The window of DEFLATE, the farthest a match reaches back (RFC 1951
/// §2).
const WINDOW: usize = 1 << MAX_WINDOW_BITS;

/// The payload octets of a message that pay for each new stream after
/// the first: a new stream copies up to 32 KiB of window, which a final
/// block of two octets would otherwise buy.
const PAYLOAD_PER_STREAM: usize = 1024;

/// Why a message could not be decompressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InflateError {
    /// The payload is not DEFLATE data.
    Invalid,
    /// The message decompresses to more than the limit.
    TooBig,
}

/// The extension on one end of a connection.
#[derive(Debug)]
pub(crate) struct Codec {
    tx: Compressor,
    rx: Decompressor,
}

impl Codec {
    /// The codec of `role` for the agreed `params`, compressing as
    /// `config` says.
    pub(crate) fn new(role: Role, params: &Params, config: &Config) -> Self {
        let (own_reset, own_bits, peer_reset) = match role {
            Role::Client => (
                params.client_no_context_takeover,
                params.client_max_window_bits,
                params.server_no_context_takeover,
            ),
            Role::Server => (
                params.server_no_context_takeover,
                params.server_max_window_bits,
                params.client_no_context_takeover,
            ),
        };
        let reset = own_reset || config.no_context_takeover;
        let limit = own_bits
            .filter(|&bits| bits < MAX_WINDOW_BITS)
            .map(|bits| 1usize << bits);
        Self {
            tx: Compressor {
                level: Level::new(config.level.min(9)).unwrap_or(Level::DEFAULT),
                min_size: config.min_size,
                reset,
                limit,
                deflater: None,
            },
            rx: Decompressor {
                reset: peer_reset,
                inflater: None,
                ended: false,
                history: Vec::new(),
                fed: 0,
                streams: 0,
            },
        }
    }

    /// Compresses the message `data` into `out`, which must be empty, if
    /// it is to be sent compressed; returns whether it is.
    pub(crate) fn compress(&mut self, data: &[u8], out: &mut Vec<u8>) -> bool {
        self.tx.compress(data, out)
    }

    /// Decompresses a piece of a message's payload, appending it to
    /// `message`, the message so far, which may grow to `max` octets.
    pub(crate) fn decompress(
        &mut self,
        input: &[u8],
        message: &mut Vec<u8>,
        max: usize,
    ) -> Result<(), InflateError> {
        self.rx.feed(input, message, max, false)
    }

    /// Ends a compressed message, `message` decompressed so far.
    pub(crate) fn end_message(
        &mut self,
        message: &mut Vec<u8>,
        max: usize,
    ) -> Result<(), InflateError> {
        self.rx.end_message(message, max)
    }

    /// The most octets of payload a compressed message of at most `max`
    /// octets may take: DEFLATE stores what it cannot compress, so data
    /// grows little, and this bound, twice as much and a kilobyte, still
    /// keeps a peer from sending empty blocks without end.
    pub(crate) fn payload_limit(max: usize) -> u64 {
        (max as u64).saturating_mul(2).saturating_add(1024)
    }
}

#[derive(Debug)]
struct Compressor {
    level: Level,
    min_size: usize,
    /// Starts over for each message: no context takeover.
    reset: bool,
    /// The window the peer limited this end to, in octets.
    limit: Option<usize>,
    /// The encoder, kept between messages when it does not start over.
    deflater: Option<Deflater>,
}

impl Compressor {
    fn compress(&mut self, data: &[u8], out: &mut Vec<u8>) -> bool {
        // Within a limited window, a message is compressed only if the
        // compressor starts over for it, so that it cannot reach farther
        // back than the message is long.
        let limited = self
            .limit
            .is_some_and(|limit| !self.reset || data.len() > limit);
        if data.len() < self.min_size || limited {
            return false;
        }
        if self.reset || self.deflater.is_none() {
            self.deflater = Some(Deflater::new(self.level));
        }
        let Some(deflater) = &mut self.deflater else {
            return false;
        };
        deflater.write(data, out);
        deflater.flush(out);
        // A sync flush ends with the tail, which is left out (§7.2.1).
        debug_assert!(out.ends_with(&TAIL));
        if out.ends_with(&TAIL) {
            out.truncate(out.len() - TAIL.len());
        }
        if self.reset {
            // Nothing is kept between messages, so the message may go
            // uncompressed if that is shorter.
            self.deflater = None;
            if out.len() >= data.len() {
                out.clear();
                return false;
            }
        }
        // With context takeover the window now holds the message, as the
        // peer's will once it decompresses it: it must be sent compressed.
        true
    }
}

#[derive(Debug)]
struct Decompressor {
    /// The peer starts over for each message.
    reset: bool,
    inflater: Option<Inflater>,
    /// The DEFLATE stream ended (a block with BFINAL set): more data
    /// starts a new stream on the same window (§7.2.3.4).
    ended: bool,
    /// The last 32 KiB of the earlier messages, if the peer keeps its
    /// window, to start a new stream with.
    history: Vec<u8>,
    /// The payload octets of the message so far.
    fed: usize,
    /// The new streams started in the message so far.
    streams: usize,
}

impl Decompressor {
    /// Decompresses `input` into `message`, keeping it within `max`
    /// octets. The `tail` appended at the end of a message is ignored
    /// after the end of the stream.
    fn feed(
        &mut self,
        mut input: &[u8],
        message: &mut Vec<u8>,
        max: usize,
        tail: bool,
    ) -> Result<(), InflateError> {
        if !tail {
            self.fed = self.fed.saturating_add(input.len());
        }
        // Output the inflater still holds once it has taken all the input,
        // as the end of a long match does: it belongs to this input, not
        // to the next (and the tail must produce none).
        let mut pending = false;
        while !input.is_empty() || pending {
            if self.ended {
                if tail {
                    return Ok(());
                }
                self.restart(message)?;
            }
            let inflater = self.inflater.get_or_insert_with(Inflater::new);
            let len = message.len();
            // One octet beyond the limit tells a message too big from one
            // that just fits.
            let room = max.saturating_add(1).saturating_sub(len);
            let chunk = room.min(input.len().saturating_mul(4).clamp(1 << 10, 64 << 10));
            message.resize(len + chunk, 0);
            let progress = inflater.decompress(input, &mut message[len..]);
            let progress = match progress {
                Ok(progress) => progress,
                Err(_) => {
                    message.truncate(len);
                    return Err(InflateError::Invalid);
                }
            };
            message.truncate(len + progress.produced);
            // The tail is an empty stored block, which adds nothing: output
            // from it means the message ended inside a block.
            if tail && progress.produced > 0 {
                return Err(InflateError::Invalid);
            }
            if message.len() > max {
                return Err(InflateError::TooBig);
            }
            input = &input[progress.consumed..];
            pending = false;
            match progress.status {
                Status::Done => self.ended = true,
                Status::NeedsInput => return Ok(()),
                // Output full: more room on the next turn, unless no
                // progress was made, which no valid stream allows.
                _ if progress.consumed == 0 && progress.produced == 0 => {
                    return Err(InflateError::Invalid);
                }
                _ => pending = true,
            }
        }
        Ok(())
    }

    fn end_message(&mut self, message: &mut Vec<u8>, max: usize) -> Result<(), InflateError> {
        self.feed(&TAIL, message, max, true)?;
        self.fed = 0;
        self.streams = 0;
        if self.reset {
            if let Some(inflater) = &mut self.inflater {
                inflater.reset();
            }
            self.ended = false;
        } else {
            keep_last(&mut self.history, message);
        }
        Ok(())
    }

    /// Starts a new DEFLATE stream within the same window: the earlier
    /// messages, if the peer keeps its window, and the message so far.
    ///
    /// Each message may start two new streams (one where the last
    /// message's stream ended, one after its own final block), and one
    /// more for each [`PAYLOAD_PER_STREAM`] octets of its payload; a peer
    /// that starts more would make the receiver copy windows faster than
    /// it sends data, and its message is refused as invalid.
    fn restart(&mut self, message: &[u8]) -> Result<(), InflateError> {
        if self.streams > 1 + self.fed / PAYLOAD_PER_STREAM {
            return Err(InflateError::Invalid);
        }
        self.streams += 1;
        self.ended = false;
        let inflater = self.inflater.get_or_insert_with(Inflater::new);
        inflater.reset();
        let mut window = Vec::new();
        if !self.reset {
            window.extend_from_slice(&self.history);
        }
        keep_last(&mut window, message);
        if window.is_empty() {
            return Ok(());
        }
        // The decoder takes no preset window, so the window goes through
        // it as a stored block whose output is thrown away (RFC 1951
        // §3.2.4): BFINAL 0, BTYPE 00, then LEN and NLEN.
        let len = window.len() as u16;
        let mut block = Vec::with_capacity(5 + window.len());
        block.push(0);
        block.extend_from_slice(&len.to_le_bytes());
        block.extend_from_slice(&(!len).to_le_bytes());
        block.extend_from_slice(&window);
        let progress = inflater
            .decompress(&block, &mut window)
            .map_err(|_| InflateError::Invalid)?;
        if progress.consumed != block.len() || progress.status != Status::NeedsInput {
            return Err(InflateError::Invalid);
        }
        Ok(())
    }
}

/// Appends `more` to `window` and keeps the last 32 KiB.
fn keep_last(window: &mut Vec<u8>, more: &[u8]) {
    if more.len() >= WINDOW {
        window.clear();
        window.extend_from_slice(&more[more.len() - WINDOW..]);
        return;
    }
    window.extend_from_slice(more);
    let excess = window.len().saturating_sub(WINDOW);
    window.drain(..excess);
}

#[cfg(test)]
#[path = "codec_tests.rs"]
mod tests;
