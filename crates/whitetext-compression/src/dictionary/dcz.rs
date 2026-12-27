//! Dictionary-Compressed Zstandard (RFC 9842 §5).

use titanium_press::deflate::{Progress, Status};
use titanium_press::zstd;

use super::{Dictionary, DictionaryHash};
use crate::decode::{Codec, CodecError, ZSTD_MAX_WINDOW};

/// The start of `dcz` content: the header of a Zstandard frame that
/// decoders skip, with 32 bytes, which are the hash.
const MAGIC: [u8; 8] = [0x5e, 0x2a, 0x4d, 0x18, 0x20, 0, 0, 0];

/// The largest window whatever the dictionary is: 128 MB.
const MAX_WINDOW: u64 = 128 << 20;

/// The 40 bytes that `dcz` content starts with. What follows is a Zstandard
/// stream that was compressed with the dictionary of `hash` as a raw one,
/// and a window of at most [`max_window`].
pub fn dcz_header(hash: DictionaryHash) -> [u8; 40] {
    let mut header = [0; 40];
    header[..8].copy_from_slice(&MAGIC);
    header[8..].copy_from_slice(hash.as_bytes());
    header
}

/// The largest window of `dcz` content with a dictionary of `len` bytes: 8
/// MB or 1.25 times the length, whichever is greater, up to 128 MB.
pub fn max_window(len: usize) -> u64 {
    let len = len as u64;
    len.saturating_add(len / 4)
        .clamp(ZSTD_MAX_WINDOW, MAX_WINDOW)
}

/// The decoder of `dcz`: the header, then the Zstandard stream.
pub(crate) struct Decoder {
    header: [u8; 40],
    /// How much of the header was read.
    read: usize,
    stream: zstd::Decoder,
}

impl Decoder {
    pub(crate) fn new(dictionary: &Dictionary, max_output: Option<u64>) -> Self {
        let options = zstd::DecodeOptions {
            max_output,
            max_window: max_window(dictionary.data().len()),
            ..zstd::DecodeOptions::default()
        };
        let raw = zstd::Dictionary::raw(dictionary.data());
        Self {
            header: dcz_header(dictionary.hash()),
            read: 0,
            stream: zstd::Decoder::with_dictionary(options, raw),
        }
    }
}

impl Codec for Decoder {
    fn decompress(&mut self, input: &[u8], output: &mut [u8]) -> Result<Progress, CodecError> {
        let expected = &self.header[self.read..];
        let len = expected.len().min(input.len());
        // Content for another dictionary must not be decoded (§9.3).
        if input[..len] != expected[..len] {
            return Err(CodecError::Dictionary);
        }
        self.read += len;
        if self.read < self.header.len() {
            return Ok(Progress {
                consumed: len,
                produced: 0,
                status: Status::NeedsInput,
            });
        }
        let mut progress = Codec::decompress(&mut self.stream, &input[len..], output)?;
        progress.consumed += len;
        Ok(progress)
    }

    fn is_done(&self) -> bool {
        self.read == self.header.len() && Codec::is_done(&self.stream)
    }

    fn accepts_input(&self) -> bool {
        self.read < self.header.len() || Codec::accepts_input(&self.stream)
    }
}
