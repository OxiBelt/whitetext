//! The `base64` content transfer encoding (RFC 2045 §6.8).
//!
//! The alphabet is that of [`encoding::BASE64`](crate::encoding::BASE64)
//! (RFC 4648 §4); in MIME, the text is split into lines of at most 76
//! characters, and decoders ignore every character outside the alphabet.

use alloc::string::String;
use alloc::vec::Vec;

use super::DecodeError;
use crate::encoding::BASE64;

/// The bytes that one line of 76 characters encodes.
const LINE_BYTES: usize = 57;

/// Encodes `data` as lines of at most 76 characters, separated by CRLF and
/// without one at the end.
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4 + data.len() / LINE_BYTES * 2);
    for (i, line) in data.chunks(LINE_BYTES).enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        BASE64.encode_to(line, &mut out);
    }
    out
}

/// Decodes a whole body, as [`Decoder`] does.
pub fn decode(text: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut decoder = Decoder::new();
    decoder.decode(text, &mut out)?;
    decoder.finish()?;
    Ok(out)
}

/// Encodes data piece by piece into the text that [`encode`] gives for all
/// of it.
#[derive(Clone, Debug)]
pub struct Encoder {
    /// The bytes of the current line that are not written yet.
    line: Vec<u8>,
    /// Whether a line was written.
    started: bool,
}

impl Encoder {
    /// An encoder at the start of a body.
    pub fn new() -> Self {
        Self {
            line: Vec::with_capacity(LINE_BYTES),
            started: false,
        }
    }

    /// Encodes the next piece, appending the lines it completes to `out`.
    pub fn encode(&mut self, mut data: &[u8], out: &mut String) {
        while !data.is_empty() {
            let (head, rest) = data.split_at(data.len().min(LINE_BYTES - self.line.len()));
            self.line.extend_from_slice(head);
            data = rest;
            if self.line.len() == LINE_BYTES {
                self.write_line(out);
            }
        }
    }

    /// Ends the body, appending the last line to `out`.
    pub fn finish(mut self, out: &mut String) {
        if !self.line.is_empty() {
            self.write_line(out);
        }
    }

    fn write_line(&mut self, out: &mut String) {
        if self.started {
            out.push_str("\r\n");
        }
        self.started = true;
        BASE64.encode_to(&self.line, out);
        self.line.clear();
    }
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Decodes a body piece by piece.
///
/// Characters outside the alphabet are ignored wherever they are, as §6.8
/// asks; [`ignored`](Self::ignored) counts those that are not white space,
/// which "probably indicate a transmission error". Padding ends the data:
/// it is required, and alphabet characters after it are refused, since
/// decoders disagree on what they mean.
#[derive(Clone, Debug, Default)]
pub struct Decoder {
    /// The bits of the current group of four characters.
    bits: u32,
    /// The characters in the group, without padding.
    chars: u8,
    /// The padding characters read.
    padding: u8,
    ignored: u64,
}

impl Decoder {
    /// A decoder at the start of a body.
    pub fn new() -> Self {
        Self::default()
    }

    /// The characters ignored so far that are neither white space nor line
    /// breaks.
    pub fn ignored(&self) -> u64 {
        self.ignored
    }

    /// Decodes the next piece, appending the data to `out`. After an error
    /// the decoder must not be used again.
    pub fn decode(&mut self, text: &[u8], out: &mut Vec<u8>) -> Result<(), DecodeError> {
        for &b in text {
            let value = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => {
                    self.pad(out)?;
                    continue;
                }
                b' ' | b'\t' | b'\r' | b'\n' => continue,
                _ => {
                    self.ignored = self.ignored.saturating_add(1);
                    continue;
                }
            };
            if self.padding > 0 {
                return Err(DecodeError::InvalidPadding);
            }
            self.bits = self.bits << 6 | u32::from(value);
            self.chars += 1;
            if self.chars == 4 {
                out.extend_from_slice(&self.bits.to_be_bytes()[1..]);
                self.bits = 0;
                self.chars = 0;
            }
        }
        Ok(())
    }

    /// Ends the body, failing if it stops inside a group.
    pub fn finish(self) -> Result<(), DecodeError> {
        // The padding that a group needs resets `chars`.
        if self.chars == 0 {
            Ok(())
        } else {
            Err(DecodeError::Truncated)
        }
    }

    /// Reads one `=`: two after two characters, or one after three.
    fn pad(&mut self, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        self.padding += 1;
        match (self.chars, self.padding) {
            (2, 1) => {}
            (2, 2) if self.bits & 0xf == 0 => {
                out.push((self.bits >> 4) as u8);
                self.chars = 0;
            }
            (3, 1) if self.bits & 0x3 == 0 => {
                out.extend_from_slice(&((self.bits >> 2) as u16).to_be_bytes());
                self.chars = 0;
            }
            _ => return Err(DecodeError::InvalidPadding),
        }
        Ok(())
    }
}
