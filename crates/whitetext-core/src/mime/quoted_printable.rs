//! The `quoted-printable` content transfer encoding (RFC 2045 §6.7).

use alloc::string::String;
use alloc::vec::Vec;

use super::DecodeError;

/// The longest encoded line, without its CRLF (§6.7 rule 5).
const MAX_LINE: usize = 76;

/// The most white space in a row that [`Decoder`] accepts. It has to hold
/// the white space back until it knows whether the line ends after it.
pub const MAX_WHITE_SPACE: usize = 1024;

const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// What a CRLF in the data means to the encoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineBreaks {
    /// The data is text in canonical form: a CRLF is a line break and is
    /// written as one (§6.7 rule 4).
    Text,
    /// The data is not text: CR and LF are encoded like any other byte that
    /// is not printable.
    Binary,
}

/// Encodes `data` in lines of at most 76 characters.
pub fn encode(data: &[u8], breaks: LineBreaks) -> String {
    let mut out = String::with_capacity(data.len() + data.len() / 8);
    let mut encoder = Encoder::new(breaks);
    encoder.encode(data, &mut out);
    encoder.finish(&mut out);
    out
}

/// Decodes a whole body, as [`Decoder`] does.
pub fn decode(text: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let mut out = Vec::with_capacity(text.len());
    let mut decoder = Decoder::new();
    decoder.decode(text, &mut out)?;
    decoder.finish()?;
    Ok(out)
}

/// Encodes data piece by piece into the text that [`encode`] gives for all
/// of it.
#[derive(Clone, Debug)]
pub struct Encoder {
    breaks: LineBreaks,
    /// The length of the current line.
    column: usize,
    /// A space, a tab or (in text) a CR whose form depends on the next
    /// byte.
    held: Option<u8>,
    /// A space or tab held before a CR that is held too.
    held_before_cr: Option<u8>,
}

impl Encoder {
    /// An encoder at the start of a body.
    pub fn new(breaks: LineBreaks) -> Self {
        Self {
            breaks,
            column: 0,
            held: None,
            held_before_cr: None,
        }
    }

    /// Encodes the next piece, appending to `out`. The last byte may be
    /// held back until the next call.
    pub fn encode(&mut self, data: &[u8], out: &mut String) {
        for &b in data {
            if self.held == Some(b'\r') {
                self.held = None;
                if b == b'\n' {
                    // White space at the end of a line is always encoded.
                    if let Some(space) = self.held_before_cr.take() {
                        self.escape(space, out);
                    }
                    out.push_str("\r\n");
                    self.column = 0;
                    continue;
                }
                if let Some(space) = self.held_before_cr.take() {
                    self.literal(space, out);
                }
                self.escape(b'\r', out);
            }
            if b == b'\r' && self.breaks == LineBreaks::Text {
                self.held_before_cr = self.held.replace(b'\r');
                continue;
            }
            if let Some(space) = self.held.take() {
                self.literal(space, out);
            }
            match b {
                b' ' | b'\t' => self.held = Some(b),
                b'!'..=b'<' | b'>'..=b'~' => self.literal(b, out),
                _ => self.escape(b, out),
            }
        }
    }

    /// Ends the body, appending the byte held back, if any.
    pub fn finish(mut self, out: &mut String) {
        if let Some(space) = self.held_before_cr.take() {
            self.literal(space, out);
        }
        if let Some(b) = self.held.take() {
            self.escape(b, out);
        }
    }

    fn literal(&mut self, b: u8, out: &mut String) {
        self.reserve(1, out);
        out.push(char::from(b));
    }

    fn escape(&mut self, b: u8, out: &mut String) {
        self.reserve(3, out);
        out.push('=');
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0xf)]));
    }

    /// Breaks the line, softly, if `width` more characters would leave no
    /// room for the `=` of a soft line break.
    fn reserve(&mut self, width: usize, out: &mut String) {
        if self.column + width >= MAX_LINE {
            out.push_str("=\r\n");
            self.column = 0;
        }
        self.column += width;
    }
}

/// Decodes a body piece by piece.
///
/// White space at the end of a line is dropped (§6.7 rule 3). Two
/// deviations that the RFC suggests to tolerate are accepted: lowercase
/// hexadecimal digits and lines of more than 76 characters. Everything else
/// that an encoder cannot produce is an error: a stray `=`, a control
/// character or a byte above 126 that is not encoded, and a CR or LF
/// outside of a CRLF.
#[derive(Clone, Debug, Default)]
pub struct Decoder {
    state: State,
    /// White space that is data unless the line ends after it.
    space: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Text,
    /// After the CR of a line break.
    Cr,
    /// After `=`.
    Equals,
    /// After `=` and a hexadecimal digit of this value.
    Hex(u8),
    /// After `=` and white space, which only a soft line break may have.
    SoftSpace,
    /// After the CR of a soft line break.
    SoftCr,
}

impl Decoder {
    /// A decoder at the start of a body.
    pub fn new() -> Self {
        Self::default()
    }

    /// Decodes the next piece, appending the data to `out`. After an error
    /// the decoder must not be used again.
    pub fn decode(&mut self, text: &[u8], out: &mut Vec<u8>) -> Result<(), DecodeError> {
        for &b in text {
            self.state = match (self.state, b) {
                (State::Text, b' ' | b'\t') => {
                    if self.space.len() == MAX_WHITE_SPACE {
                        return Err(DecodeError::WhiteSpaceTooLong);
                    }
                    self.space.push(b);
                    State::Text
                }
                (State::Text, b'\r') => State::Cr,
                (State::Text, b'=') => {
                    out.append(&mut self.space);
                    State::Equals
                }
                (State::Text, b'!'..=b'~') => {
                    out.append(&mut self.space);
                    out.push(b);
                    State::Text
                }
                (State::Cr, b'\n') => {
                    self.space.clear();
                    out.extend_from_slice(b"\r\n");
                    State::Text
                }
                (State::Text | State::Cr, _) => return Err(DecodeError::InvalidByte),
                (State::Equals | State::SoftSpace, b' ' | b'\t') => State::SoftSpace,
                (State::Equals | State::SoftSpace, b'\r') => State::SoftCr,
                (State::Equals, _) => State::Hex(hex(b)?),
                (State::Hex(high), _) => {
                    out.push(high << 4 | hex(b)?);
                    State::Text
                }
                (State::SoftCr, b'\n') => State::Text,
                (State::SoftSpace | State::SoftCr, _) => return Err(DecodeError::InvalidEscape),
            };
        }
        Ok(())
    }

    /// Ends the body, failing if it stops inside an escape or a line
    /// break. White space at its end is dropped, as at the end of a line.
    pub fn finish(self) -> Result<(), DecodeError> {
        match self.state {
            State::Text => Ok(()),
            _ => Err(DecodeError::Truncated),
        }
    }
}

fn hex(b: u8) -> Result<u8, DecodeError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(DecodeError::InvalidEscape),
    }
}
