//! The `Content-Transfer-Encoding` field (RFC 2045 §6).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::{base64, is_mime_tchar, quoted_printable, skip_cfws};
use crate::field::{Cursor, InvalidField};
use crate::media_type::MediaType;

/// A content transfer encoding (RFC 2045 §6.1): how the body of an entity
/// was encoded, and which bytes it may hold.
///
/// HTTP carries binary data, so senders have no use for the encodings
/// (RFC 7578 §4.7 deprecates them in forms); receivers may meet them in the
/// parts of `multipart` bodies.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransferEncoding {
    /// `7bit`, the default: not encoded, short lines of ASCII.
    #[default]
    SevenBit,
    /// `8bit`: not encoded, short lines with any bytes.
    EightBit,
    /// `binary`: not encoded, any data.
    Binary,
    /// `quoted-printable` (§6.7).
    QuotedPrintable,
    /// `base64` (§6.8).
    Base64,
    /// An encoding this library does not know, in lowercase. The content
    /// must be treated as `application/octet-stream` (§6.4), which
    /// [`Entity::media_type`](super::Entity::media_type) does.
    Unknown(String),
}

impl TransferEncoding {
    /// Parses the field value, a token in any case, with comments.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidField> {
        let mut cursor = Cursor::new(value);
        skip_cfws(&mut cursor)?;
        let len = cursor
            .rest()
            .iter()
            .take_while(|&&b| is_mime_tchar(b))
            .count();
        let (name, rest) = cursor.rest().split_at(len);
        let mut cursor = Cursor::new(rest);
        skip_cfws(&mut cursor)?;
        if name.is_empty() || !cursor.is_empty() {
            return Err(InvalidField);
        }
        let mut name = String::from_utf8(name.to_vec()).map_err(|_| InvalidField)?;
        name.make_ascii_lowercase();
        Ok(match name.as_str() {
            "7bit" => Self::SevenBit,
            "8bit" => Self::EightBit,
            "binary" => Self::Binary,
            "quoted-printable" => Self::QuotedPrintable,
            "base64" => Self::Base64,
            _ => Self::Unknown(name),
        })
    }

    /// The name of the encoding, in lowercase.
    pub fn as_str(&self) -> &str {
        match self {
            Self::SevenBit => "7bit",
            Self::EightBit => "8bit",
            Self::Binary => "binary",
            Self::QuotedPrintable => "quoted-printable",
            Self::Base64 => "base64",
            Self::Unknown(name) => name,
        }
    }

    /// Whether the encoding leaves the data as it is: `7bit`, `8bit` and
    /// `binary` (§6.2).
    pub fn is_identity(&self) -> bool {
        matches!(self, Self::SevenBit | Self::EightBit | Self::Binary)
    }

    /// Whether an entity of type `media` may have this encoding: composite
    /// types (`multipart`, `message`) must not be encoded, only the
    /// entities inside them (§6.4), and `message/partial` and
    /// `message/external-body` must be `7bit` (RFC 2046 §5.2.2, §5.2.3).
    /// The `message/global` types may have any (RFC 6532 §3.7, RFC 6533).
    pub fn is_allowed_for(&self, media: &MediaType) -> bool {
        match media.essence() {
            "message/partial" | "message/external-body" => *self == Self::SevenBit,
            "message/global"
            | "message/global-headers"
            | "message/global-delivery-status"
            | "message/global-disposition-notification" => true,
            _ => self.is_identity() || !media.is_composite(),
        }
    }

    /// A decoder for the encoding. The data of an unknown encoding, like
    /// that of an identity encoding, passes unchanged.
    pub fn decoder(&self) -> Decoder {
        Decoder(match self {
            Self::QuotedPrintable => Inner::QuotedPrintable(quoted_printable::Decoder::new()),
            Self::Base64 => Inner::Base64(base64::Decoder::new()),
            _ => Inner::Identity,
        })
    }
}

impl fmt::Display for TransferEncoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Decodes the body of an entity piece by piece
/// ([`TransferEncoding::decoder`]).
#[derive(Clone, Debug)]
pub struct Decoder(Inner);

#[derive(Clone, Debug)]
enum Inner {
    Identity,
    QuotedPrintable(quoted_printable::Decoder),
    Base64(base64::Decoder),
}

impl Decoder {
    /// Decodes the next piece, appending the data to `out`. After an error
    /// the decoder must not be used again.
    pub fn decode(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), DecodeError> {
        match &mut self.0 {
            Inner::Identity => {
                out.extend_from_slice(input);
                Ok(())
            }
            Inner::QuotedPrintable(decoder) => decoder.decode(input, out),
            Inner::Base64(decoder) => decoder.decode(input, out),
        }
    }

    /// Ends the body, failing if the encoded text is cut short.
    pub fn finish(self) -> Result<(), DecodeError> {
        match self.0 {
            Inner::Identity => Ok(()),
            Inner::QuotedPrintable(decoder) => decoder.finish(),
            Inner::Base64(decoder) => decoder.finish(),
        }
    }
}

/// Why encoded data does not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// `quoted-printable`: an `=` that neither starts a hexadecimal pair
    /// nor ends a line.
    InvalidEscape,
    /// `quoted-printable`: a byte that must be encoded, or a CR or LF
    /// outside of a CRLF.
    InvalidByte,
    /// `quoted-printable`: more white space in a row than
    /// [`quoted_printable::MAX_WHITE_SPACE`] bytes.
    WhiteSpaceTooLong,
    /// `base64`: padding in the wrong place, data after the padding, or
    /// unused bits that are not zero.
    InvalidPadding,
    /// The encoded text ends inside an escape or a group.
    Truncated,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidEscape => "invalid quoted-printable escape",
            Self::InvalidByte => "byte not allowed in quoted-printable text",
            Self::WhiteSpaceTooLong => "too much white space in quoted-printable text",
            Self::InvalidPadding => "invalid base64 padding",
            Self::Truncated => "encoded text is cut short",
        })
    }
}

impl core::error::Error for DecodeError {}
