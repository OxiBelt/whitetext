//! Where the data of a part goes: `Content-Range`, `Content-Length` and
//! `Content-Offset` as part fields (§2.1 to §2.3).

use core::fmt;
use core::ops::Range;

use crate::field::{Cursor, trim_ows};
use crate::range::ContentRange;
use crate::sf::{BareItem, Item, Key, MAX_INTEGER};
use crate::{HeaderMap, HeaderName, HeaderValue, StatusCode};

/// The only range unit in use (§2.7).
const BYTES: &str = "bytes";

/// The `Content-Offset` field (§2.3): where a write starts whose end is not
/// known yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContentOffset {
    /// How many bytes of the document come before the data.
    pub offset: u64,
    /// The intended length of the whole document (`complete-length`), if
    /// known.
    pub complete: Option<u64>,
}

/// Why a `Content-Offset` value cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidContentOffset {
    /// It is not an Item with a non-negative Integer, a parameter has the
    /// wrong type, or the offset is after `complete-length`.
    Syntax,
    /// The `unit` is not `bytes`.
    Unit,
}

impl fmt::Display for InvalidContentOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax => "invalid Content-Offset value",
            Self::Unit => "unknown range unit in Content-Offset",
        })
    }
}

impl core::error::Error for InvalidContentOffset {}

impl ContentOffset {
    /// Parses a field value: a Structured Field Item (RFC 9651) with an
    /// Integer, and the parameters `unit`, a Token, and `complete-length`,
    /// an Integer. Others are ignored.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidContentOffset> {
        let non_negative = |item: &BareItem| item.as_integer().and_then(|n| u64::try_from(n).ok());
        let item = Item::parse(value).map_err(|_| InvalidContentOffset::Syntax)?;
        if let Some(unit) = item.params.get("unit") {
            let unit = unit.as_token().ok_or(InvalidContentOffset::Syntax)?;
            // Range units compare without regard to case (RFC 9110 §14.1).
            if !unit.as_str().eq_ignore_ascii_case(BYTES) {
                return Err(InvalidContentOffset::Unit);
            }
        }
        let offset = non_negative(&item.bare_item).ok_or(InvalidContentOffset::Syntax)?;
        let complete = match item.params.get("complete-length") {
            Some(complete) => Some(non_negative(complete).ok_or(InvalidContentOffset::Syntax)?),
            None => None,
        };
        if complete.is_some_and(|complete| offset > complete) {
            return Err(InvalidContentOffset::Syntax);
        }
        Ok(Self { offset, complete })
    }

    /// The field value; `None` if a number is above [`MAX_INTEGER`] (about
    /// 999 TB), which the field cannot carry.
    pub fn to_header_value(&self) -> Option<HeaderValue> {
        let integer = |n: u64| i64::try_from(n).ok().filter(|n| *n <= MAX_INTEGER);
        let mut item = Item::new(integer(self.offset)?);
        if let Some(complete) = self.complete {
            item = item.with_param(Key::new("complete-length").ok()?, integer(complete)?);
        }
        HeaderValue::from_vec(item.serialize().ok()?.into_bytes()).ok()
    }
}

/// Where the data of a part goes, from its header fields (§2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    /// `Content-Range: bytes first-last/complete`: exactly these positions.
    Range {
        /// The positions, never empty.
        range: Range<u64>,
        /// The intended length of the whole document, if known.
        complete: Option<u64>,
    },
    /// `Content-Offset`: from this position on.
    Offset {
        /// Where the data starts, and the length of the document.
        start: ContentOffset,
        /// The length of the data, from `Content-Length`, if known.
        length: Option<u64>,
    },
    /// `Content-Range: bytes */length`: no data, but the length of the
    /// document, which ends an upload, or cuts off or extends the document.
    Length(u64),
}

/// Why the header fields of a part do not say where its data goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetError {
    /// There is neither `Content-Range` nor `Content-Offset`.
    Missing,
    /// The range unit is not `bytes`.
    Unit,
    /// A field is invalid or repeated, both `Content-Range` and
    /// `Content-Offset` are there, or the data would end after the
    /// `complete-length` of its own part.
    Invalid,
    /// `Content-Length` is not the length of the range (§2.2).
    LengthMismatch,
}

impl TargetError {
    /// The status code that answers the patch: 422 (Unprocessable Content)
    /// where the patch may use something that this implementation does not
    /// know (§2), otherwise 400 (Bad Request).
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Missing | Self::Unit => StatusCode::UNPROCESSABLE_CONTENT,
            Self::Invalid | Self::LengthMismatch => StatusCode::BAD_REQUEST,
        }
    }
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "a part has no Content-Range or Content-Offset",
            Self::Unit => "unknown range unit in a part",
            Self::Invalid => "invalid range in a part",
            Self::LengthMismatch => "the Content-Length of a part is not that of its range",
        })
    }
}

impl core::error::Error for TargetError {}

/// The value of the field `name`, which must not be repeated.
fn single(headers: &HeaderMap, name: HeaderName) -> Result<Option<&[u8]>, TargetError> {
    let mut lines = headers.get_all(name);
    match (lines.next(), lines.next()) {
        (value, None) => Ok(value.map(HeaderValue::as_bytes)),
        _ => Err(TargetError::Invalid),
    }
}

fn content_length(headers: &HeaderMap) -> Result<Option<u64>, TargetError> {
    let Some(value) = single(headers, HeaderName::CONTENT_LENGTH)? else {
        return Ok(None);
    };
    let digits = trim_ows(value);
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err(TargetError::Invalid);
    }
    let length = digits.iter().try_fold(0u64, |n, digit| {
        n.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
    });
    length.map(Some).ok_or(TargetError::Invalid)
}

/// Whether a `Content-Range` value has another unit than `bytes`.
fn has_other_unit(value: &[u8]) -> bool {
    Cursor::new(trim_ows(value))
        .token()
        .is_some_and(|unit| !unit.eq_ignore_ascii_case(BYTES))
}

impl Target {
    /// The target that the header fields of a part give (§2). Those that
    /// say it more than once are refused, since recipients could disagree
    /// on which one counts.
    pub fn from_headers(headers: &HeaderMap) -> Result<Self, TargetError> {
        let range = single(headers, HeaderName::CONTENT_RANGE)?;
        let offset = single(headers, HeaderName::CONTENT_OFFSET)?;
        let length = content_length(headers)?;
        let target = match (range, offset) {
            (None, None) => return Err(TargetError::Missing),
            (Some(_), Some(_)) => return Err(TargetError::Invalid),
            (Some(value), None) if has_other_unit(value) => return Err(TargetError::Unit),
            (Some(value), None) => {
                match ContentRange::parse(value).map_err(|_| TargetError::Invalid)? {
                    ContentRange::Bytes { range, complete } => Self::Range { range, complete },
                    ContentRange::Unsatisfied { complete } => Self::Length(complete),
                }
            }
            (None, Some(value)) => {
                let start = ContentOffset::parse(value).map_err(|error| match error {
                    InvalidContentOffset::Syntax => TargetError::Invalid,
                    InvalidContentOffset::Unit => TargetError::Unit,
                })?;
                let end = start.offset.checked_add(length.unwrap_or(0));
                let end = end.ok_or(TargetError::Invalid)?;
                if start.complete.is_some_and(|complete| end > complete) {
                    return Err(TargetError::Invalid);
                }
                Self::Offset { start, length }
            }
        };
        if length.is_some() && length != target.length() {
            return Err(TargetError::LengthMismatch);
        }
        Ok(target)
    }

    /// Puts the target into the header fields of a part: `Content-Range` or
    /// `Content-Offset`, and `Content-Length` if the length of the data is
    /// known. Fields of these names that were there are replaced. Fails with
    /// [`TargetError::Invalid`] for a target that no field can carry, and
    /// then changes nothing.
    pub fn write_headers(&self, headers: &mut HeaderMap) -> Result<(), TargetError> {
        let (name, value) = match self {
            Self::Range { range, complete } => {
                let range = ContentRange::bytes(range.clone(), *complete);
                let range = range.ok_or(TargetError::Invalid)?;
                (HeaderName::CONTENT_RANGE, range.to_header_value())
            }
            Self::Offset { start, length } => {
                let end = start.offset.checked_add(length.unwrap_or(0));
                let end = end.ok_or(TargetError::Invalid)?;
                if start.complete.is_some_and(|complete| end > complete) {
                    return Err(TargetError::Invalid);
                }
                let value = start.to_header_value().ok_or(TargetError::Invalid)?;
                (HeaderName::CONTENT_OFFSET, value)
            }
            Self::Length(complete) => {
                let range = ContentRange::Unsatisfied {
                    complete: *complete,
                };
                (HeaderName::CONTENT_RANGE, range.to_header_value())
            }
        };
        headers.remove(HeaderName::CONTENT_RANGE);
        headers.remove(HeaderName::CONTENT_OFFSET);
        headers.remove(HeaderName::CONTENT_LENGTH);
        headers.append(name, value);
        // Without data, the draft's examples have no length either.
        if let Some(length) = self.length().filter(|_| !matches!(self, Self::Length(_))) {
            headers.append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(length));
        }
        Ok(())
    }

    /// The length of the data, if known: 0 for [`Target::Length`].
    pub fn length(&self) -> Option<u64> {
        match self {
            Self::Range { range, .. } => Some(range.end.saturating_sub(range.start)),
            Self::Offset { length, .. } => *length,
            Self::Length(_) => Some(0),
        }
    }

    /// The intended length of the whole document, if the part says it.
    pub fn complete(&self) -> Option<u64> {
        match self {
            Self::Range { complete, .. } => *complete,
            Self::Offset { start, .. } => start.complete,
            Self::Length(complete) => Some(*complete),
        }
    }

    /// The most data that the part can have: its length, or up to the
    /// `complete-length`; `None` without a limit.
    pub(super) fn max_length(&self) -> Option<u64> {
        self.length().or(match self {
            Self::Offset { start, .. } => start
                .complete
                .map(|complete| complete.saturating_sub(start.offset)),
            _ => None,
        })
    }
}
