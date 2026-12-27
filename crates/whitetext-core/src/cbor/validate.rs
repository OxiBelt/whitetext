//! Validity of values and equivalence of map keys (RFC 8949 §5.3, §5.6).

use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use super::decode::Decoder;
use super::encode;
use super::value::Value;
use super::{Map, tag};
use crate::encoding::{BASE64, BASE64URL_NOPAD};
use crate::uri::Reference;

/// Why a CBOR value is not valid (RFC 8949 §5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidValue {
    /// A map has two [equivalent](Value::is_equivalent) keys (§5.3.1).
    DuplicateKey,
    /// The content of a tag with this number is not of the type, or not
    /// one of the values, that the tag number allows (§5.3.2).
    InvalidTag(u64),
}

impl fmt::Display for InvalidValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateKey => f.write_str("duplicate key in a map"),
            Self::InvalidTag(number) => write!(f, "invalid content of tag {number}"),
        }
    }
}

impl core::error::Error for InvalidValue {}

impl Value {
    /// Checks that the value is valid CBOR (RFC 8949 §5.3), as
    /// [`Value::decode`] does for what it reads.
    ///
    /// Keys of a map must not be [equivalent](Self::is_equivalent). The
    /// content of these tags is checked, and other tags may hold
    /// anything:
    ///
    /// | Tag | Content |
    /// |---|---|
    /// | 0 | A `date-time` of RFC 3339 with uppercase `T` and `Z` (RFC 4287 §3.3) |
    /// | 1 | An integer or a floating-point number |
    /// | 2, 3 | A byte string |
    /// | 4, 5 | An array of an integer and an integer or bignum |
    /// | 24 | A byte string with one well-formed CBOR item, nested at most [`MAX_DEPTH`](super::MAX_DEPTH) levels |
    /// | 32 | A URI reference (RFC 3986) |
    /// | 33 | base64url without padding (RFC 4648) |
    /// | 34 | base64 with padding (RFC 4648) |
    /// | 35, 36 | A text string; regular expressions and MIME messages are not parsed |
    /// | 65535, 2^32-1, 2^64-1 | None: these never occur in data (§3.4) |
    pub fn validate(&self) -> Result<(), InvalidValue> {
        Checks {
            duplicate_keys: true,
            tags: true,
        }
        .run(self)
    }

    /// Whether both values would be the same key of a map (RFC 8949
    /// §5.6.1).
    ///
    /// Numbers of one type are equivalent when they are equal, which makes
    /// `0.0` and `-0.0` equivalent, but an integer and a floating-point
    /// number never are; a NaN is equivalent to one with the same bits, so
    /// the sign matters (verified erratum 8589); maps are equivalent when
    /// they have equivalent entries in any order.
    /// A bignum is an integer (§3.4.3): it is equivalent to the integer, or
    /// to the bignum with leading zeros, of the same value.
    pub fn is_equivalent(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Integer(a), Self::Integer(b)) => a == b,
            (Self::Text(a), Self::Text(b)) => a == b,
            (Self::Bytes(a), Self::Bytes(b)) => a == b,
            _ => key_form(self) == key_form(other),
        }
    }
}

/// An encoding that two values share if and only if they are equivalent.
fn key_form(value: &Value) -> Vec<u8> {
    let checks = Checks {
        duplicate_keys: false,
        tags: false,
    };
    let mut form = Vec::new();
    // Without checks there are no errors.
    let _ = checks.check(value, &mut form, true);
    form
}

/// Which validity rules to apply.
#[derive(Clone, Copy)]
pub(super) struct Checks {
    pub(super) duplicate_keys: bool,
    pub(super) tags: bool,
}

impl Checks {
    pub(super) fn run(self, value: &Value) -> Result<(), InvalidValue> {
        if self.duplicate_keys || self.tags {
            self.check(value, &mut Vec::new(), false)?;
        }
        Ok(())
    }

    /// Checks `value` and, if `want_form`, appends its key form to `out`.
    ///
    /// The key form is built from the inside out along with the checks, so
    /// a key nested in keys is encoded once, not once for each map around
    /// it: the work is at most the size of the value for each level of
    /// nesting, plus the sorting.
    fn check(self, value: &Value, out: &mut Vec<u8>, want_form: bool) -> Result<(), InvalidValue> {
        if let Value::Tag(number, content) = value
            && self.tags
            && !is_valid_content(*number, content)
        {
            return Err(InvalidValue::InvalidTag(*number));
        }
        match value {
            Value::Array(items) => {
                if want_form {
                    encode::head(out, 4, items.len() as u64);
                }
                for item in items {
                    self.check(item, out, want_form)?;
                }
                Ok(())
            }
            Value::Map(map) => self.check_map(map, out, want_form),
            Value::Tag(number, content) => {
                if let Some(bignum) = value.bignum() {
                    if want_form {
                        encode::bignum(out, &bignum);
                    }
                    return Ok(());
                }
                if want_form {
                    encode::head(out, 6, *number);
                }
                self.check(content, out, want_form)
            }
            _ if !want_form => Ok(()),
            // Equal to 0.0.
            Value::Float(-0.0) => {
                encode::float(out, 0.0);
                Ok(())
            }
            scalar => {
                encode::value(out, scalar);
                Ok(())
            }
        }
    }

    fn check_map(self, map: &Map, out: &mut Vec<u8>, want_form: bool) -> Result<(), InvalidValue> {
        let start = out.len();
        let mut entries = Vec::with_capacity(map.len());
        for (key, value) in map.iter() {
            let at = out.len();
            self.check(key, out, true)?;
            let key = at..out.len();
            self.check(value, out, want_form)?;
            entries.push(Entry {
                key,
                end: out.len(),
            });
        }
        entries.sort_unstable_by(|a, b| out[a.key.clone()].cmp(&out[b.key.clone()]));
        if self.duplicate_keys
            && entries
                .windows(2)
                .any(|e| out[e[0].key.clone()] == out[e[1].key.clone()])
        {
            return Err(InvalidValue::DuplicateKey);
        }
        if want_form {
            let mut form = Vec::with_capacity(out.len() - start + 9);
            encode::head(&mut form, 5, map.len() as u64);
            for entry in &entries {
                form.extend_from_slice(&out[entry.key.start..entry.end]);
            }
            out.truncate(start);
            out.extend_from_slice(&form);
        } else {
            out.truncate(start);
        }
        Ok(())
    }
}

/// Where an entry of a map is in a buffer: its key and, after it, its value
/// up to `end`.
pub(super) struct Entry {
    pub(super) key: Range<usize>,
    pub(super) end: usize,
}

/// Whether a tag number allows `content`; the content's own validity is
/// not checked.
fn is_valid_content(number: u64, content: &Value) -> bool {
    match number {
        tag::DATE_TIME => content.as_str().is_some_and(is_date_time),
        tag::EPOCH_TIME => matches!(content, Value::Integer(_) | Value::Float(_)),
        tag::BIGNUM | tag::NEGATIVE_BIGNUM => content.as_bytes().is_some(),
        tag::DECIMAL_FRACTION | tag::BIGFLOAT => match content.as_array() {
            Some([exponent, mantissa]) => {
                exponent.as_integer().is_some() && mantissa.bignum().is_some()
            }
            _ => false,
        },
        tag::ENCODED_CBOR => content.as_bytes().is_some_and(|bytes| {
            let mut decoder = Decoder::new(bytes);
            decoder.skip().is_ok() && decoder.remaining().is_empty()
        }),
        tag::URI => content
            .as_str()
            .is_some_and(|text| Reference::parse(text.as_bytes()).is_ok()),
        tag::BASE64URL => content
            .as_str()
            .is_some_and(|text| BASE64URL_NOPAD.decode(text.as_bytes()).is_ok()),
        tag::BASE64 => content
            .as_str()
            .is_some_and(|text| BASE64.decode(text.as_bytes()).is_ok()),
        tag::REGEXP | tag::MIME => content.as_str().is_some(),
        0xFFFF | 0xFFFF_FFFF | u64::MAX => false,
        _ => true,
    }
}

/// RFC 3339 as RFC 4287 §3.3 refines it.
fn is_date_time(text: &str) -> bool {
    crate::date::rfc3339(text).is_some() && !text.contains(['t', 'z'])
}
