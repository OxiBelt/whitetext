//! Conversion between CBOR and JSON (RFC 8949 §6).

use alloc::string::String;
use core::fmt;

use super::number::Integer;
use super::tag;
use super::value::Value;
use crate::encoding::{BASE16, BASE64, BASE64URL_NOPAD, Encoding};
use crate::json;

/// Why a CBOR value has no JSON form ([`Value::to_json`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ToJsonError {
    /// A map has a key that is not a text string.
    KeyNotText,
    /// A map has the same text key twice.
    DuplicateKey,
}

impl fmt::Display for ToJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::KeyNotText => "a map key is not a text string",
            Self::DuplicateKey => "duplicate key in a map",
        })
    }
}

impl core::error::Error for ToJsonError {}

impl Value {
    /// Converts the value to JSON as RFC 8949 §6.1 advises. This loses what
    /// JSON has no types for:
    ///
    /// - byte strings become text in base64url without padding, or in the
    ///   encoding that a tag 21, 22 or 23 around them names;
    /// - bignums become text too: their bytes in base64url, after a `~` if
    ///   negative;
    /// - other tags are dropped, leaving their content;
    /// - NaN, the infinities, `undefined` and the other simple values
    ///   become `null`.
    ///
    /// Integers keep all their digits, though many JSON parsers read
    /// numbers beyond 2^53 inexactly; `1.0` becomes `1`. Keys of maps must
    /// be text strings without a tag: converting others can make keys
    /// collide.
    ///
    /// ```
    /// use whitetext_core::cbor::Value;
    ///
    /// // {"id": h'FBFF', "at": 1(1363896240), "ratio": NaN}
    /// let data = b"\xA3\x62id\x42\xFB\xFF\x62at\xC1\x1A\x51\x4B\x67\xB0\
    ///     \x65ratio\xF9\x7E\x00";
    /// let json = Value::decode(data)?.to_json()?;
    /// assert_eq!(json.to_json(), r#"{"id":"-_8","at":1363896240,"ratio":null}"#);
    /// # Ok::<(), Box<dyn core::error::Error>>(())
    /// ```
    pub fn to_json(&self) -> Result<json::Value, ToJsonError> {
        to_json(self, &BASE64URL_NOPAD)
    }

    /// Converts a JSON value to CBOR as RFC 8949 §6.2 advises.
    ///
    /// A number written without a fraction and an exponent becomes an
    /// integer if CBOR has it (-2^64 to 2^64-1), and every other number the
    /// nearest floating-point number: an integer beyond that range loses
    /// precision, and a number beyond the range of binary64, such as
    /// `1e400`, becomes an infinity.
    ///
    /// ```
    /// use whitetext_core::cbor::Value;
    /// use whitetext_core::json;
    ///
    /// let json = json::Value::parse(br#"{"a": [1, 1.0, -2.5e1]}"#)?;
    /// assert_eq!(Value::from_json(&json).to_string(), r#"{"a": [1, 1.0, -25.0]}"#);
    /// # Ok::<(), whitetext_core::json::ParseError>(())
    /// ```
    pub fn from_json(json: &json::Value) -> Self {
        match json {
            json::Value::Null => Self::Null,
            json::Value::Bool(b) => Self::Bool(*b),
            json::Value::Number(n) => from_number(n),
            json::Value::String(s) => s.as_str().into(),
            json::Value::Array(items) => Self::Array(items.iter().map(Self::from_json).collect()),
            json::Value::Object(members) => {
                let entries = members.iter().map(|(name, v)| (name, Self::from_json(v)));
                Self::Map(entries.collect())
            }
        }
    }
}

fn from_number(n: &json::Number) -> Value {
    // An integer in the range has at most 20 digits. JSON writes no leading
    // zeros, so a longer text is not worth parsing.
    let text = n.as_str();
    let integer = (text.len() <= 21)
        .then(|| text.parse::<i128>().ok())
        .flatten()
        .and_then(|n| Integer::try_from(n).ok());
    match integer {
        Some(n) => Value::Integer(n),
        None => Value::Float(n.as_f64()),
    }
}

/// Converts a value inside a tag that expects byte strings to be encoded
/// with `encoding`.
fn to_json(value: &Value, encoding: &Encoding) -> Result<json::Value, ToJsonError> {
    Ok(match value {
        Value::Integer(n) => json::Number::from(i128::from(*n)).into(),
        Value::Bytes(bytes) => encoding.encode(bytes).into(),
        Value::Text(text) => text.as_str().into(),
        Value::Array(items) => {
            let items = items.iter().map(|item| to_json(item, encoding));
            json::Value::Array(items.collect::<Result<_, _>>()?)
        }
        Value::Map(map) => {
            let mut object = json::Object::new();
            for (key, value) in map.iter() {
                let key = key.as_str().ok_or(ToJsonError::KeyNotText)?;
                if object.insert(key, to_json(value, encoding)?).is_some() {
                    return Err(ToJsonError::DuplicateKey);
                }
            }
            object.into()
        }
        Value::Tag(number, content) => match (*number, content.as_bytes()) {
            (tag::BIGNUM, Some(bytes)) => BASE64URL_NOPAD.encode(bytes).into(),
            (tag::NEGATIVE_BIGNUM, Some(bytes)) => {
                let mut text = String::from("~");
                BASE64URL_NOPAD.encode_to(bytes, &mut text);
                text.into()
            }
            (tag::EXPECTED_BASE64URL, _) => to_json(content, &BASE64URL_NOPAD)?,
            (tag::EXPECTED_BASE64, _) => to_json(content, &BASE64)?,
            (tag::EXPECTED_BASE16, _) => to_json(content, &BASE16)?,
            _ => to_json(content, encoding)?,
        },
        Value::Bool(b) => (*b).into(),
        Value::Float(n) => json::Number::from_f64(*n).map_or(json::Value::Null, Into::into),
        Value::Null | Value::Undefined | Value::Simple(_) => json::Value::Null,
    })
}
