//! JWK Sets (RFC 7517 §5).

use alloc::vec::Vec;
use core::fmt;

use whitetext_core::json::{Object, ParseError, Value};

use super::Jwk;

/// Why a JSON text is not a JWK Set.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetError {
    /// The text is not JSON.
    Json(ParseError),
    /// The value is not an object with an array `keys`.
    Shape,
    /// The set has more keys than the caller allows.
    TooManyKeys,
}

impl fmt::Display for SetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(error) => write!(f, "JWK Set: {error}"),
            Self::Shape => f.write_str("not a JWK Set"),
            Self::TooManyKeys => f.write_str("JWK Set with too many keys"),
        }
    }
}

impl core::error::Error for SetError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ParseError> for SetError {
    fn from(error: ParseError) -> Self {
        Self::Json(error)
    }
}

/// A set of public keys (RFC 7517 §5), in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JwkSet {
    keys: Vec<Jwk>,
}

impl JwkSet {
    /// The set of `keys`.
    pub fn new(keys: impl IntoIterator<Item = Jwk>) -> Self {
        Self {
            keys: keys.into_iter().collect(),
        }
    }

    /// The set of a JSON text with at most `max_keys` keys.
    ///
    /// Keys that this module cannot use, and those that are malformed or
    /// have a private part, are left out (§5): a set may have keys for other
    /// purposes. They count for `max_keys`.
    pub fn parse(text: &[u8], max_keys: usize) -> Result<Self, SetError> {
        let value = Value::parse(text)?;
        let keys = value
            .as_object()
            .and_then(|set| set.get("keys"))
            .and_then(Value::as_array)
            .ok_or(SetError::Shape)?;
        if keys.len() > max_keys {
            return Err(SetError::TooManyKeys);
        }
        Ok(Self::new(
            keys.iter().filter_map(|key| Jwk::from_value(key).ok()),
        ))
    }

    /// The keys, in order.
    pub fn keys(&self) -> &[Jwk] {
        &self.keys
    }

    /// The set as a JSON value.
    pub fn to_value(&self) -> Value {
        let keys: Vec<Value> = self.keys.iter().map(Jwk::to_value).collect();
        Object::from_iter([("keys", keys)]).into()
    }
}

impl FromIterator<Jwk> for JwkSet {
    fn from_iter<I: IntoIterator<Item = Jwk>>(keys: I) -> Self {
        Self::new(keys)
    }
}
