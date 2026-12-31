//! The members of `RateLimit-Partition` (§4).

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::{InvalidField, PolicyName, list_value, members, repeats};
use crate::sf::{BareItem, Key, Token};
use crate::{HeaderMap, HeaderName, HeaderValue, Method};

/// The dimension of the user on whose behalf a request is made (§11.7).
pub const USER_ID: &str = "user_id";

/// The dimension of the client application that makes a request (§11.7).
pub const CLIENT_ID: &str = "client_id";

/// The dimension of the request method (§11.7), see [`method_value`].
pub const METHOD: &str = "method";

/// What separates the values in a partition key, and so cannot be in one
/// (§4.2).
pub const SEPARATOR: u8 = 0x1f;

/// The value of the dimension [`METHOD`] for `method`: its uppercase form
/// (§11.7).
pub fn method_value(method: &Method) -> String {
    method.as_str().to_ascii_uppercase()
}

/// What a partition dimension says about the requests of a policy (§4.1).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Dimension {
    /// Requests that differ in it use different quotas.
    Varies,
    /// The policy is only for requests with this value.
    Fixed(String),
    /// A value that the draft gives no meaning, such as a Boolean false or
    /// a Byte Sequence. The partition key is opaque then.
    Unknown,
}

/// How a policy divides its quota among requests, a member of
/// `RateLimit-Partition` (§4.1).
///
/// ```
/// use whitetext_core::ratelimit::{METHOD, Partition, USER_ID};
///
/// let partition = Partition::new("api")?.varying(USER_ID)?.varying(METHOD)?;
/// assert_eq!(Partition::header_value(&[partition.clone()])?, "\"api\";method;user_id");
/// let key = partition.key(|dimension| match dimension {
///     USER_ID => Some("alice".into()),
///     METHOD => Some("GET".into()),
///     _ => None,
/// });
/// assert_eq!(key.as_deref(), Some(&b"GET\x1falice"[..]));
/// # Ok::<(), whitetext_core::ratelimit::InvalidField>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Partition {
    policy: PolicyName,
    /// In the order of the keys, which that of the partition key is.
    dimensions: BTreeMap<String, Dimension>,
}

impl Partition {
    /// The partitions of `policy`, without dimensions yet: all requests
    /// share one quota.
    pub fn new(policy: impl Into<String>) -> Result<Self, InvalidField> {
        Ok(Self::of(PolicyName::new(policy)?))
    }

    /// Like [`new`](Self::new), for a name that is known to be valid.
    pub fn of(policy: PolicyName) -> Self {
        Self {
            policy,
            dimensions: BTreeMap::new(),
        }
    }

    /// Requests that differ in `dimension` use different quotas. It should
    /// be in the registry of §11.7, such as [`USER_ID`].
    pub fn varying(self, dimension: &str) -> Result<Self, InvalidField> {
        self.with(dimension, Dimension::Varies)
    }

    /// The policy is only for requests whose `dimension` is `value`, which
    /// must be printable ASCII.
    pub fn fixed(self, dimension: &str, value: &str) -> Result<Self, InvalidField> {
        if !value.bytes().all(|b| (0x20..0x7f).contains(&b)) {
            return Err(InvalidField::Value);
        }
        self.with(dimension, Dimension::Fixed(value.into()))
    }

    fn with(mut self, name: &str, dimension: Dimension) -> Result<Self, InvalidField> {
        if Key::new(name).is_err() {
            return Err(InvalidField::DimensionName);
        }
        self.dimensions.insert(name.into(), dimension);
        Ok(self)
    }

    /// The name of the policy.
    pub fn policy(&self) -> &PolicyName {
        &self.policy
    }

    /// The dimensions, sorted by name.
    pub fn dimensions(&self) -> impl Iterator<Item = (&str, &Dimension)> {
        self.dimensions
            .iter()
            .map(|(name, dimension)| (name.as_str(), dimension))
    }

    /// Whether the policy is for a request with the values that `value`
    /// gives for the names of dimensions; `None` where it does not know
    /// one. Only a fixed dimension with another value rules a request out;
    /// that of [`METHOD`] is compared without regard to case.
    pub fn applies_to<'a>(&self, mut value: impl FnMut(&str) -> Option<Cow<'a, str>>) -> bool {
        self.dimensions.iter().all(|(name, dimension)| {
            let Dimension::Fixed(fixed) = dimension else {
                return true;
            };
            value(name).is_none_or(|value| {
                value == *fixed || (name == METHOD && value.eq_ignore_ascii_case(fixed))
            })
        })
    }

    /// The partition key (§4.2) of a request with the values that `value`
    /// gives for the names of the dimensions that vary. `None` if a value
    /// is unknown or contains the [`SEPARATOR`]: a client must then treat
    /// the keys of the policy as opaque (§4.1), and a server cannot send
    /// one.
    pub fn key<'a>(&self, mut value: impl FnMut(&str) -> Option<Cow<'a, str>>) -> Option<Vec<u8>> {
        let mut key = Vec::new();
        for (i, (name, dimension)) in self.dimensions.iter().enumerate() {
            let value = match dimension {
                Dimension::Varies => value(name)?,
                Dimension::Fixed(fixed) => Cow::Borrowed(fixed.as_str()),
                Dimension::Unknown => return None,
            };
            if value.as_bytes().contains(&SEPARATOR) {
                return None;
            }
            if i > 0 {
                key.push(SEPARATOR);
            }
            key.extend_from_slice(value.as_bytes());
        }
        Some(key)
    }

    /// The members of the `RateLimit-Partition` field of a response, in
    /// order; none if the field is malformed.
    pub fn from_headers(headers: &HeaderMap) -> Vec<Self> {
        members(headers, HeaderName::RATELIMIT_PARTITION, |policy, item| {
            let dimensions = item.params.iter();
            let dimensions = dimensions.map(|(key, value)| {
                let dimension = match value {
                    BareItem::Boolean(true) => Dimension::Varies,
                    BareItem::Token(value) => Dimension::Fixed(value.as_str().into()),
                    BareItem::String(value) | BareItem::DisplayString(value) => {
                        Dimension::Fixed(value.clone())
                    }
                    BareItem::Integer(value) => Dimension::Fixed(value.to_string()),
                    _ => Dimension::Unknown,
                };
                (key.as_str().into(), dimension)
            });
            Some(Self {
                policy,
                dimensions: dimensions.collect(),
            })
        })
    }

    /// The value of a `RateLimit-Partition` field with `partitions`, each
    /// for a policy of its own. A [`Dimension::Unknown`] cannot be sent.
    pub fn header_value(partitions: &[Self]) -> Result<HeaderValue, InvalidField> {
        if repeats(partitions.iter().map(Self::policy)) {
            return Err(InvalidField::RepeatedPolicy);
        }
        let mut items = Vec::with_capacity(partitions.len());
        for partition in partitions {
            let mut item = partition.policy.to_item();
            for (name, dimension) in &partition.dimensions {
                let value = match dimension {
                    Dimension::Varies => BareItem::Boolean(true),
                    Dimension::Fixed(value) => match Token::new(value.as_str()) {
                        Ok(token) => BareItem::Token(token),
                        Err(_) => BareItem::String(value.clone()),
                    },
                    Dimension::Unknown => return Err(InvalidField::Value),
                };
                let name = Key::new(name.as_str()).map_err(|_| InvalidField::DimensionName)?;
                item.params.insert(name, value);
            }
            items.push(item);
        }
        list_value(items.into_iter())
    }
}
