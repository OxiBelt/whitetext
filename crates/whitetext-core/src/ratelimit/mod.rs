//! The `RateLimit` fields (draft-ietf-httpapi-ratelimit-headers-12),
//! without I/O: what a server tells its clients about the quotas that it
//! enforces, so that they can pace their requests.
//!
//! - `RateLimit-Policy` lists the quota policies of the server
//!   ([`QuotaPolicy`], §2);
//! - `RateLimit` lists what is left of them ([`ServiceLimit`], §3);
//! - `RateLimit-Partition` names the attributes of a request that decide
//!   whose quota it uses ([`Partition`], §4).
//!
//! ```
//! use whitetext_core::ratelimit::{QuotaPolicy, ServiceLimit};
//! use whitetext_core::{HeaderMap, HeaderName, HeaderValue};
//!
//! let mut headers = HeaderMap::new();
//! let daily = QuotaPolicy::new("daily", 1000)?.with_window(86_400);
//! let left = ServiceLimit::new("daily", 999)?.with_window(86_000);
//! headers.append(HeaderName::RATELIMIT_POLICY, QuotaPolicy::header_value(&[daily])?);
//! headers.append(HeaderName::RATELIMIT, ServiceLimit::header_value(&[left])?);
//! assert_eq!(headers.get(HeaderName::RATELIMIT_POLICY).unwrap(), "\"daily\";q=1000;w=86400");
//! assert_eq!(headers.get(HeaderName::RATELIMIT).unwrap(), "\"daily\";a=999;w=86000");
//!
//! let limits = ServiceLimit::from_headers(&headers);
//! assert_eq!(limits[0].policy(), "DAILY");
//! assert_eq!((limits[0].available(), limits[0].window()), (999, Some(86_000)));
//! # Ok::<(), whitetext_core::ratelimit::InvalidField>(())
//! ```
//!
//! All three are response fields, and hints: a client must not take what is
//! available for a promise (§3.1.1), nor expect the fields in every
//! response (§7). They must not be sent in trailer sections, and must be
//! ignored there (§2, §3, §4): read them from a response's header section
//! only. On a response from a cache they should be ignored too (§8.4).
//!
//! What is malformed is ignored (§2.1, §7): the whole field if it is not a
//! List (RFC 9651), else the members that break the rules of their
//! parameters. Unknown parameters are ignored.
//!
//! [`Problem`] has the problem types with which a server explains a refused
//! request (§8).
//!
//! Two state machines use the fields, on the caller's clock: [`Limiter`]
//! counts the quota of a policy in a server, and [`QuotaTracker`] keeps the
//! limits that servers told a client, and says when the next request is
//! within them.

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};

use crate::sf::{BareItem, Item, List, ListEntry, MAX_INTEGER};
use crate::{HeaderMap, HeaderName, HeaderValue};

mod fields;
mod limiter;
mod partition;
mod problem;
mod tracker;

pub use fields::{QuotaPolicy, QuotaUnit, ServiceLimit};
pub use limiter::{DEFAULT_MAX_PARTITIONS, InvalidPolicy, Limiter, Usage};
pub use partition::{CLIENT_ID, Dimension, METHOD, Partition, SEPARATOR, USER_ID, method_value};
pub use problem::{Problem, VIOLATED_POLICIES};
pub use tracker::{Admission, DEFAULT_MAX_SCOPES, DEFAULT_MAX_WINDOW, Permit, QuotaTracker};

/// The largest quota, window and cost that the fields can carry, that of an
/// Integer (RFC 9651 §3.3.1).
pub const MAX_VALUE: u64 = MAX_INTEGER as u64;

/// The identifier of a quota policy (§2.1): printable ASCII, compared
/// without regard to case. It is read from a String or a Token, and written
/// as a String, the only type that the revisions of the draft before this
/// one allowed.
#[derive(Clone, Debug)]
pub struct PolicyName(String);

impl PolicyName {
    /// A name of printable ASCII characters and spaces.
    pub fn new(name: impl Into<String>) -> Result<Self, InvalidField> {
        let name = name.into();
        if name.bytes().all(|b| (0x20..0x7f).contains(&b)) {
            Ok(Self(name))
        } else {
            Err(InvalidField::PolicyName)
        }
    }

    /// The name as it was written.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn folded(&self) -> impl Iterator<Item = u8> {
        self.0.bytes().map(|b| b.to_ascii_lowercase())
    }

    /// The name in a member of a field, if it is a String or a Token.
    fn from_item(item: &Item) -> Option<Self> {
        match &item.bare_item {
            BareItem::String(name) => Some(Self(name.clone())),
            BareItem::Token(name) => Some(Self(name.as_str().into())),
            _ => None,
        }
    }

    fn to_item(&self) -> Item {
        Item::new(BareItem::String(self.0.clone()))
    }
}

impl PartialEq for PolicyName {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }
}

impl Eq for PolicyName {}

impl PartialEq<str> for PolicyName {
    fn eq(&self, other: &str) -> bool {
        self.0.eq_ignore_ascii_case(other)
    }
}

impl PartialEq<&str> for PolicyName {
    fn eq(&self, other: &&str) -> bool {
        *self == **other
    }
}

impl PartialOrd for PolicyName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PolicyName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.folded().cmp(other.folded())
    }
}

impl Hash for PolicyName {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.folded().for_each(|b| state.write_u8(b));
        state.write_u8(0xff);
    }
}

impl fmt::Display for PolicyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The members of the List field `name` that are Items which `read` takes;
/// none if the field is absent or not a List.
fn members<T>(
    headers: &HeaderMap,
    name: HeaderName,
    read: impl Fn(PolicyName, &Item) -> Option<T>,
) -> Vec<T> {
    let lines = headers.get_all(name).map(HeaderValue::as_bytes);
    let Ok(list) = List::parse_lines(lines) else {
        return Vec::new();
    };
    let items = list.iter().filter_map(ListEntry::as_item);
    items
        .filter_map(|item| read(PolicyName::from_item(item)?, item))
        .collect()
}

/// The value of a field with `items`.
fn list_value(items: impl Iterator<Item = Item>) -> Result<HeaderValue, InvalidField> {
    let list = List(items.map(ListEntry::Item).collect());
    if list.is_empty() {
        return Err(InvalidField::Empty);
    }
    list.to_header_value().map_err(|_| InvalidField::Value)
}

/// Whether two of `keys` are equal.
fn repeats<K: Ord>(keys: impl Iterator<Item = K>) -> bool {
    let mut keys: Vec<K> = keys.collect();
    keys.sort_unstable();
    keys.windows(2).any(|pair| pair[0] == pair[1])
}

/// Why something cannot be sent in the `RateLimit` fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidField {
    /// The name of a policy is not printable ASCII.
    PolicyName,
    /// Several members of a field are for the same policy (§2.1), or in
    /// `RateLimit` for the same policy and partition key.
    RepeatedPolicy,
    /// There is nothing to send: leave the field out.
    Empty,
    /// The name of a partition dimension is not a Structured Field key.
    DimensionName,
    /// A value cannot be written in the field, such as text that is not
    /// printable ASCII.
    Value,
}

impl fmt::Display for InvalidField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PolicyName => "quota policy name is not printable ASCII",
            Self::RepeatedPolicy => "quota policy repeated in one field",
            Self::Empty => "no quota policy to send",
            Self::DimensionName => "partition dimension is not a Structured Field key",
            Self::Value => "value cannot be sent in a RateLimit field",
        })
    }
}

impl core::error::Error for InvalidField {}

#[cfg(test)]
mod tests;
