//! The members of `RateLimit-Policy` (§2) and `RateLimit` (§3).

use alloc::string::String;
use alloc::vec::Vec;

use super::{InvalidField, MAX_VALUE, PolicyName, list_value, members, repeats};
use crate::sf::{BareItem, Item, Key, Parameters};
use crate::{HeaderMap, HeaderName, HeaderValue};

/// What a quota counts (§2.1.2).
///
/// A unit that is [`Other`](Self::Other) today may get a variant of its own:
/// compare such a unit by its name, [`as_str`](Self::as_str).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum QuotaUnit {
    /// `requests`: requests processed by the server. The default.
    #[default]
    Requests,
    /// `content-bytes`: bytes of content processed by the server.
    ContentBytes,
    /// `concurrent-requests`: requests processed at the same time.
    ConcurrentRequests,
    /// Another unit, which should be in the registry of §11.3.
    Other(String),
}

impl QuotaUnit {
    /// The value of the `qu` parameter.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Requests => "requests",
            Self::ContentBytes => "content-bytes",
            Self::ConcurrentRequests => "concurrent-requests",
            Self::Other(unit) => unit,
        }
    }

    /// The unit that a `qu` parameter names. The draft calls the first one
    /// `requests` in §2.1.2 and `request` in the registry of §11.3; both
    /// are read as [`Requests`](Self::Requests).
    pub fn from_name(name: &str) -> Self {
        match name {
            "requests" | "request" => Self::Requests,
            "content-bytes" => Self::ContentBytes,
            "concurrent-requests" => Self::ConcurrentRequests,
            other => Self::Other(other.into()),
        }
    }
}

/// A quota policy, a member of `RateLimit-Policy` (§2.1).
///
/// Numbers over [`MAX_VALUE`] are lowered to it, since the field cannot
/// carry them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaPolicy {
    name: PolicyName,
    quota: u64,
    unit: QuotaUnit,
    window: Option<u64>,
    partition_key: Option<Vec<u8>>,
}

impl QuotaPolicy {
    /// The policy `name`, which allocates `quota` requests.
    pub fn new(name: impl Into<String>, quota: u64) -> Result<Self, InvalidField> {
        Ok(Self {
            name: PolicyName::new(name)?,
            quota: quota.min(MAX_VALUE),
            unit: QuotaUnit::Requests,
            window: None,
            partition_key: None,
        })
    }

    /// Counts `unit` instead of requests.
    pub fn with_unit(mut self, unit: QuotaUnit) -> Self {
        self.unit = unit;
        self
    }

    /// Allocates the quota for each `seconds`; 0, which the field cannot
    /// carry (§2.1.3), counts as 1.
    pub fn with_window(mut self, seconds: u64) -> Self {
        self.window = Some(seconds.clamp(1, MAX_VALUE));
        self
    }

    /// Sends the partition key of the request (§2.1.4), which should tell
    /// nothing sensitive (§6).
    pub fn with_partition_key(mut self, key: impl Into<Vec<u8>>) -> Self {
        self.partition_key = Some(key.into());
        self
    }

    /// The name of the policy.
    pub fn name(&self) -> &PolicyName {
        &self.name
    }

    /// The allocated quota, in units of [`unit`](Self::unit).
    pub fn quota(&self) -> u64 {
        self.quota
    }

    /// What the quota counts.
    pub fn unit(&self) -> &QuotaUnit {
        &self.unit
    }

    /// The seconds that the quota is for, at least 1.
    pub fn window(&self) -> Option<u64> {
        self.window
    }

    /// The partition key of the request.
    pub fn partition_key(&self) -> Option<&[u8]> {
        self.partition_key.as_deref()
    }

    /// The policies in the `RateLimit-Policy` field of a response, in
    /// order. Malformed members are left out (§2.1), and so is everything
    /// if the field is malformed as a whole. Members that repeat a policy,
    /// which a server must not send, are all returned.
    pub fn from_headers(headers: &HeaderMap) -> Vec<Self> {
        members(headers, HeaderName::RATELIMIT_POLICY, |name, item| {
            let params = &item.params;
            let unit = match params.get("qu") {
                None => QuotaUnit::Requests,
                Some(unit) => QuotaUnit::from_name(unit.as_string()?),
            };
            let window = optional(params, "w", integer)?;
            if window == Some(0) {
                return None;
            }
            Some(Self {
                name,
                quota: integer(params.get("q")?)?,
                unit,
                window,
                partition_key: optional(params, "pk", bytes)?,
            })
        })
    }

    /// The value of a `RateLimit-Policy` field with `policies`. Each must
    /// have a name of its own (§2.1).
    pub fn header_value(policies: &[Self]) -> Result<HeaderValue, InvalidField> {
        if repeats(policies.iter().map(Self::name)) {
            return Err(InvalidField::RepeatedPolicy);
        }
        list_value(policies.iter().map(|policy| {
            let mut item = policy.name.to_item();
            set(&mut item, "q", number(policy.quota));
            if policy.unit != QuotaUnit::Requests {
                let unit = BareItem::String(policy.unit.as_str().into());
                set(&mut item, "qu", unit);
            }
            if let Some(window) = policy.window {
                set(&mut item, "w", number(window));
            }
            set_key(&mut item, policy.partition_key.as_ref());
            item
        }))
    }
}

/// What is left of a quota when the response was made, a member of
/// `RateLimit` (§3.1).
///
/// Numbers over [`MAX_VALUE`] are lowered to it, since the field cannot
/// carry them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceLimit {
    policy: PolicyName,
    available: u64,
    window: Option<u64>,
    partition_key: Option<Vec<u8>>,
    cost: Option<u64>,
}

impl ServiceLimit {
    /// `available` quota units are left under `policy`.
    pub fn new(policy: impl Into<String>, available: u64) -> Result<Self, InvalidField> {
        Ok(Self::of(PolicyName::new(policy)?, available))
    }

    /// Like [`new`](Self::new), for a name that is known to be valid.
    pub fn of(policy: PolicyName, available: u64) -> Self {
        Self {
            policy,
            available: available.min(MAX_VALUE),
            window: None,
            partition_key: None,
            cost: None,
        }
    }

    /// The client can use no more than what is available within `seconds`,
    /// the effective window (§3.1.2).
    pub fn with_window(mut self, seconds: u64) -> Self {
        self.window = Some(seconds.min(MAX_VALUE));
        self
    }

    /// Sends the partition key of the request (§3.1.3), which should tell
    /// nothing sensitive (§6).
    pub fn with_partition_key(mut self, key: impl Into<Vec<u8>>) -> Self {
        self.partition_key = Some(key.into());
        self
    }

    /// The request cost this many quota units (§3.1.4).
    pub fn with_cost(mut self, units: u64) -> Self {
        self.cost = Some(units.min(MAX_VALUE));
        self
    }

    /// The name of the policy.
    pub fn policy(&self) -> &PolicyName {
        &self.policy
    }

    /// The quota units that are left. They are no guarantee that further
    /// requests are served (§3.1.1).
    pub fn available(&self) -> u64 {
        self.available
    }

    /// The effective window in seconds, from when the response was made.
    /// The quota is not necessarily restored after it (§3.1.2).
    pub fn window(&self) -> Option<u64> {
        self.window
    }

    /// The partition key of the request.
    pub fn partition_key(&self) -> Option<&[u8]> {
        self.partition_key.as_deref()
    }

    /// What the request cost, in quota units.
    pub fn cost(&self) -> Option<u64> {
        self.cost
    }

    /// The limits in the `RateLimit` field of a response, in order.
    /// Malformed members are left out, and so is everything if the field is
    /// malformed as a whole (§7).
    pub fn from_headers(headers: &HeaderMap) -> Vec<Self> {
        members(headers, HeaderName::RATELIMIT, |policy, item| {
            let params = &item.params;
            Some(Self {
                policy,
                available: integer(params.get("a")?)?,
                window: optional(params, "w", integer)?,
                partition_key: optional(params, "pk", bytes)?,
                cost: optional(params, "c", integer)?,
            })
        })
    }

    /// The value of a `RateLimit` field with `limits`, each for a policy or
    /// a partition of its own.
    pub fn header_value(limits: &[Self]) -> Result<HeaderValue, InvalidField> {
        if repeats(limits.iter().map(|l| (l.policy(), l.partition_key()))) {
            return Err(InvalidField::RepeatedPolicy);
        }
        list_value(limits.iter().map(|limit| {
            let mut item = limit.policy.to_item();
            set(&mut item, "a", number(limit.available));
            if let Some(window) = limit.window {
                set(&mut item, "w", number(window));
            }
            set_key(&mut item, limit.partition_key.as_ref());
            if let Some(cost) = limit.cost {
                set(&mut item, "c", number(cost));
            }
            item
        }))
    }
}

/// A non-negative Integer.
fn integer(value: &BareItem) -> Option<u64> {
    u64::try_from(value.as_integer()?).ok()
}

/// A Byte Sequence.
fn bytes(value: &BareItem) -> Option<Vec<u8>> {
    value.as_byte_sequence().map(<[u8]>::to_vec)
}

/// The parameter `key` as `read` reads it: `Some(None)` if it is absent and
/// `None` if it is malformed.
fn optional<T>(
    params: &Parameters,
    key: &str,
    read: impl Fn(&BareItem) -> Option<T>,
) -> Option<Option<T>> {
    match params.get(key) {
        None => Some(None),
        Some(value) => read(value).map(Some),
    }
}

/// `value`, which is at most [`MAX_VALUE`].
fn number(value: u64) -> BareItem {
    BareItem::Integer(i64::try_from(value).unwrap_or(crate::sf::MAX_INTEGER))
}

fn set(item: &mut Item, key: &'static str, value: BareItem) {
    // The names of the parameters are valid keys.
    if let Ok(key) = Key::new(key) {
        item.params.insert(key, value);
    }
}

fn set_key(item: &mut Item, key: Option<&Vec<u8>>) {
    if let Some(key) = key {
        set(item, "pk", BareItem::ByteSequence(key.clone()));
    }
}
