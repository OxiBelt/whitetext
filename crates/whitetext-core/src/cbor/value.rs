//! CBOR data items as values (RFC 8949 §2).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use super::number::{Integer, Simple, from_single};
use super::tag;

/// A CBOR data item (RFC 8949 §2).
///
/// How an item was encoded, such as with an indefinite length, is not
/// kept. Tags are not interpreted: a bignum or a date is a
/// [`Tag`](Self::Tag) with its content.
///
/// Values are equal (`==`) when they hold the same data: floating-point
/// numbers with the same bits, so that a NaN equals itself and `0.0`
/// differs from `-0.0`, and maps with the same entries in the same order.
/// [`is_equivalent`](Self::is_equivalent) compares as map keys do.
#[derive(Clone, Debug)]
pub enum Value {
    /// An integer from -2^64 to 2^64-1.
    Integer(Integer),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A text string.
    Text(String),
    /// An array.
    Array(Vec<Value>),
    /// A map.
    Map(Map),
    /// A tag number and its content; [`tag`](super::tag) has the numbers
    /// of RFC 8949.
    Tag(u64, Box<Value>),
    /// `false` or `true`.
    Bool(bool),
    /// `null`.
    Null,
    /// `undefined`.
    Undefined,
    /// Another simple value.
    Simple(Simple),
    /// A floating-point number.
    Float(f64),
}

impl Value {
    /// `content` with a tag number.
    pub fn tag(number: u64, content: impl Into<Self>) -> Self {
        Self::Tag(number, Box::new(content.into()))
    }

    /// The value if it is an integer; bignums are tags, which
    /// [`as_i128`](Self::as_i128) reads too.
    pub fn as_integer(&self) -> Option<Integer> {
        match self {
            Self::Integer(n) => Some(*n),
            _ => None,
        }
    }

    /// The value if it is an integer in the `i64` range.
    pub fn as_i64(&self) -> Option<i64> {
        self.as_integer().and_then(Integer::as_i64)
    }

    /// The value if it is an integer in the `u64` range.
    pub fn as_u64(&self) -> Option<u64> {
        self.as_integer().and_then(Integer::as_u64)
    }

    /// The value if it is an integer or a bignum (RFC 8949 §3.4.3) in the
    /// `i128` range.
    pub fn as_i128(&self) -> Option<i128> {
        match self.bignum()? {
            Bignum::Integer(n) => Some(n.into()),
            Bignum::Large(negative, bytes) if bytes.len() <= 16 => {
                let n = bytes.iter().fold(0, |n, &b| (n << 8) | u128::from(b));
                let n = i128::try_from(n).ok()?;
                Some(if negative { -1 - n } else { n })
            }
            Bignum::Large(..) => None,
        }
    }

    /// The value if it is a floating-point number.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float(n) => Some(*n),
            _ => None,
        }
    }

    /// The value if it is a boolean.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// The value if it is a byte string.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// The value if it is a text string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(t) => Some(t),
            _ => None,
        }
    }

    /// The value if it is an array.
    pub fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    /// The value if it is a map.
    pub fn as_map(&self) -> Option<&Map> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }

    /// The tag number and the content if the value is a tag.
    pub fn as_tag(&self) -> Option<(u64, &Self)> {
        match self {
            Self::Tag(number, content) => Some((*number, content)),
            _ => None,
        }
    }

    /// Whether the value is `null`.
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// The value as an integer of any size, if it is one.
    pub(super) fn bignum(&self) -> Option<Bignum<'_>> {
        let (negative, bytes) = match self {
            Self::Integer(n) => return Some(Bignum::Integer(*n)),
            Self::Tag(tag::BIGNUM, content) => (false, content.as_bytes()?),
            Self::Tag(tag::NEGATIVE_BIGNUM, content) => (true, content.as_bytes()?),
            _ => return None,
        };
        let zeros = bytes.iter().take_while(|&&b| b == 0).count();
        let bytes = &bytes[zeros..];
        Some(if bytes.len() <= 8 {
            let argument = bytes.iter().fold(0, |n, &b| (n << 8) | u64::from(b));
            Bignum::Integer(Integer::new(negative, argument))
        } else {
            Bignum::Large(negative, bytes)
        })
    }
}

/// An integer of any size in its preferred form (RFC 8949 §3.4.3).
pub(super) enum Bignum<'a> {
    Integer(Integer),
    /// Beyond 64 bits: whether it is negative, and the bytes of the
    /// argument without leading zeros.
    Large(bool, &'a [u8]),
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Integer(a), Self::Integer(b)) => a == b,
            (Self::Bytes(a), Self::Bytes(b)) => a == b,
            (Self::Text(a), Self::Text(b)) => a == b,
            (Self::Array(a), Self::Array(b)) => a == b,
            (Self::Map(a), Self::Map(b)) => a == b,
            (Self::Tag(m, a), Self::Tag(n, b)) => m == n && a == b,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Null, Self::Null) | (Self::Undefined, Self::Undefined) => true,
            (Self::Simple(a), Self::Simple(b)) => a == b,
            (Self::Float(a), Self::Float(b)) => a.to_bits() == b.to_bits(),
            _ => false,
        }
    }
}

impl Eq for Value {}

macro_rules! from {
    ($($t:ty => $variant:ident($v:ident) $e:expr;)*) => {$(
        impl From<$t> for Value {
            fn from($v: $t) -> Self {
                Self::$variant($e)
            }
        }
    )*};
}

from! {
    Integer => Integer(n) n;
    u8 => Integer(n) n.into();
    u16 => Integer(n) n.into();
    u32 => Integer(n) n.into();
    u64 => Integer(n) n.into();
    i8 => Integer(n) n.into();
    i16 => Integer(n) n.into();
    i32 => Integer(n) n.into();
    i64 => Integer(n) n.into();
    f32 => Float(n) from_single(n.to_bits());
    f64 => Float(n) n;
    bool => Bool(b) b;
    Simple => Simple(s) s;
    String => Text(t) t;
    &str => Text(t) t.into();
    Vec<u8> => Bytes(b) b;
    &[u8] => Bytes(b) b.into();
    Vec<Value> => Array(a) a;
    Map => Map(m) m;
}

/// An integer, or a bignum (RFC 8949 §3.4.3) beyond 64 bits.
impl From<i128> for Value {
    fn from(n: i128) -> Self {
        if let Ok(n) = Integer::try_from(n) {
            return Self::Integer(n);
        }
        let argument = if n < 0 { !n } else { n };
        large(n < 0, argument.unsigned_abs())
    }
}

/// An integer, or a bignum (RFC 8949 §3.4.3) beyond 64 bits.
impl From<u128> for Value {
    fn from(n: u128) -> Self {
        match u64::try_from(n) {
            Ok(n) => n.into(),
            Err(_) => large(false, n),
        }
    }
}

fn large(negative: bool, argument: u128) -> Value {
    let bytes = argument.to_be_bytes();
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    let number = if negative {
        tag::NEGATIVE_BIGNUM
    } else {
        tag::BIGNUM
    };
    Value::tag(number, &bytes[zeros..])
}

/// A CBOR map: pairs of a key and a value in the order they were encoded
/// or added, which has no meaning in CBOR (RFC 8949 §5.6).
///
/// Lookups go through the entries one by one. To read many keys of a large
/// map, iterate over it instead.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Map(Vec<(Value, Value)>);

impl Map {
    /// An empty map.
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// The number of entries.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the map has no entries.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The value of the text key `key`.
    pub fn get(&self, key: &str) -> Option<&Value> {
        let mut entries = self.0.iter();
        entries.find_map(|(k, v)| (k.as_str() == Some(key)).then_some(v))
    }

    /// The value of the integer key `key`.
    pub fn get_integer(&self, key: impl Into<Integer>) -> Option<&Value> {
        let key = Some(key.into());
        let mut entries = self.0.iter();
        entries.find_map(|(k, v)| (k.as_integer() == key).then_some(v))
    }

    /// The value of a key of any type, compared by
    /// [`Value::is_equivalent`].
    pub fn get_value(&self, key: &Value) -> Option<&Value> {
        let mut entries = self.0.iter();
        entries.find_map(|(k, v)| k.is_equivalent(key).then_some(v))
    }

    /// Sets the value of `key`, in place if the map has an
    /// [equivalent](Value::is_equivalent) key (returning the old value) or
    /// last otherwise. This looks at every entry; [`push`](Self::push) does
    /// not.
    pub fn insert(&mut self, key: impl Into<Value>, value: impl Into<Value>) -> Option<Value> {
        let (key, value) = (key.into(), value.into());
        for (k, v) in &mut self.0 {
            if k.is_equivalent(&key) {
                return Some(core::mem::replace(v, value));
            }
        }
        self.0.push((key, value));
        None
    }

    /// Adds an entry last without looking for its key. A map with
    /// duplicate keys is invalid ([`Value::validate`]).
    pub fn push(&mut self, key: impl Into<Value>, value: impl Into<Value>) {
        self.0.push((key.into(), value.into()));
    }

    /// The entries, in order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&Value, &Value)> {
        self.0.iter().map(|(k, v)| (k, v))
    }

    pub(super) fn from_entries(entries: Vec<(Value, Value)>) -> Self {
        Self(entries)
    }
}

impl IntoIterator for Map {
    type Item = (Value, Value);
    type IntoIter = alloc::vec::IntoIter<(Value, Value)>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// Adds the entries as [`Map::push`] does.
impl<K: Into<Value>, V: Into<Value>> FromIterator<(K, V)> for Map {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let entries = iter.into_iter().map(|(k, v)| (k.into(), v.into()));
        Self(entries.collect())
    }
}
