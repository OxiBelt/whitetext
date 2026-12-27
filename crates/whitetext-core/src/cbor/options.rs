//! Decoding whole values.

use alloc::string::String;
use alloc::vec::Vec;

use super::decode::{DecodeError, DecodeErrorKind, Decoder};
use super::encode::KeyOrder;
use super::validate::Checks;
use super::{MAX_DEPTH, Value};

/// How [`Value::decode_with`] and [`Decoder::value`] decode.
///
/// ```
/// use whitetext_core::cbor::{DecodeOptions, KeyOrder, Value};
///
/// // {"a": 1, "a": 2}
/// let duplicate = b"\xA2\x61a\x01\x61a\x02";
/// assert!(Value::decode(duplicate).is_err());
/// let options = DecodeOptions::new().allow_duplicate_keys(true);
/// let value = Value::decode_with(duplicate, options)?;
/// assert_eq!(value.as_map().unwrap().len(), 2);
///
/// // 1, encoded in two bytes
/// let options = DecodeOptions::new().deterministic(KeyOrder::Bytewise);
/// assert!(Value::decode_with(b"\x18\x01", options).is_err());
/// # Ok::<(), whitetext_core::cbor::DecodeError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeOptions {
    max_depth: usize,
    allow_duplicate_keys: bool,
    check_tags: bool,
    deterministic: Option<KeyOrder>,
}

impl DecodeOptions {
    /// The options of [`Value::decode`]: only valid data decodes
    /// ([`Value::validate`]), in any serialization.
    pub const fn new() -> Self {
        Self {
            max_depth: MAX_DEPTH,
            allow_duplicate_keys: false,
            check_tags: true,
            deterministic: None,
        }
    }

    /// Limits the nesting of arrays, maps and tags to `depth` levels, at
    /// most [`MAX_DEPTH`].
    #[must_use]
    pub const fn max_depth(mut self, depth: usize) -> Self {
        self.max_depth = if depth < MAX_DEPTH { depth } else { MAX_DEPTH };
        self
    }

    /// Whether maps with duplicate keys decode, with all their entries
    /// (RFC 8949 §5.6). The application must look for them itself then:
    /// another receiver of the same data may use a different one of the
    /// entries.
    #[must_use]
    pub const fn allow_duplicate_keys(mut self, allow: bool) -> Self {
        self.allow_duplicate_keys = allow;
        self
    }

    /// Whether the content of the tags that [`Value::validate`] knows must
    /// be valid (the default). Otherwise tags hold anything, as unknown
    /// ones do.
    #[must_use]
    pub const fn check_tags(mut self, check: bool) -> Self {
        self.check_tags = check;
        self
    }

    /// Accepts only data in deterministic encoding with this order of keys
    /// (RFC 8949 §4.2): the data must be what
    /// [`Value::to_deterministic`] gives for the value.
    #[must_use]
    pub const fn deterministic(mut self, order: KeyOrder) -> Self {
        self.deterministic = Some(order);
        self
    }
}

impl Default for DecodeOptions {
    /// The same as [`DecodeOptions::new`].
    fn default() -> Self {
        Self::new()
    }
}

impl Value {
    /// Decodes one valid data item, with nothing after it.
    pub fn decode(input: &[u8]) -> Result<Self, DecodeError> {
        Self::decode_with(input, DecodeOptions::new())
    }

    /// Decodes one data item, with nothing after it, as `options` say.
    /// [`Decoder::value`] reads one that more data may follow.
    pub fn decode_with(input: &[u8], options: DecodeOptions) -> Result<Self, DecodeError> {
        let mut decoder = Decoder::new(input);
        let value = decoder.value(options)?;
        if !decoder.remaining().is_empty() {
            let offset = decoder.position();
            return Err(DecodeError::new(offset, DecodeErrorKind::TrailingData));
        }
        Ok(value)
    }
}

/// The number of items an array or map gets room for before they are read:
/// the length in the data may be a lie, and a lie in each of many nested
/// arrays must not add up.
const RESERVE: u64 = 64;

fn with_capacity<T>(len: Option<u64>) -> Vec<T> {
    let len = len.unwrap_or(0).min(RESERVE);
    Vec::with_capacity(usize::try_from(len).unwrap_or(0))
}

impl Decoder<'_> {
    /// Reads the next item with everything in it.
    ///
    /// Like the other methods this stops before the item when it fails.
    /// Whether the item is valid and deterministic is found out once it is
    /// read, so the offset of these errors is that of the whole item.
    pub fn value(&mut self, options: DecodeOptions) -> Result<Value, DecodeError> {
        let start = self.position();
        self.atomic(|d| {
            let error = |kind| DecodeError::new(start, kind);
            // Only positions that may have a "break" give `None`.
            let value = d
                .read_value(0, options.max_depth, false)?
                .ok_or_else(|| error(DecodeErrorKind::UnexpectedBreak))?;
            Checks {
                duplicate_keys: !options.allow_duplicate_keys,
                tags: options.check_tags,
            }
            .run(&value)
            .map_err(|e| error(DecodeErrorKind::Invalid(e)))?;
            if let Some(order) = options.deterministic
                && !d.since(start).eq(&value.deterministic(order))
            {
                return Err(error(DecodeErrorKind::NotDeterministic));
            }
            Ok(value)
        })
    }

    /// Reads the item inside `depth` others, or `None` for a "break", which
    /// only `breakable` positions may have.
    fn read_value(
        &mut self,
        depth: usize,
        max_depth: usize,
        breakable: bool,
    ) -> Result<Option<Value>, DecodeError> {
        let Some(head) = self.item_head(depth, max_depth, breakable)? else {
            return Ok(None);
        };
        let item = |d: &mut Self, breakable| d.read_value(depth + 1, max_depth, breakable);
        // Where a "break" is an error, `item_head` made it one.
        let missing = head.error(DecodeErrorKind::UnexpectedBreak);
        Ok(Some(match (head.major, head.argument) {
            (2, None) => {
                let mut bytes = Vec::new();
                while let Some(chunk) = self.chunk(&head)? {
                    bytes.extend_from_slice(chunk.bytes);
                }
                Value::Bytes(bytes)
            }
            (3, None) => {
                let mut text = String::new();
                while let Some(chunk) = self.chunk(&head)? {
                    text.push_str(chunk.text()?);
                }
                Value::Text(text)
            }
            (4, len) => {
                let mut items = with_capacity(len);
                match len {
                    Some(len) => {
                        for _ in 0..len {
                            items.push(item(self, false)?.ok_or(missing)?);
                        }
                    }
                    None => {
                        while let Some(value) = item(self, true)? {
                            items.push(value);
                        }
                    }
                }
                items.shrink_to_fit();
                Value::Array(items)
            }
            (5, len) => {
                let mut entries = with_capacity(len);
                let mut left = len;
                while left != Some(0) {
                    let Some(key) = item(self, len.is_none())? else {
                        break;
                    };
                    let value = item(self, false)?.ok_or(missing)?;
                    entries.push((key, value));
                    left = left.map(|n| n - 1);
                }
                entries.shrink_to_fit();
                Value::Map(super::Map::from_entries(entries))
            }
            (6, Some(number)) => Value::tag(number, item(self, false)?.ok_or(missing)?),
            _ => self.leaf(&head)?,
        }))
    }
}
