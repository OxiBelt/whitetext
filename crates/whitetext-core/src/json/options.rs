//! How strictly to parse JSON.

use super::MAX_DEPTH;

/// How [`Value::parse_with`](super::Value::parse_with) treats texts that
/// RFC 8259 allows but whose meaning it leaves open.
///
/// ```
/// use whitetext_core::json::{ParseOptions, Value};
///
/// let text = br#"{"a": 1, "a": 2}"#;
/// assert!(Value::parse(text).is_err());
/// let v = Value::parse_with(text, ParseOptions::rfc8259())?;
/// assert_eq!(v.to_json(), r#"{"a":2}"#);
/// # Ok::<(), whitetext_core::json::ParseError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseOptions {
    pub(super) max_depth: usize,
    pub(super) noncharacters: bool,
    pub(super) replace_surrogates: bool,
    pub(super) duplicate_names: DuplicateNames,
}

/// What to do with an object that has several members of one name, which
/// RFC 8259 §4 says makes the behavior of receivers unpredictable.
///
/// Dropping members is unsafe where another receiver of the same text
/// decides something on it, such as a gateway that checks a request before
/// it passes it on: the two may keep different members.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum DuplicateNames {
    /// Refuse the text (RFC 7493 §2.3).
    #[default]
    Reject,
    /// Keep the first member of a name.
    KeepFirst,
    /// Keep the value of the last member, in the place of the first, as
    /// JavaScript does.
    KeepLast,
}

impl ParseOptions {
    /// The I-JSON rules (RFC 7493 §2.1, §2.3), which
    /// [`Value::parse`](super::Value::parse) applies.
    pub const fn new() -> Self {
        Self {
            max_depth: MAX_DEPTH,
            noncharacters: false,
            replace_surrogates: false,
            duplicate_names: DuplicateNames::Reject,
        }
    }

    /// Accepts every text of the JSON grammar (RFC 8259 §9) up to the
    /// nesting limit: noncharacters stand for themselves, unpaired
    /// surrogates become U+FFFD, and the last member of a name counts.
    pub const fn rfc8259() -> Self {
        Self {
            max_depth: MAX_DEPTH,
            noncharacters: true,
            replace_surrogates: true,
            duplicate_names: DuplicateNames::KeepLast,
        }
    }

    /// Limits the nesting of arrays and objects to `depth` levels, at most
    /// [`MAX_DEPTH`].
    #[must_use]
    pub const fn max_depth(mut self, depth: usize) -> Self {
        self.max_depth = if depth < MAX_DEPTH { depth } else { MAX_DEPTH };
        self
    }

    /// Whether strings and names may contain Unicode noncharacters.
    #[must_use]
    pub const fn allow_noncharacters(mut self, allow: bool) -> Self {
        self.noncharacters = allow;
        self
    }

    /// Whether an escaped surrogate that is not part of a pair (RFC 8259
    /// §8.2) becomes U+FFFD, the replacement character, rather than an
    /// error. Different strings, also member names, can become equal that
    /// way.
    #[must_use]
    pub const fn replace_unpaired_surrogates(mut self, replace: bool) -> Self {
        self.replace_surrogates = replace;
        self
    }

    /// What to do with several members of one name.
    #[must_use]
    pub const fn duplicate_names(mut self, duplicates: DuplicateNames) -> Self {
        self.duplicate_names = duplicates;
        self
    }
}

impl Default for ParseOptions {
    /// The same as [`ParseOptions::new`].
    fn default() -> Self {
        Self::new()
    }
}
