//! JSON Pointer (RFC 6901): a string that names one value within a JSON
//! document, such as `/items/0/name`.
//!
//! ```
//! use whitetext_core::json::Value;
//! use whitetext_core::json_pointer::JsonPointer;
//!
//! let doc = Value::parse(br#"{"items": [{"a/b": 1}]}"#)?;
//! let pointer = JsonPointer::parse("/items/0/a~1b")?;
//! assert_eq!(pointer.resolve(&doc).and_then(Value::as_u64), Some(1));
//! assert_eq!(JsonPointer::from_tokens(["items", "0", "a/b"]), pointer);
//! assert_eq!(pointer.tokens().last().as_deref(), Some("a/b"));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! A pointer is a sequence of reference tokens, each written after a `/`.
//! In a token `~1` stands for `/` and `~0` for `~`. A token is the name of
//! a member where it meets an object and an index where it meets an array;
//! `-` in an array is the element after the last one, which does not
//! exist (§4). Whether a token fits is only known from the document, so
//! [`JsonPointer::parse`] checks the syntax and [`JsonPointer::resolve`]
//! the rest.
//!
//! RFC 6901 §4 leaves a pointer to a repeated member name undefined. An
//! [`Object`](crate::json::Object) has no repeated names: the JSON parser
//! refuses them, or keeps one as its options say.

use alloc::borrow::Cow;
use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use crate::json::Value;
use crate::uri::percent::{self, QUERY};

/// A JSON Pointer (RFC 6901 §3). It is written one way only, so pointers
/// are equal exactly when they have the same tokens.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct JsonPointer(String);

/// A string that is not a JSON Pointer: it is neither empty nor starts with
/// `/`, has a `~` without a `0` or `1` after it, or, as a URI fragment, is
/// not percent-encoded UTF-8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidJsonPointer;

impl fmt::Display for InvalidJsonPointer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid JSON Pointer")
    }
}

impl core::error::Error for InvalidJsonPointer {}

impl JsonPointer {
    /// The empty pointer, which names the whole document.
    pub const fn root() -> Self {
        Self(String::new())
    }

    /// Checks the syntax of a pointer (§3). `text` is the pointer itself: if
    /// it comes from a JSON string, the string's escapes are already
    /// resolved (§5).
    pub fn parse(text: &str) -> Result<Self, InvalidJsonPointer> {
        if valid(text) {
            Ok(Self(text.into()))
        } else {
            Err(InvalidJsonPointer)
        }
    }

    /// The pointer with these tokens, given without escapes.
    pub fn from_tokens<T: AsRef<str>>(tokens: impl IntoIterator<Item = T>) -> Self {
        let mut pointer = Self::root();
        for token in tokens {
            pointer.push(token.as_ref());
        }
        pointer
    }

    /// Reads a pointer from a URI fragment, without its `#` (§6). Only a
    /// media type that says so has pointers as fragments; `application/json`
    /// does not.
    pub fn from_fragment(fragment: &str) -> Result<Self, InvalidJsonPointer> {
        let bytes = fragment.as_bytes();
        if !percent::is_valid(bytes, |b| !QUERY.contains(b)) {
            return Err(InvalidJsonPointer);
        }
        let text = percent::decode(bytes).map_err(|_| InvalidJsonPointer)?;
        match String::from_utf8(text) {
            Ok(text) if valid(&text) => Ok(Self(text)),
            _ => Err(InvalidJsonPointer),
        }
    }

    /// The pointer as a URI fragment, without the `#` (§6).
    pub fn to_fragment(&self) -> String {
        percent::encode(self.0.as_bytes(), &QUERY)
    }

    /// The pointer's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is the empty pointer, which names the whole document.
    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// The reference tokens, without escapes.
    pub fn tokens(&self) -> impl DoubleEndedIterator<Item = Cow<'_, str>> {
        raw_tokens(&self.0).map(unescape)
    }

    /// Appends a token, given without escapes: the name of a member, an
    /// array index, or `-`.
    pub fn push(&mut self, token: &str) {
        self.0.push('/');
        for c in token.chars() {
            match c {
                '~' => self.0.push_str("~0"),
                '/' => self.0.push_str("~1"),
                c => self.0.push(c),
            }
        }
    }

    /// The pointer to the enclosing array or object, and the last token,
    /// without escapes; `None` for the empty pointer.
    pub fn split_last(&self) -> Option<(Self, Cow<'_, str>)> {
        let (parent, last) = self.0.rsplit_once('/')?;
        Some((Self(parent.into()), unescape(last)))
    }

    /// Whether `other` names a place inside the value that this pointer
    /// names, whatever the document: whether this is a proper prefix of
    /// `other`, token by token.
    pub fn is_proper_prefix_of(&self, other: &Self) -> bool {
        other
            .0
            .strip_prefix(self.0.as_str())
            .is_some_and(|rest| rest.starts_with('/'))
    }

    /// The value that the pointer names in `document` (§4), or `None` if
    /// there is none: a member or element is missing, a token is not an
    /// index where it meets an array, or it meets neither an array nor an
    /// object.
    pub fn resolve<'v>(&self, document: &'v Value) -> Option<&'v Value> {
        raw_tokens(&self.0).try_fold(document, |value, token| match value {
            Value::Object(object) => object.get(&unescape(token)),
            Value::Array(array) => array.get(array_index(token)?),
            _ => None,
        })
    }

    /// The value that the pointer names in `document`, to change it; see
    /// [`resolve`](Self::resolve).
    pub fn resolve_mut<'v>(&self, document: &'v mut Value) -> Option<&'v mut Value> {
        walk_mut(&self.0, document)
    }

    /// The value that the pointer without its last token names, to change
    /// it, and that token, without escapes; `None` for the empty pointer
    /// too.
    #[cfg(feature = "json-patch")]
    pub(crate) fn resolve_parent_mut<'v>(
        &self,
        document: &'v mut Value,
    ) -> Option<(&'v mut Value, Cow<'_, str>)> {
        let (parent, last) = self.0.rsplit_once('/')?;
        Some((walk_mut(parent, document)?, unescape(last)))
    }
}

impl fmt::Display for JsonPointer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for JsonPointer {
    type Err = InvalidJsonPointer;

    fn from_str(s: &str) -> Result<Self, InvalidJsonPointer> {
        Self::parse(s)
    }
}

impl From<JsonPointer> for Value {
    fn from(pointer: JsonPointer) -> Self {
        Self::String(pointer.0)
    }
}

/// `json-pointer = *( "/" reference-token )` (§3).
fn valid(text: &str) -> bool {
    (text.is_empty() || text.starts_with('/'))
        && text
            .split('~')
            .skip(1)
            .all(|rest| rest.starts_with(['0', '1']))
}

/// The tokens of a valid pointer, with their escapes.
fn raw_tokens(text: &str) -> impl DoubleEndedIterator<Item = &str> {
    let mut tokens = text.split('/');
    // The empty string before the first `/`, or the whole empty pointer.
    tokens.next();
    tokens
}

/// [`JsonPointer::resolve_mut`] for the text of a pointer.
fn walk_mut<'v>(text: &str, document: &'v mut Value) -> Option<&'v mut Value> {
    raw_tokens(text).try_fold(document, |value, token| match value {
        Value::Object(object) => object.get_mut(&unescape(token)),
        Value::Array(array) => array.get_mut(array_index(token)?),
        _ => None,
    })
}

/// Resolves the escapes of a token in one pass, so that `~01` becomes `~1`
/// and not `/` (§4).
fn unescape(token: &str) -> Cow<'_, str> {
    let mut parts = token.split('~');
    let first = parts.next().unwrap_or_default();
    if first.len() == token.len() {
        return Cow::Borrowed(token);
    }
    let mut out = String::with_capacity(token.len());
    out.push_str(first);
    for part in parts {
        // In a valid pointer, `0` or `1` follows each `~`.
        out.push(if part.starts_with('0') { '~' } else { '/' });
        out.push_str(part.get(1..).unwrap_or_default());
    }
    Cow::Owned(out)
}

/// `array-index` (§4): digits without a leading zero. An index beyond
/// `usize` is beyond any array, as is `-`.
pub(crate) fn array_index(token: &str) -> Option<usize> {
    let digits = token.bytes().all(|b| b.is_ascii_digit());
    if !digits || (token.len() > 1 && token.starts_with('0')) {
        return None;
    }
    token.parse().ok()
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec::Vec;

    use super::*;

    fn pointer(text: &str) -> JsonPointer {
        JsonPointer::parse(text).unwrap()
    }

    /// The document of RFC 6901 §5.
    fn example() -> Value {
        Value::parse(
            br#"{
                "foo": ["bar", "baz"],
                "": 0,
                "a/b": 1,
                "c%d": 2,
                "e^f": 3,
                "g|h": 4,
                "i\\j": 5,
                "k\"l": 6,
                " ": 7,
                "m~n": 8
            }"#,
        )
        .unwrap()
    }

    #[test]
    fn resolves_the_examples_of_the_rfc() {
        let doc = example();
        // The pointer, the fragment (§6) and the value.
        for (text, fragment, value) in [
            ("/foo", "/foo", r#"["bar","baz"]"#),
            ("/foo/0", "/foo/0", r#""bar""#),
            ("/", "/", "0"),
            ("/a~1b", "/a~1b", "1"),
            ("/c%d", "/c%25d", "2"),
            ("/e^f", "/e%5Ef", "3"),
            ("/g|h", "/g%7Ch", "4"),
            ("/i\\j", "/i%5Cj", "5"),
            ("/k\"l", "/k%22l", "6"),
            ("/ ", "/%20", "7"),
            ("/m~0n", "/m~0n", "8"),
        ] {
            let p = pointer(text);
            assert_eq!(p.resolve(&doc).unwrap().to_json(), value, "{text}");
            assert_eq!(p.to_fragment(), fragment);
            assert_eq!(JsonPointer::from_fragment(fragment), Ok(p.clone()));
            assert_eq!(p.to_string(), text);
            assert_eq!(JsonPointer::from_tokens(p.tokens()), p);
        }
        assert_eq!(pointer("").resolve(&doc), Some(&doc));
        assert_eq!(JsonPointer::from_fragment(""), Ok(JsonPointer::root()));
    }

    #[test]
    fn refuses_invalid_syntax() {
        for bad in ["a", "#/a", "/~", "/a~", "/~2", "/~~0", "~0", "/~/0", "/~é"] {
            assert_eq!(bad.parse::<JsonPointer>(), Err(InvalidJsonPointer), "{bad}");
        }
        for bad in [
            "a", "/%", "/%2", "/%zz", "/%FF", "/ ", "/é", "/^", "#/a", "/%7E",
        ] {
            let result = JsonPointer::from_fragment(bad);
            assert_eq!(result, Err(InvalidJsonPointer), "{bad}");
        }
        assert_eq!(
            JsonPointer::from_fragment("/%C3%A9%00?"),
            Ok(pointer("/é\0?"))
        );
    }

    #[test]
    fn escapes_tokens() {
        let mut p = JsonPointer::root();
        p.push("~1");
        assert_eq!(p.as_str(), "/~01");
        p.push("/~0é");
        p.push("");
        assert_eq!(p.as_str(), "/~01/~1~00é/");
        assert_eq!(p.tokens().collect::<Vec<_>>(), ["~1", "/~0é", ""]);
        assert_eq!(p.tokens().next_back().as_deref(), Some(""));
        let (parent, last) = p.split_last().unwrap();
        assert_eq!((parent.as_str(), &*last), ("/~01/~1~00é", ""));
        let (parent, last) = parent.split_last().unwrap();
        assert_eq!((parent.as_str(), &*last), ("/~01", "/~0é"));
        assert_eq!(
            parent.split_last().unwrap(),
            (JsonPointer::root(), "~1".into())
        );
        assert_eq!(JsonPointer::root().split_last(), None);
        assert!(JsonPointer::root().is_root() && !p.is_root());
        assert_eq!(JsonPointer::root().tokens().count(), 0);
        assert_eq!(Value::from(p).as_str(), Some("/~01/~1~00é/"));
    }

    #[test]
    fn indexes_arrays() {
        let mut doc = Value::parse(br#"{"a": [0, [1], {"0": 2, "01": 3, "-": 4}]}"#).unwrap();
        for (text, value) in [
            ("/a/0", "0"),
            ("/a/1/0", "1"),
            ("/a/2/0", "2"),
            ("/a/2/01", "3"),
            ("/a/2/-", "4"),
        ] {
            assert_eq!(pointer(text).resolve(&doc).unwrap().to_json(), value);
        }
        for missing in [
            "/a/3",
            "/a/-",
            "/a/-1",
            "/a/+1",
            "/a/00",
            "/a/01",
            "/a/1e0",
            "/a/",
            "/a/ 1",
            "/a/١",
            "/a/18446744073709551616",
            "/a/0/0",
            "/b",
            "/a/2/1",
        ] {
            let p = pointer(missing);
            assert_eq!(p.resolve(&doc), None, "{missing}");
            assert_eq!(p.resolve_mut(&mut doc), None, "{missing}");
        }
        *pointer("/a/1/0").resolve_mut(&mut doc).unwrap() = Value::Null;
        *pointer("/a/2/-").resolve_mut(&mut doc).unwrap() = Value::from("x");
        assert_eq!(doc.to_json(), r#"{"a":[0,[null],{"0":2,"01":3,"-":"x"}]}"#);
    }

    #[test]
    fn knows_prefixes() {
        for (a, b, expected) in [
            ("", "/a", true),
            ("/a", "/a/b", true),
            ("/a", "/a/", true),
            ("/a", "/a", false),
            ("/a", "/ab", false),
            ("/a/b", "/a", false),
            ("", "", false),
        ] {
            assert_eq!(pointer(a).is_proper_prefix_of(&pointer(b)), expected);
        }
    }
}
