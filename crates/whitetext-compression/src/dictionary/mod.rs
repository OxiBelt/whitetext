//! Compression Dictionary Transport (RFC 9842): the fields that negotiate a
//! dictionary, and the `dcz` content coding.
//!
//! A server names the requests for which a response can be a dictionary
//! with [`UseAsDictionary`]. When a client sends such a request, it adds the
//! hash of the dictionary with [`offer`], and the server may answer with
//! content that was compressed with it. A [`Decoder`](crate::Decoder) made
//! by [`Decoder::with_dictionary`](crate::Decoder::with_dictionary) decodes
//! that. [`Store`] keeps the dictionaries of a client and chooses the one for
//! a request.
//!
//! Of the two codings of the RFC, this crate decodes `dcz`
//! (Dictionary-Compressed Zstandard) and encodes neither: the compression
//! library behind it, `titanium-press`, has no encoder with a dictionary,
//! and no Shared Brotli for `dcb`. A server can still answer with content
//! that another tool compressed before (`zstd -D` or `--patch-from`), after
//! the header that [`dcz_header`] makes: [`Offer::from_headers`] tells
//! which dictionary the client has, and [`encoded_with`] sets the fields.
//!
//! # Security
//!
//! Dictionaries are only for secure contexts (§8). They are as sensitive as
//! the responses that they are used for (§9), and as good for tracking as
//! cookies (§10): a client keeps and clears them like its cookies. A server
//! asks [`is_readable`] before it uses one for a cross-origin request.

mod dcz;
mod pattern;
mod store;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use titanium_press::checksum::Sha256;
use whitetext_core::field::{InvalidField, Weight};
use whitetext_core::negotiation::{AcceptEncoding, add_vary};
use whitetext_core::sf::{self, BareItem, InnerList, Item, Key, ListEntry};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue};

pub(crate) use dcz::Decoder;
pub use dcz::{dcz_header, max_window};
pub use pattern::{InvalidPattern, MatchPattern};
pub use store::Store;

/// `Use-As-Dictionary` (§2.1).
pub const USE_AS_DICTIONARY: HeaderName = HeaderName::from_static("use-as-dictionary");
/// `Available-Dictionary` (§2.2).
pub const AVAILABLE_DICTIONARY: HeaderName = HeaderName::from_static("available-dictionary");
/// `Dictionary-ID` (§2.3).
pub const DICTIONARY_ID: HeaderName = HeaderName::from_static("dictionary-id");

/// The name of the content coding Dictionary-Compressed Zstandard (§5).
pub const DCZ: &str = "dcz";

/// The type of a link to a dictionary for later requests (§3).
pub const LINK_RELATION: &str = "compression-dictionary";

/// The longest `id` of a dictionary, in characters (§2.1.3).
pub const MAX_ID_LEN: usize = 1024;

/// The SHA-256 hash that names a dictionary (§2.2).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DictionaryHash([u8; 32]);

impl DictionaryHash {
    /// The hash of a dictionary with this content.
    pub fn of(data: &[u8]) -> Self {
        Self(Sha256::checksum(data))
    }

    /// The hash with these bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The bytes of the hash.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The value of an `Available-Dictionary` field.
    pub fn to_header_value(&self) -> HeaderValue {
        item_value(BareItem::ByteSequence(self.0.to_vec()))
    }
}

impl fmt::Debug for DictionaryHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DictionaryHash(")?;
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))?;
        f.write_str(")")
    }
}

/// A dictionary: its content, which clones share, and its hash.
#[derive(Clone, PartialEq, Eq)]
pub struct Dictionary {
    data: Arc<[u8]>,
    hash: DictionaryHash,
}

impl Dictionary {
    /// The dictionary with this content, as it is after the removal of any
    /// content coding.
    pub fn new(data: impl Into<Arc<[u8]>>) -> Self {
        let data = data.into();
        Self {
            hash: DictionaryHash::of(&data),
            data,
        }
    }

    /// The content.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The hash.
    pub fn hash(&self) -> DictionaryHash {
        self.hash
    }
}

impl fmt::Debug for Dictionary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dictionary")
            .field("len", &self.data.len())
            .field("hash", &self.hash)
            .finish()
    }
}

/// The value of a `Use-As-Dictionary` field (§2.1): the response can be a
/// dictionary for some later requests.
///
/// ```
/// use whitetext_compression::dictionary::UseAsDictionary;
///
/// let field = UseAsDictionary::new("/product/*").destinations(["document"]);
/// let value = field.to_header_value().unwrap();
/// assert_eq!(value, r#"match="/product/*", match-dest=("document")"#);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UseAsDictionary {
    pattern: String,
    destinations: Vec<String>,
    id: String,
    is_raw: bool,
}

impl UseAsDictionary {
    /// A dictionary for the requests whose URL matches `pattern`, a
    /// [`MatchPattern`] relative to the URL of the response.
    pub fn new(pattern: impl Into<String>) -> Self {
        Self {
            pattern: pattern.into(),
            destinations: Vec::new(),
            id: String::new(),
            is_raw: true,
        }
    }

    /// Restricts the dictionary to requests with these destinations of the
    /// Fetch Standard, such as `document` or `script` (`match-dest`,
    /// §2.1.2). Without any, it is for all.
    pub fn destinations<S: Into<String>>(
        mut self,
        destinations: impl IntoIterator<Item = S>,
    ) -> Self {
        self.destinations = destinations.into_iter().map(Into::into).collect();
        self
    }

    /// Gives the dictionary an identifier, which the client returns in
    /// `Dictionary-ID` (`id`, §2.1.3).
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = id.into();
        self
    }

    /// The field of a response with the fields `headers`; `None` without
    /// one.
    ///
    /// A field without `match`, or with a member of the wrong type, is
    /// invalid. Members and parameters that the RFC does not define are
    /// ignored.
    pub fn from_headers(headers: &HeaderMap) -> Option<Result<Self, InvalidField>> {
        let lines = headers
            .get_all(USE_AS_DICTIONARY)
            .map(HeaderValue::as_bytes);
        headers
            .contains(USE_AS_DICTIONARY)
            .then(|| Self::parse(sf::Dictionary::parse_lines(lines).map_err(|_| InvalidField)?))
    }

    fn parse(field: sf::Dictionary) -> Result<Self, InvalidField> {
        let item = |name| match field.get(name) {
            Some(ListEntry::Item(item)) => Ok(Some(&item.bare_item)),
            Some(ListEntry::InnerList(_)) => Err(InvalidField),
            None => Ok(None),
        };
        let string = |item: &BareItem| item.as_string().map(String::from).ok_or(InvalidField);
        let destinations = match field.get("match-dest") {
            Some(ListEntry::InnerList(list)) => list
                .items
                .iter()
                .map(|item| string(&item.bare_item))
                .collect::<Result<_, _>>()?,
            Some(ListEntry::Item(_)) => return Err(InvalidField),
            None => Vec::new(),
        };
        let id = item("id")?.map(string).transpose()?.unwrap_or_default();
        if id.len() > MAX_ID_LEN {
            return Err(InvalidField);
        }
        let is_raw = match item("type")? {
            Some(kind) => kind.as_token().ok_or(InvalidField)?.as_str() == "raw",
            None => true,
        };
        Ok(Self {
            pattern: string(item("match")?.ok_or(InvalidField)?)?,
            destinations,
            id,
            is_raw,
        })
    }

    /// The field value. Fails if a string has characters other than visible
    /// ASCII and spaces, if the identifier has more than [`MAX_ID_LEN`]
    /// characters, and for the field of a type that is not `raw`.
    pub fn to_header_value(&self) -> Result<HeaderValue, InvalidField> {
        if self.id.len() > MAX_ID_LEN || !self.is_raw {
            return Err(InvalidField);
        }
        let mut field = sf::Dictionary::default();
        let key = |name: &str| Key::new(name).map_err(|_| InvalidField);
        let string = |value: &String| Item::new(BareItem::String(value.clone()));
        field.insert(key("match")?, ListEntry::Item(string(&self.pattern)));
        if !self.destinations.is_empty() {
            let list = InnerList::new(self.destinations.iter().map(string).collect());
            field.insert(key("match-dest")?, ListEntry::InnerList(list));
        }
        if !self.id.is_empty() {
            field.insert(key("id")?, ListEntry::Item(string(&self.id)));
        }
        field.to_header_value().map_err(|_| InvalidField)
    }

    /// The `match` string.
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// The `match-dest` list.
    pub fn match_dest(&self) -> &[String] {
        &self.destinations
    }

    /// The `id`, empty for none.
    pub fn dictionary_id(&self) -> &str {
        &self.id
    }

    /// Whether the dictionary is of the type `raw`. A client must not use
    /// one of another type (§2.1.4).
    pub fn is_raw(&self) -> bool {
        self.is_raw
    }
}

/// The dictionary that a client offers to use for a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// The hash in `Available-Dictionary`.
    pub hash: DictionaryHash,
    /// The identifier in `Dictionary-ID`, empty for none. It helps to find
    /// the dictionary, but only the hash says what its content is (§2.1.3).
    pub id: String,
}

impl Offer {
    /// The offer in the fields of a request whose `Accept-Encoding` allows
    /// `dcz`; `None` if there is no valid one.
    pub fn from_headers(headers: &HeaderMap) -> Option<Self> {
        let accept = AcceptEncoding::from_headers(headers)?.ok()?;
        // `*` does not stand for a coding that needs a dictionary.
        let named = accept.preferences().iter().any(|p| p.value() == DCZ);
        if !named || accept.quality(DCZ) == Weight::ZERO {
            return None;
        }
        let item = |name| {
            Item::parse_lines(headers.get_all(name).map(HeaderValue::as_bytes))
                .ok()
                .map(|item| item.bare_item)
        };
        let hash = item(AVAILABLE_DICTIONARY)?;
        let id = match item(DICTIONARY_ID) {
            Some(BareItem::String(id)) if id.len() <= MAX_ID_LEN => id,
            _ => String::new(),
        };
        Some(Self {
            hash: DictionaryHash(hash.as_byte_sequence()?.try_into().ok()?),
            id,
        })
    }
}

/// Offers `dictionary`, which was stored with the identifier `id`, in the
/// fields of a request: `Available-Dictionary`, `Dictionary-ID` unless `id`
/// is empty, and `dcz` in `Accept-Encoding` after what is there.
///
/// Without an `Accept-Encoding`, the request gets one of `dcz` alone, so set
/// that of the other codings first.
pub fn offer(headers: &mut HeaderMap, dictionary: DictionaryHash, id: &str) {
    headers.insert(AVAILABLE_DICTIONARY, dictionary.to_header_value());
    headers.remove(DICTIONARY_ID);
    if !id.is_empty() {
        headers.insert(DICTIONARY_ID, item_value(BareItem::String(id.into())));
    }
    // In one line, since not every server reads more than one.
    let mut codings = Vec::new();
    for value in headers.get_all(HeaderName::ACCEPT_ENCODING) {
        if !value.as_bytes().is_empty() {
            codings.extend_from_slice(value.as_bytes());
            codings.extend_from_slice(b", ");
        }
    }
    codings.extend_from_slice(DCZ.as_bytes());
    if let Ok(value) = HeaderValue::from_vec(codings) {
        headers.insert(HeaderName::ACCEPT_ENCODING, value);
    }
}

/// Sets the fields of a response whose content is `dcz` in place of the
/// representation that `headers` describes: `Content-Encoding`, and `Vary`
/// with `Accept-Encoding` and `Available-Dictionary` (§6.2).
/// `Content-Length`, `Accept-Ranges`, `Content-Digest` and `Repr-Digest`
/// are removed, and a strong `ETag` becomes a weak one.
///
/// Other responses for the same URL, which are not `dcz`, need the `Vary`
/// too: [`vary`] adds it.
pub fn encoded_with(headers: &mut HeaderMap) {
    vary(headers);
    headers.insert(HeaderName::CONTENT_ENCODING, HeaderValue::from_static(DCZ));
    headers.remove(HeaderName::CONTENT_LENGTH);
    headers.remove(HeaderName::ACCEPT_RANGES);
    for name in &crate::negotiate::CODED_DIGESTS {
        headers.remove(name);
    }
    crate::negotiate::weaken(headers);
}

/// Adds `Accept-Encoding` and `Available-Dictionary` to the `Vary` of a
/// response whose URL also has `dcz` ones.
pub fn vary(headers: &mut HeaderMap) {
    add_vary(headers, &HeaderName::ACCEPT_ENCODING);
    add_vary(headers, &AVAILABLE_DICTIONARY);
}

/// Whether the client may read the response to a request with the fields
/// `request`, as far as the fields of the Fetch Standard tell (§9.3.3).
///
/// If not, the length of a response that was compressed with a dictionary
/// could tell another origin something about it, and the server should not
/// use one. `response` has the fields of the response, with its
/// `Access-Control-Allow-Origin`.
pub fn is_readable(request: &HeaderMap, response: &HeaderMap) -> bool {
    let get = |headers: &HeaderMap, name| headers.get(HeaderName::from_static(name)).cloned();
    let Some(site) = get(request, "sec-fetch-site") else {
        return true;
    };
    if site == "same-origin" {
        return true;
    }
    let Some(mode) = get(request, "sec-fetch-mode") else {
        return true;
    };
    if mode == "navigate" || mode == "same-origin" {
        return true;
    }
    if mode != "cors" {
        return false;
    }
    let allowed = get(response, "access-control-allow-origin");
    let origin = get(request, "origin");
    match (allowed, origin) {
        (Some(allowed), Some(origin)) => allowed == "*" || allowed == origin,
        _ => false,
    }
}

/// The field value of an item that is known to be valid.
fn item_value(item: BareItem) -> HeaderValue {
    let value = Item::new(item).to_header_value();
    debug_assert!(value.is_ok());
    value.unwrap_or_else(|_| HeaderValue::from_static(""))
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
