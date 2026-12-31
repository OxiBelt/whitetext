//! The `HTTP-Datagram-Contexts` field (§3).

use alloc::string::String;
use core::fmt::{self, Write as _};

use super::{DerivedField, DerivedFields};
use crate::sf::{BareItem, Dictionary, ListEntry};
use crate::{HeaderMap, HeaderName, HeaderValue};

/// The largest Integer of a structured field (RFC 9651 §3.3.1).
const MAX_INTEGER: u64 = 999_999_999_999_999;

/// What an end of a tunnel takes of its peer: the value of
/// `HTTP-Datagram-Contexts`, a Dictionary (§3.1).
///
/// The capabilities go one way each: the ones that an endpoint sends bound
/// the contexts that its peer may define and the datagrams that the peer
/// sends (§3.2). The default, like a missing field, takes no contexts and
/// packets of any size.
///
/// ```
/// use whitetext_core::datagram_compression::{Capabilities, DerivedFields};
///
/// let ours = Capabilities {
///     max_templates: 64,
///     max_template_segments: 16,
///     derived: DerivedFields::IP,
///     checksum: true,
///     mtu: Some(1500),
/// };
/// assert_eq!(
///     ours.to_header_value(),
///     "max-templates=64, max-templates-segments=16, \
///      derived=(0 1 2 3 4 5 6 7 8), checksum, mtu=1500",
/// );
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Capabilities {
    /// How many templates of the peer may be active at a time
    /// (`max-templates`); 0 for no support.
    pub max_templates: u64,
    /// The most static segments of a template (`max-templates-segments`);
    /// 0 for no limit.
    pub max_template_segments: u64,
    /// The fields that this end derives (`derived`).
    pub derived: DerivedFields,
    /// Whether this end completes checksums (`checksum`).
    pub checksum: bool,
    /// The longest packet that this end takes, compressed or not (`mtu`);
    /// `None` for no limit.
    pub mtu: Option<u64>,
}

impl Capabilities {
    /// Reads a field value. Unknown members and field types are ignored
    /// (§3.1). A known member of another type, or a negative number, makes
    /// the whole field invalid.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidCapabilities> {
        Self::parse_lines([value])
    }

    /// Reads a field that was sent in several lines.
    pub fn parse_lines<I>(lines: I) -> Result<Self, InvalidCapabilities>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let members = Dictionary::parse_lines(lines).map_err(|_| InvalidCapabilities)?;
        Self::from_dictionary(&members).ok_or(InvalidCapabilities)
    }

    /// The capabilities in the header section of a request or response:
    /// the default when the field is missing or invalid, which allows no
    /// context.
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let lines = headers.get_all(HeaderName::HTTP_DATAGRAM_CONTEXTS);
        Self::parse_lines(lines).unwrap_or_default()
    }

    fn from_dictionary(members: &Dictionary) -> Option<Self> {
        let item = |key| match members.get(key) {
            None => Some(None),
            Some(entry) => entry.as_item().map(|item| Some(&item.bare_item)),
        };
        let number = |key| match item(key)? {
            None => Some(None),
            Some(value) => Some(Some(u64::try_from(value.as_integer()?).ok()?)),
        };
        let mut derived = DerivedFields::NONE;
        match members.get("derived") {
            None => {}
            Some(ListEntry::InnerList(list)) => {
                for item in &list.items {
                    let code = u64::try_from(item.bare_item.as_integer()?).ok()?;
                    if let Some(field) = DerivedField::from_code(code) {
                        derived.insert(field);
                    }
                }
            }
            Some(ListEntry::Item(_)) => return None,
        }
        Some(Self {
            max_templates: number("max-templates")?.unwrap_or(0),
            max_template_segments: number("max-templates-segments")?.unwrap_or(0),
            derived,
            checksum: match item("checksum")? {
                None => false,
                Some(value) => BareItem::as_boolean(value)?,
            },
            mtu: number("mtu")?,
        })
    }

    /// The field value, without the members that say no more than a missing
    /// one. It is empty for the default, which needs no field. Numbers
    /// above what a structured field can hold are sent as the largest one.
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        let mut member = |name: &str, value: Option<u64>| {
            if !out.is_empty() {
                out.push_str(", ");
            }
            out.push_str(name);
            if let Some(value) = value {
                // Writing to a String does not fail.
                let _ = write!(out, "={}", value.min(MAX_INTEGER));
            }
        };
        if self.max_templates > 0 {
            member("max-templates", Some(self.max_templates));
            if self.max_template_segments > 0 {
                member("max-templates-segments", Some(self.max_template_segments));
            }
        }
        if !self.derived.is_empty() {
            let mut list = String::from("derived=(");
            for (i, field) in self.derived.iter().enumerate() {
                let _ = write!(list, "{}{}", if i > 0 { " " } else { "" }, field.code());
            }
            list.push(')');
            member(&list, None);
        }
        if self.checksum {
            member("checksum", None);
        }
        if let Some(mtu) = self.mtu {
            member("mtu", Some(mtu));
        }
        out
    }

    /// [`serialize`](Self::serialize) as a header value.
    pub fn to_header_value(&self) -> HeaderValue {
        // Only visible ASCII and spaces.
        HeaderValue::try_from(self.serialize()).unwrap_or_else(|_| HeaderValue::from_static(""))
    }

    /// Whether a packet of `len` bytes is within the [`mtu`](Self::mtu).
    pub fn fits(&self, len: usize) -> bool {
        self.mtu
            .is_none_or(|mtu| u64::try_from(len).is_ok_and(|len| len <= mtu))
    }
}

/// An `HTTP-Datagram-Contexts` field that is not a Dictionary, or that has
/// a known member of the wrong type. It is ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidCapabilities;

impl fmt::Display for InvalidCapabilities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid HTTP-Datagram-Contexts field")
    }
}

impl core::error::Error for InvalidCapabilities {}
