//! The registered content codings and the `Content-Encoding` field.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::negotiation::same_coding;
use whitetext_core::{HeaderMap, HeaderName, HeaderValue, field};

/// A content coding of this crate (RFC 9110 §8.4.1).
///
/// The values exist whatever the features of the build;
/// [`is_supported`](Self::is_supported) tells whether the build has the
/// codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ContentCoding {
    /// `gzip` (RFC 9110 §8.4.1.3), the format of RFC 1952.
    Gzip,
    /// `deflate` (RFC 9110 §8.4.1.2): DEFLATE (RFC 1951) in the zlib format
    /// (RFC 1950).
    Deflate,
    /// `br`: Brotli (RFC 7932).
    Brotli,
    /// `zstd`: Zstandard (RFC 8878), with windows of at most 8 MB (RFC
    /// 9659).
    Zstd,
}

impl ContentCoding {
    /// Every coding, those that compress better first.
    pub const ALL: &'static [Self] = &[Self::Brotli, Self::Zstd, Self::Gzip, Self::Deflate];

    /// The codings that this build has, in the order of [`ALL`](Self::ALL).
    pub fn supported() -> impl Iterator<Item = Self> {
        Self::ALL.iter().copied().filter(|c| c.is_supported())
    }

    /// The name of the coding in the HTTP Content Coding Registry.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Brotli => "br",
            Self::Zstd => "zstd",
        }
    }

    /// The coding of this name, without regard to case; `x-gzip` is `gzip`
    /// (RFC 9110 §8.4.1.3).
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|coding| same_coding(coding.name(), name))
    }

    /// Whether this build has the feature of the coding.
    pub const fn is_supported(self) -> bool {
        match self {
            Self::Gzip => cfg!(feature = "gzip"),
            Self::Deflate => cfg!(feature = "deflate"),
            Self::Brotli => cfg!(feature = "brotli"),
            Self::Zstd => cfg!(feature = "zstd"),
        }
    }

    /// The value of a `Content-Encoding` of this coding alone.
    pub const fn to_header_value(self) -> HeaderValue {
        HeaderValue::from_static(self.name())
    }
}

impl fmt::Display for ContentCoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A content coding that this build cannot decode or encode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsupportedCoding(String);

impl UnsupportedCoding {
    pub(crate) fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// The name of the coding, in lowercase.
    pub fn name(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for UnsupportedCoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unsupported content coding {:?}", self.0)
    }
}

impl core::error::Error for UnsupportedCoding {}

/// The names in the `Content-Encoding` of `headers`, in the order in which
/// the codings were applied (RFC 9110 §8.4) and in lowercase. `identity`,
/// which senders should not name, is left out, and so are empty elements.
pub fn content_codings(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(HeaderName::CONTENT_ENCODING)
        .flat_map(|line| field::list(line.as_bytes()))
        .map(|name| String::from_utf8_lossy(name).to_ascii_lowercase())
        .filter(|name| name != "identity")
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for &coding in ContentCoding::ALL {
            assert_eq!(ContentCoding::from_name(coding.name()), Some(coding));
        }
        assert_eq!(
            ContentCoding::from_name("X-GZip"),
            Some(ContentCoding::Gzip)
        );
        for name in ["identity", "compress", "x-br", "brotli", "dcb", ""] {
            assert_eq!(ContentCoding::from_name(name), None, "{name}");
        }
    }

    #[test]
    fn field_lines_are_one_list() {
        let mut headers = HeaderMap::new();
        assert!(content_codings(&headers).is_empty());
        headers.append(
            HeaderName::CONTENT_ENCODING,
            HeaderValue::from_static("GZip, ,identity"),
        );
        headers.append(HeaderName::CONTENT_ENCODING, HeaderValue::from_static("br"));
        assert_eq!(content_codings(&headers), ["gzip", "br"]);
    }
}
