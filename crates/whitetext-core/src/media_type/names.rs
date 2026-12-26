//! Media type names (RFC 6838) and structured syntax suffixes (RFC 6838
//! §4.2.8, RFC 6839).

use super::MediaType;

/// The longest type or subtype name that can be registered (RFC 6838
/// §4.2). Names should have at most 64 characters.
pub const MAX_NAME_LEN: usize = 127;

/// Whether `name` can be registered as a type or subtype name (RFC 6838
/// §4.2, `restricted-name`): 1 to 127 letters, digits, `!`, `#`, `$`, `&`,
/// `-`, `^`, `_`, `.` and `+`, starting with a letter or digit.
///
/// Tokens (RFC 9110 §5.6.2), which `Content-Type` may carry, allow more:
/// `*`, for example, which media ranges use.
pub const fn is_restricted_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME_LEN || !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() {
        let valid = bytes[i].is_ascii_alphanumeric()
            || matches!(
                bytes[i],
                b'!' | b'#' | b'$' | b'&' | b'-' | b'^' | b'_' | b'.' | b'+'
            );
        if !valid {
            return false;
        }
        i += 1;
    }
    true
}

/// The registration tree of a subtype (RFC 6838 §3), which its facet, the
/// characters before the first `.`, names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Tree {
    /// No facet: the standards tree (§3.1). Names that start with `x-` are
    /// here too: they are not part of the `x.` tree (§3.4).
    Standards,
    /// `vnd.`: the vendor tree (§3.2).
    Vendor,
    /// `prs.`: the personal or vanity tree (§3.3).
    Personal,
    /// `x.`: unregistered types for private use (§3.4).
    Unregistered,
    /// Another facet: a tree created since (§3.5), or a name older than the
    /// trees (Appendix A).
    Other,
}

/// A structured syntax that many media types share, which the suffix of
/// their subtype names (RFC 6838 §4.2.8): `application/problem+json` is
/// JSON.
///
/// These are the suffixes of RFC 6839 and those that later RFCs
/// registered; [`MediaType::suffix`] returns any other as text.
///
/// A suffix only says which syntax content claims to have. What the content
/// means, and which checks it needs, depends on the whole media type, so
/// generic processing by suffix must not stand in for the checks of the
/// type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Syntax {
    /// `+json`: JSON (RFC 8259; suffix from RFC 6839 §3.1).
    Json,
    /// `+ber`: ASN.1 in the Basic Encoding Rules (RFC 6839 §3.2).
    Ber,
    /// `+der`: ASN.1 in the Distinguished Encoding Rules (RFC 6839 §3.3).
    Der,
    /// `+fastinfoset`: Fast Infoset (RFC 6839 §3.4).
    FastInfoset,
    /// `+wbxml`: WAP Binary XML (RFC 6839 §3.5).
    Wbxml,
    /// `+zip`: ZIP archives (RFC 6839 §3.6).
    Zip,
    /// `+xml`: XML (RFC 7303, which updates RFC 6839 §4.1).
    Xml,
    /// `+cbor`: CBOR (RFC 8949).
    Cbor,
    /// `+cbor-seq`: CBOR sequences (RFC 8742).
    CborSeq,
    /// `+json-seq`: JSON text sequences (RFC 7464; suffix from RFC 8091).
    JsonSeq,
    /// `+jwt`: JSON Web Tokens (RFC 7519; suffix from RFC 8417).
    Jwt,
    /// `+sd-jwt`: Selective Disclosure for JWTs (RFC 9901).
    SdJwt,
    /// `+gzip`: gzip (RFC 1952; suffix from RFC 8460).
    Gzip,
    /// `+zstd`: Zstandard (RFC 8878).
    Zstd,
    /// `+yaml`: YAML (RFC 9512).
    Yaml,
}

impl Syntax {
    const ALL: [Self; 15] = [
        Self::Json,
        Self::Ber,
        Self::Der,
        Self::FastInfoset,
        Self::Wbxml,
        Self::Zip,
        Self::Xml,
        Self::Cbor,
        Self::CborSeq,
        Self::JsonSeq,
        Self::Jwt,
        Self::SdJwt,
        Self::Gzip,
        Self::Zstd,
        Self::Yaml,
    ];

    /// The syntax that `suffix`, without `+` and in any case, names.
    pub fn from_suffix(suffix: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|syntax| syntax.suffix().eq_ignore_ascii_case(suffix))
    }

    /// The suffix, in lowercase and without `+`.
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Ber => "ber",
            Self::Der => "der",
            Self::FastInfoset => "fastinfoset",
            Self::Wbxml => "wbxml",
            Self::Zip => "zip",
            Self::Xml => "xml",
            Self::Cbor => "cbor",
            Self::CborSeq => "cbor-seq",
            Self::JsonSeq => "json-seq",
            Self::Jwt => "jwt",
            Self::SdJwt => "sd-jwt",
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
            Self::Yaml => "yaml",
        }
    }

    /// The media type of content of which only the syntax is known, where
    /// there is one: none for BER and DER.
    pub const fn media_type(self) -> Option<&'static str> {
        Some(match self {
            Self::Json => MediaType::APPLICATION_JSON,
            Self::Ber | Self::Der => return None,
            Self::FastInfoset => "application/fastinfoset",
            Self::Wbxml => "application/vnd.wap.wbxml",
            Self::Zip => "application/zip",
            Self::Xml => MediaType::APPLICATION_XML,
            Self::Cbor => MediaType::APPLICATION_CBOR,
            Self::CborSeq => "application/cbor-seq",
            Self::JsonSeq => "application/json-seq",
            Self::Jwt => "application/jwt",
            Self::SdJwt => "application/sd-jwt",
            Self::Gzip => "application/gzip",
            Self::Zstd => "application/zstd",
            Self::Yaml => "application/yaml",
        })
    }
}

impl MediaType {
    /// The structured syntax suffix of the subtype (RFC 6838 §4.2.8): what
    /// follows its last `+`, in lowercase and without the `+`. `None`
    /// without a `+`, or if either side of it is empty.
    pub fn suffix(&self) -> Option<&str> {
        self.split_suffix().map(|(_, suffix)| suffix)
    }

    /// The subtype without its structured syntax suffix: `problem` for
    /// `application/problem+json`, and all of a subtype without a suffix.
    ///
    /// The type that is left when a suffix is removed is another one, and
    /// content is not of that type because its name says so.
    pub fn subtype_base(&self) -> &str {
        self.split_suffix().map_or(self.subtype(), |(base, _)| base)
    }

    fn split_suffix(&self) -> Option<(&str, &str)> {
        self.subtype()
            .rsplit_once('+')
            .filter(|(base, suffix)| !base.is_empty() && !suffix.is_empty())
    }

    /// The structured syntax of the content, if the media type names a
    /// known one: with its suffix, or as the media type of the syntax
    /// itself (`application/json`, and `text/xml` as well as
    /// `application/xml`).
    pub fn syntax(&self) -> Option<Syntax> {
        if let Some(suffix) = self.suffix() {
            return Syntax::from_suffix(suffix);
        }
        if self.essence() == "text/xml" {
            return Some(Syntax::Xml);
        }
        Syntax::ALL
            .into_iter()
            .find(|syntax| syntax.media_type() == Some(self.essence()))
    }

    /// The registration tree of the subtype (RFC 6838 §3).
    pub fn tree(&self) -> Tree {
        match self.subtype().split_once('.') {
            None => Tree::Standards,
            Some(("vnd", _)) => Tree::Vendor,
            Some(("prs", _)) => Tree::Personal,
            Some(("x", _)) => Tree::Unregistered,
            Some(_) => Tree::Other,
        }
    }

    /// Whether the type and subtype can be registered: both are
    /// restricted names ([`is_restricted_name`], RFC 6838 §4.2).
    pub fn has_restricted_names(&self) -> bool {
        is_restricted_name(self.type_()) && is_restricted_name(self.subtype())
    }

    /// Whether this is a composite type (RFC 2045 §5.1, RFC 6838 §4.2.6):
    /// `multipart` or `message`, whose content holds entities with media
    /// types of their own.
    pub fn is_composite(&self) -> bool {
        matches!(self.type_(), "multipart" | "message")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn media(text: &str) -> MediaType {
        text.parse().unwrap()
    }

    #[test]
    fn suffixes() {
        for (text, base, suffix, syntax) in [
            (
                "application/problem+json",
                "problem",
                Some("json"),
                Some(Syntax::Json),
            ),
            (
                "Image/SVG+XML;charset=utf-8",
                "svg",
                Some("xml"),
                Some(Syntax::Xml),
            ),
            (
                "application/a+b+cbor",
                "a+b",
                Some("cbor"),
                Some(Syntax::Cbor),
            ),
            (
                "application/x+cbor-seq",
                "x",
                Some("cbor-seq"),
                Some(Syntax::CborSeq),
            ),
            ("application/x+other", "x", Some("other"), None),
            ("application/json", "json", None, Some(Syntax::Json)),
            ("text/xml", "xml", None, Some(Syntax::Xml)),
            ("text/json", "json", None, None),
            ("application/jsonx", "jsonx", None, None),
            ("application/+json", "+json", None, None),
            ("application/json+", "json+", None, None),
            // The last `+` counts, so this is not JSON.
            (
                "application/json+zip",
                "json",
                Some("zip"),
                Some(Syntax::Zip),
            ),
        ] {
            let media = media(text);
            assert_eq!(media.suffix(), suffix, "{text}");
            assert_eq!(media.subtype_base(), base, "{text}");
            assert_eq!(media.syntax(), syntax, "{text}");
        }
    }

    #[test]
    fn every_syntax_is_found_by_its_names() {
        for syntax in Syntax::ALL {
            assert!(is_restricted_name(syntax.suffix()));
            let suffixed = media(&format!("application/x+{}", syntax.suffix()));
            assert_eq!(suffixed.syntax(), Some(syntax));
            assert_eq!(
                Syntax::from_suffix(&syntax.suffix().to_ascii_uppercase()),
                Some(syntax)
            );
            if let Some(name) = syntax.media_type() {
                assert_eq!(media(name).syntax(), Some(syntax));
            }
        }
        assert_eq!(Syntax::from_suffix("+json"), None);
        assert_eq!(Syntax::from_suffix(""), None);
    }

    #[test]
    fn trees() {
        for (text, tree) in [
            ("text/html", Tree::Standards),
            ("application/x-www-form-urlencoded", Tree::Standards),
            ("application/vnd.api+json", Tree::Vendor),
            ("application/VND.ms-excel", Tree::Vendor),
            ("audio/prs.sid", Tree::Personal),
            ("application/x.internal", Tree::Unregistered),
            ("application/acme.thing", Tree::Other),
        ] {
            assert_eq!(media(text).tree(), tree, "{text}");
        }
    }

    #[test]
    fn restricted_names() {
        for name in ["html", "3gpp", "vnd.a+json", "a!#$&-^_.+", "x"] {
            assert!(is_restricted_name(name), "{name}");
        }
        for name in ["", "*", ".a", "+json", "a*", "a'b", "a b", "a/b", "\u{e9}"] {
            assert!(!is_restricted_name(name), "{name}");
        }
        assert!(is_restricted_name(&"a".repeat(MAX_NAME_LEN)));
        assert!(!is_restricted_name(&"a".repeat(MAX_NAME_LEN + 1)));
        assert!(media("text/html").has_restricted_names());
        assert!(!media("text/*").has_restricted_names());
        assert!(!media("*/html").has_restricted_names());
    }

    #[test]
    fn composite_types() {
        assert!(media("multipart/form-data").is_composite());
        assert!(media("Message/rfc822").is_composite());
        assert!(!media("text/plain").is_composite());
    }
}
