//! The integrity fields and their preference fields as a group.

use whitetext_core::header::{HeaderMap, HeaderName};

use super::{CONTENT_DIGEST, REPR_DIGEST, WANT_CONTENT_DIGEST, WANT_REPR_DIGEST};
use super::{DigestField, FieldError, WantDigest};

/// The integrity fields of RFC 9530, and with the feature
/// `unencoded-digest` the one that draft-ietf-httpbis-unencoded-digest-05
/// §2 adds: which bytes each one digests.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IntegrityField {
    /// `Content-Digest`: the message content, after content coding (RFC
    /// 9530 §2).
    Content,
    /// `Repr-Digest`: the whole selected representation data, with its
    /// content coding (RFC 9530 §3).
    Representation,
    /// `Unencoded-Digest`: the whole selected representation data with no
    /// content coding applied (draft §3). Without a content coding, it has
    /// the value of `Repr-Digest`.
    #[cfg(feature = "unencoded-digest")]
    Unencoded,
}

impl IntegrityField {
    /// Every integrity field.
    pub const ALL: &'static [Self] = &[
        Self::Content,
        Self::Representation,
        #[cfg(feature = "unencoded-digest")]
        Self::Unencoded,
    ];

    /// The field's name.
    pub const fn name(self) -> HeaderName {
        match self {
            Self::Content => CONTENT_DIGEST,
            Self::Representation => REPR_DIGEST,
            #[cfg(feature = "unencoded-digest")]
            Self::Unencoded => super::UNENCODED_DIGEST,
        }
    }

    /// The name of the integrity preference field that asks for it
    /// (RFC 9530 §4).
    pub const fn preference_name(self) -> HeaderName {
        match self {
            Self::Content => WANT_CONTENT_DIGEST,
            Self::Representation => WANT_REPR_DIGEST,
            #[cfg(feature = "unencoded-digest")]
            Self::Unencoded => super::WANT_UNENCODED_DIGEST,
        }
    }

    /// The field of `headers` (or of a trailer section), parsed from all
    /// its lines: `None` when it is absent, an error when the recipient is
    /// to ignore it (RFC 9651 §4.2). The field may come in a trailer
    /// section; a recipient may then merge it into the header section
    /// (RFC 9530 §2 and §3, RFC 9110 §6.5.1).
    pub fn from_headers(self, headers: &HeaderMap) -> Option<Result<DigestField, FieldError>> {
        let mut lines = headers.get_all(self.name()).peekable();
        lines.peek()?;
        Some(DigestField::parse_lines(lines))
    }

    /// The preference field of `headers` that asks for this field: `None`
    /// when absent, an error when the recipient is to ignore it.
    pub fn preference_from_headers(
        self,
        headers: &HeaderMap,
    ) -> Option<Result<WantDigest, FieldError>> {
        let mut lines = headers.get_all(self.preference_name()).peekable();
        lines.peek()?;
        Some(WantDigest::parse_lines(lines))
    }
}
