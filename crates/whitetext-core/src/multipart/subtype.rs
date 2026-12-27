//! The subtypes of `multipart` (RFC 2046 §5.1).

use crate::media_type::MediaType;

/// A subtype of `multipart`: all have the same syntax, but the parts relate
/// to each other in different ways.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Subtype {
    /// `mixed` (RFC 2046 §5.1.3): independent parts in order.
    Mixed,
    /// `alternative` (§5.1.4): versions of the same content, the plainest
    /// first; see [`best_alternative`].
    Alternative,
    /// `digest` (§5.1.5): messages.
    Digest,
    /// `parallel` (§5.1.6): parts whose order means nothing.
    Parallel,
    /// `byteranges` (RFC 9110 §14.6): ranges of a representation, each with
    /// a `Content-Range`.
    ByteRanges,
    /// `form-data` (RFC 7578): the fields of a form.
    FormData,
    /// Any other subtype, to be treated like `mixed` (§5.1.7).
    Other,
}

impl Subtype {
    /// The subtype of `media`, or `None` if it is not a `multipart` type.
    pub fn of(media: &MediaType) -> Option<Self> {
        if media.type_() != "multipart" {
            return None;
        }
        Some(match media.subtype() {
            "mixed" => Self::Mixed,
            "alternative" => Self::Alternative,
            "digest" => Self::Digest,
            "parallel" => Self::Parallel,
            "byteranges" => Self::ByteRanges,
            "form-data" => Self::FormData,
            _ => Self::Other,
        })
    }

    /// The media type of a part without a `Content-Type`:
    /// `message/rfc822` in a `digest`, and `text/plain` otherwise (RFC 2046
    /// §5.1).
    pub fn default_media_type(self) -> MediaType {
        MediaType::known(match self {
            Self::Digest => MediaType::MESSAGE_RFC822,
            _ => MediaType::TEXT_PLAIN,
        })
    }
}

/// The part of a `multipart/alternative` body to use: the last one whose
/// media type is `supported`, since senders put the plainest version first
/// and the one most faithful to the original last (RFC 2046 §5.1.4).
pub fn best_alternative<'a>(
    parts: impl IntoIterator<Item = &'a MediaType>,
    mut supported: impl FnMut(&MediaType) -> bool,
) -> Option<usize> {
    let mut best = None;
    for (i, media) in parts.into_iter().enumerate() {
        if supported(media) {
            best = Some(i);
        }
    }
    best
}
