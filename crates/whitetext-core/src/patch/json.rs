//! Patch documents in either of the JSON formats.

use crate::json::Value;
use crate::json_patch::{ApplyError, ApplyLimits, InvalidPatch, Patch};
use crate::media_type::MediaType;
use crate::{json_merge_patch, json_patch};

/// A format of patch documents for JSON resources, for servers that take
/// both.
///
/// ```
/// use whitetext_core::json::Value;
/// use whitetext_core::patch::JsonPatchFormat;
///
/// let document = Value::parse(br#"{"a": 1}"#)?;
/// let format = JsonPatchFormat::from_content_type(b"application/merge-patch+json").unwrap();
/// let changed = format.parse(br#"{"b": 2}"#)?.apply(&document)?;
/// assert_eq!(changed.to_json(), r#"{"a":1,"b":2}"#);
/// assert_eq!(JsonPatchFormat::from_content_type(b"application/json"), None);
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JsonPatchFormat {
    /// JSON Patch (RFC 6902), `application/json-patch+json`.
    JsonPatch,
    /// JSON Merge Patch (RFC 7396), `application/merge-patch+json`.
    MergePatch,
}

/// A patch document for a JSON resource.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonPatchDocument {
    /// A JSON Patch (RFC 6902).
    JsonPatch(Patch),
    /// A JSON merge patch (RFC 7396).
    MergePatch(Value),
}

impl JsonPatchFormat {
    /// The value of `Accept-Patch` for both formats.
    pub const ACCEPT_PATCH: &'static str =
        "application/json-patch+json, application/merge-patch+json";

    /// The format that a `Content-Type` value names, with any parameters.
    /// `application/json` is not one: it does not say what the content
    /// means as a patch.
    pub fn from_content_type(content_type: &[u8]) -> Option<Self> {
        Self::from_media_type(&MediaType::parse(content_type).ok()?)
    }

    /// The format with this media type.
    pub fn from_media_type(media_type: &MediaType) -> Option<Self> {
        [Self::JsonPatch, Self::MergePatch]
            .into_iter()
            .find(|format| media_type.is(format.media_type()))
    }

    /// The media type.
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::JsonPatch => json_patch::MEDIA_TYPE,
            Self::MergePatch => json_merge_patch::MEDIA_TYPE,
        }
    }

    /// Parses a patch document in this format. The caller limits the size
    /// of `content`.
    pub fn parse(self, content: &[u8]) -> Result<JsonPatchDocument, InvalidPatch> {
        Ok(match self {
            Self::JsonPatch => JsonPatchDocument::JsonPatch(Patch::parse(content)?),
            Self::MergePatch => JsonPatchDocument::MergePatch(Value::parse(content)?),
        })
    }
}

impl JsonPatchDocument {
    /// The format of the document.
    pub fn format(&self) -> JsonPatchFormat {
        match self {
            Self::JsonPatch(_) => JsonPatchFormat::JsonPatch,
            Self::MergePatch(_) => JsonPatchFormat::MergePatch,
        }
    }

    /// Applies the patch and returns the changed document. Only a JSON
    /// Patch can fail.
    pub fn apply(self, document: &Value) -> Result<Value, ApplyError> {
        self.apply_with(document, ApplyLimits::DEFAULT)
    }

    /// [`apply`](Self::apply) with other limits, which are for a JSON Patch:
    /// a merge patch costs no more than its size and the document's.
    pub fn apply_with(self, document: &Value, limits: ApplyLimits) -> Result<Value, ApplyError> {
        match self {
            Self::JsonPatch(patch) => patch.apply_with(document, limits),
            Self::MergePatch(patch) => {
                let mut document = document.clone();
                json_merge_patch::apply(&mut document, patch);
                Ok(document)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::AcceptPatch;

    #[test]
    fn formats_have_media_types() {
        let formats = [JsonPatchFormat::JsonPatch, JsonPatchFormat::MergePatch];
        let accept = AcceptPatch::parse(JsonPatchFormat::ACCEPT_PATCH.as_bytes()).unwrap();
        assert!(
            accept
                .media_types()
                .eq(formats.map(JsonPatchFormat::media_type))
        );
        for format in formats {
            let media_type = format.media_type().as_bytes();
            let found = JsonPatchFormat::from_content_type(media_type);
            assert_eq!(found, Some(format));
        }
        let found = JsonPatchFormat::from_content_type(b"Application/JSON-Patch+JSON; a=b");
        assert_eq!(found, Some(JsonPatchFormat::JsonPatch));
        for other in [
            &b"application/json"[..],
            b"",
            b"application/patch+json",
            b"x",
        ] {
            assert_eq!(JsonPatchFormat::from_content_type(other), None);
        }
    }

    #[test]
    fn the_format_decides_what_a_document_means() {
        let content = br#"[{"op":"add","path":"/b","value":null}]"#;
        let document = Value::parse(br#"{"a":1}"#).unwrap();
        let patch = JsonPatchFormat::JsonPatch.parse(content).unwrap();
        assert_eq!(patch.format(), JsonPatchFormat::JsonPatch);
        let changed = patch.apply(&document).unwrap();
        assert_eq!(changed.to_json(), r#"{"a":1,"b":null}"#);
        let patch = JsonPatchFormat::MergePatch.parse(content).unwrap();
        assert_eq!(patch.format(), JsonPatchFormat::MergePatch);
        let changed = patch.apply(&document).unwrap();
        assert_eq!(changed.to_json().as_bytes(), content);

        let error = JsonPatchFormat::JsonPatch.parse(b"{}").unwrap_err();
        assert_eq!(error, InvalidPatch::NotAnArray);
        let error = JsonPatchFormat::MergePatch.parse(b"{").unwrap_err();
        assert!(matches!(error, InvalidPatch::Json(_)));
        let patch = JsonPatchFormat::JsonPatch.parse(content).unwrap();
        let limits = ApplyLimits {
            max_steps: 0,
            ..ApplyLimits::DEFAULT
        };
        assert!(patch.apply_with(&document, limits).is_err());
    }
}
