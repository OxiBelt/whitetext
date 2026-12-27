//! What the header fields of a MIME entity say about it (RFC 2045).

use alloc::vec::Vec;
use core::fmt;

use super::{ContentId, TransferEncoding, parse_content_type};
use crate::field::ParamValue;
use crate::header::{HeaderMap, HeaderName, HeaderValue};
use crate::media_type::MediaType;

/// The description of a MIME entity, such as a part of a `multipart` body:
/// its media type, transfer encoding, identifier and description, with the
/// defaults for the fields it does not have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entity {
    media_type: MediaType,
    transfer_encoding: TransferEncoding,
    id: Option<ContentId>,
    description: Option<Vec<u8>>,
}

impl Entity {
    /// Reads the `Content-*` fields of an entity whose media type is
    /// `default` without a `Content-Type`: `text/plain` in general (RFC
    /// 2045 §5.2) and `message/rfc822` in a `multipart/digest` (RFC 2046
    /// §5.1.5).
    ///
    /// Fails if `Content-Type` or `Content-Transfer-Encoding` is repeated,
    /// since recipients would disagree on which counts, or if a composite
    /// type is encoded, which RFC 2045 §6.4 forbids. A `Content-Type` that
    /// does not parse is taken for `text/plain`, as §5.2 recommends; a
    /// `Content-Transfer-Encoding` that does not is an unknown encoding. A
    /// `Content-ID` that does not parse is ignored.
    pub fn from_headers(headers: &HeaderMap, default: &MediaType) -> Result<Self, EntityError> {
        let media_type = match single(headers, HeaderName::CONTENT_TYPE)? {
            Some(value) => parse_content_type(value.as_bytes())
                .unwrap_or_else(|_| MediaType::known(MediaType::TEXT_PLAIN)),
            None => default.clone(),
        };
        let transfer_encoding = match single(headers, HeaderName::CONTENT_TRANSFER_ENCODING)? {
            Some(value) => TransferEncoding::parse(value.as_bytes())
                .unwrap_or_else(|_| TransferEncoding::Unknown("invalid".into())),
            None => TransferEncoding::default(),
        };
        if !transfer_encoding.is_allowed_for(&media_type) {
            return Err(EntityError::EncodedComposite);
        }
        Ok(Self {
            media_type,
            transfer_encoding,
            id: headers
                .get(HeaderName::CONTENT_ID)
                .and_then(|id| ContentId::parse(id.as_bytes()).ok()),
            description: headers
                .get(HeaderName::CONTENT_DESCRIPTION)
                .map(|text| text.as_bytes().to_vec()),
        })
    }

    /// The media type to treat the decoded content as:
    /// `application/octet-stream` if the transfer encoding is unknown (RFC
    /// 2045 §6.4), or else the [declared](Self::declared_media_type) one.
    pub fn media_type(&self) -> MediaType {
        match self.transfer_encoding {
            TransferEncoding::Unknown(_) => MediaType::known(MediaType::APPLICATION_OCTET_STREAM),
            _ => self.media_type.clone(),
        }
    }

    /// The media type that `Content-Type` declares, or the default.
    pub fn declared_media_type(&self) -> &MediaType {
        &self.media_type
    }

    /// The transfer encoding, `7bit` by default.
    pub fn transfer_encoding(&self) -> &TransferEncoding {
        &self.transfer_encoding
    }

    /// The `Content-ID` (RFC 2045 §7).
    pub fn id(&self) -> Option<&ContentId> {
        self.id.as_ref()
    }

    /// The `Content-Description` (RFC 2045 §8), as sent.
    pub fn description(&self) -> Option<&[u8]> {
        self.description.as_deref()
    }

    /// The character encoding of a text entity: the `charset` parameter, or
    /// `us-ascii` for `text/plain` without one (RFC 2046 §4.1.2). `None`
    /// for every other type without the parameter: its registration says
    /// how to tell (RFC 6657 §3).
    pub fn charset(&self) -> Option<&str> {
        match self.media_type.param("charset") {
            Some(charset) => ParamValue::to_str(charset),
            None => self
                .media_type
                .is(MediaType::TEXT_PLAIN)
                .then_some("us-ascii"),
        }
    }
}

/// The only value of the field `name`, if it is present.
fn single(headers: &HeaderMap, name: HeaderName) -> Result<Option<&HeaderValue>, EntityError> {
    let mut values = headers.get_all(name.clone());
    let first = values.next();
    if values.next().is_some() {
        return Err(EntityError::Repeated(name));
    }
    Ok(first)
}

/// Why the header fields do not describe an entity.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntityError {
    /// A field that may appear once is repeated.
    Repeated(HeaderName),
    /// A `multipart` or `message` entity has a transfer encoding that its
    /// type must not have ([`TransferEncoding::is_allowed_for`]).
    EncodedComposite,
}

impl fmt::Display for EntityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Repeated(name) => write!(f, "repeated {name} field in a MIME entity"),
            Self::EncodedComposite => {
                f.write_str("transfer encoding on a multipart or message entity")
            }
        }
    }
}

impl core::error::Error for EntityError {}
