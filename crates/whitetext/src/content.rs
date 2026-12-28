//! What the `json` and `cbor` modules and those of the JSON patch formats
//! share: why message content could not be read as one of these formats.

use std::fmt;

use whitetext_core::media_type::MediaType;
use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Response, ResponseHead, StatusCode};

use crate::body::Body;
use crate::error::{Error, ErrorKind};

/// A data format: its media type and structured syntax suffix.
pub(crate) struct Format {
    pub(crate) media_type: &'static str,
    /// With the `+`.
    pub(crate) suffix: &'static str,
}

/// Why the content of a message could not be read as JSON or CBOR or as a
/// patch document in JSON; `E` is the error of the format's parser.
#[derive(Debug)]
#[non_exhaustive]
pub enum ReadError<E> {
    /// `Content-Type` is absent, invalid or of another format. Nothing of
    /// the body was read.
    MediaType {
        /// The media type that the reader takes, for `Accept`.
        accept: &'static str,
    },
    /// `Content-Type` is absent, invalid or not that of a patch format which
    /// the reader takes. Nothing of the body was read.
    PatchFormat {
        /// The media types that the reader takes, for `Accept-Patch`.
        accept: &'static str,
    },
    /// `Content-Encoding` names a coding, so the content must be decoded
    /// first (RFC 9110 §8.4). Nothing of the body was read.
    ContentEncoding,
    /// The body failed, or is larger than the limit
    /// ([`ErrorKind::BodyTooLarge`]).
    Body(Error),
    /// The content is not in the format.
    Syntax(E),
}

impl<E> ReadError<E> {
    /// The status with which a server answers a request whose content it
    /// could not read: 415 (Unsupported Media Type) for the wrong media
    /// type or a content coding, 413 (Content Too Large), or 400 (Bad
    /// Request).
    pub fn status(&self) -> StatusCode {
        match self {
            Self::MediaType { .. } | Self::PatchFormat { .. } | Self::ContentEncoding => {
                StatusCode::UNSUPPORTED_MEDIA_TYPE
            }
            Self::Body(e) if matches!(e.kind(), ErrorKind::BodyTooLarge) => {
                StatusCode::CONTENT_TOO_LARGE
            }
            Self::Body(_) | Self::Syntax(_) => StatusCode::BAD_REQUEST,
        }
    }

    /// An empty response with [`status`](Self::status). A 415 tells what
    /// the server takes in `Accept` or `Accept-Encoding` (RFC 9110
    /// §15.5.16), or for patches in `Accept-Patch` (RFC 5789 §2.2).
    pub fn response(&self) -> Response<Body> {
        let mut head = ResponseHead::new(self.status());
        match self {
            Self::MediaType { accept } => {
                let accept = HeaderValue::from_static(accept);
                head.headers.append(HeaderName::ACCEPT, accept);
            }
            Self::PatchFormat { accept } => {
                let accept = HeaderValue::from_static(accept);
                head.headers.append(HeaderName::ACCEPT_PATCH, accept);
            }
            Self::ContentEncoding => {
                let identity = HeaderValue::from_static("identity");
                head.headers.append(HeaderName::ACCEPT_ENCODING, identity);
            }
            Self::Body(_) | Self::Syntax(_) => {}
        }
        Response::new(head, Body::empty())
    }
}

impl<E: fmt::Display> fmt::Display for ReadError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MediaType { accept } | Self::PatchFormat { accept } => {
                write!(f, "the content is not {accept}")
            }
            Self::ContentEncoding => f.write_str("the content has a content coding"),
            Self::Body(e) => e.fmt(f),
            Self::Syntax(e) => e.fmt(f),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for ReadError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::MediaType { .. } | Self::PatchFormat { .. } | Self::ContentEncoding => None,
            Self::Body(e) => Some(e),
            Self::Syntax(e) => Some(e),
        }
    }
}

impl Format {
    /// Whether `Content-Type` is the format's media type or one with its
    /// suffix, with any parameters.
    pub(crate) fn matches(&self, headers: &HeaderMap) -> bool {
        media_type(headers).is_some_and(|media| {
            media.is(self.media_type)
                || media
                    .subtype()
                    .strip_suffix(self.suffix)
                    .is_some_and(|name| !name.is_empty())
        })
    }

    /// Reads content of the format that is at most `limit` bytes long.
    pub(crate) async fn read<E>(
        &self,
        headers: &HeaderMap,
        body: Body,
        limit: usize,
    ) -> Result<Vec<u8>, ReadError<E>> {
        if !self.matches(headers) {
            return Err(ReadError::MediaType {
                accept: self.media_type,
            });
        }
        collect(headers, body, limit).await
    }

    /// Sets `Content-Type` to the format's media type unless `headers` have
    /// one.
    pub(crate) fn label(&self, headers: &mut HeaderMap) {
        if !headers.contains(HeaderName::CONTENT_TYPE) {
            let media_type = HeaderValue::from_static(self.media_type);
            headers.append(HeaderName::CONTENT_TYPE, media_type);
        }
    }
}

/// Reads a patch document of at most `limit` bytes whose `Content-Type` is
/// exactly `accept`: any other type gives the content another meaning.
#[cfg(any(feature = "json-patch", feature = "json-merge-patch"))]
pub(crate) async fn read_patch<E>(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
    accept: &'static str,
) -> Result<Vec<u8>, ReadError<E>> {
    if !media_type(headers).is_some_and(|media| media.is(accept)) {
        return Err(ReadError::PatchFormat { accept });
    }
    collect(headers, body, limit).await
}

/// The media type of `Content-Type`, if there is one such field and it is
/// valid.
pub(crate) fn media_type(headers: &HeaderMap) -> Option<MediaType> {
    let mut fields = headers.get_all(HeaderName::CONTENT_TYPE);
    let (Some(field), None) = (fields.next(), fields.next()) else {
        return None;
    };
    MediaType::try_from(field).ok()
}

/// Reads content without a content coding that is at most `limit` bytes
/// long.
pub(crate) async fn collect<E>(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<Vec<u8>, ReadError<E>> {
    if is_encoded(headers) {
        return Err(ReadError::ContentEncoding);
    }
    if body.length().is_some_and(|len| len > limit as u64) {
        return Err(ReadError::Body(Error::new(ErrorKind::BodyTooLarge)));
    }
    body.collect_limited(limit).await.map_err(ReadError::Body)
}

/// Whether `Content-Encoding` has anything but `identity`, which means no
/// coding although it should not be sent (RFC 9110 §8.4.1).
fn is_encoded(headers: &HeaderMap) -> bool {
    headers
        .get_all(HeaderName::CONTENT_ENCODING)
        .flat_map(|field| field.as_bytes().split(|&b| b == b','))
        .map(<[u8]>::trim_ascii)
        .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case(b"identity"))
}
