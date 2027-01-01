//! Whether message content has a content coding, for the readers that take
//! none.

use whitetext_core::{HeaderMap, HeaderName};

/// Whether `Content-Encoding` has anything but `identity`, which means no
/// coding although it should not be sent (RFC 9110 §8.4.1).
pub(crate) fn is_encoded(headers: &HeaderMap) -> bool {
    headers
        .get_all(HeaderName::CONTENT_ENCODING)
        .flat_map(|field| field.as_bytes().split(|&b| b == b','))
        .map(<[u8]>::trim_ascii)
        .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case(b"identity"))
}
