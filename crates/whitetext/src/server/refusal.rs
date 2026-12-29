//! The responses with which a proxy refuses a tunnel.

use whitetext_core::proxy_status::{self, ErrorType, Member};
use whitetext_core::{HeaderName, HeaderValue, Response, ResponseHead, StatusCode, Version};

use crate::body::Body;

/// `status` with no content, closing an HTTP/1.x connection.
pub(super) fn refuse(status: StatusCode, version: Version) -> Response<Body> {
    let mut head = ResponseHead::new(status);
    head.headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(0));
    if matches!(version, Version::Http10 | Version::Http11) {
        head.headers
            .append(HeaderName::CONNECTION, HeaderValue::from_static("close"));
    }
    Response::new(head, Body::empty())
}

/// The recommended status of `error`, with its `Proxy-Status` member.
pub(super) fn failure(name: &str, error: ErrorType, version: Version) -> Response<Body> {
    let mut response = refuse(
        error
            .recommended_status()
            .unwrap_or(StatusCode::BAD_GATEWAY),
        version,
    );
    if let Ok(member) = Member::new(name) {
        let _ = proxy_status::append(response.headers_mut(), &member.with_error(error));
    }
    response
}
