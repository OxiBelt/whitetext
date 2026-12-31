//! What an upload that can go on after an interruption looks at.

use std::time::Duration;

use whitetext_core::{HeaderName, ResponseHead};

use crate::error::{Error, ErrorKind};

/// The longest wait for a `Retry-After` delay.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(60);

/// Whether `error` means that no final response arrived, so that the
/// upload can be resumed.
pub(super) fn is_interruption(error: &Error) -> bool {
    match error.kind() {
        ErrorKind::Io(_)
        | ErrorKind::Http1(_)
        | ErrorKind::ConnectionClosed
        | ErrorKind::Timeout
        | ErrorKind::BodyIncomplete => true,
        #[cfg(feature = "h2")]
        ErrorKind::Http2(_) | ErrorKind::Http2Stream(_) | ErrorKind::Http2Send(_) => true,
        _ => false,
    }
}

/// The seconds of a `Retry-After` field, if it has delay-seconds.
pub(super) fn retry_after(head: &ResponseHead) -> Option<Duration> {
    let value = head.headers.get(HeaderName::RETRY_AFTER)?;
    let seconds = std::str::from_utf8(value.as_bytes()).ok()?.trim();
    let seconds: u64 = seconds.parse().ok()?;
    Some(Duration::from_secs(seconds).min(MAX_RETRY_DELAY))
}
