//! Credentials that a server received over an insecure channel (RFC 10095,
//! BCP 249), without I/O.
//!
//! Anyone on the way of a cleartext request can read and reuse the
//! credentials in it, and a redirect to `https` comes too late. So an API
//! answers each such request the same, whether its credentials are valid or
//! not, and revokes them (§2.4):
//!
//! ```
//! use whitetext_core::credential_protection::{self, Detector};
//! use whitetext_core::{HeaderName, HeaderValue, Method, RequestHead, StatusCode, Uri};
//!
//! let uri = Uri::from_bytes(b"http://api.example/items")?;
//! let mut head = RequestHead::from_uri(Method::GET, uri);
//! let detector = Detector::new().with_field(HeaderName::from_static("x-api-key"));
//! assert!(!detector.detects(&head));
//!
//! let key = HeaderValue::from_static("0a1b2c");
//! head.headers.insert(HeaderName::from_static("x-api-key"), key);
//! assert!(detector.detects(&head));
//! let response = credential_protection::forbidden();
//! assert_eq!(response.status, StatusCode::FORBIDDEN);
//!
//! let exposed: Vec<_> = detector.credentials(&head).collect();
//! assert_eq!(exposed[0].data(), b"0a1b2c");
//! assert!(!exposed[0].is_derived());
//! # Ok::<(), whitetext_core::uri::InvalidUri>(())
//! ```
//!
//! What the RFC asks of each party, and where it is:
//!
//! - Servers tell clients to use TLS only (§2.1): the `hsts` feature. HTTPS
//!   records (RFC 9460) are the DNS operator's to publish.
//! - Servers answer 403 to all cleartext requests with credentials, alike
//!   (§2.4): [`Detector`] and [`forbidden`]. Not listening for cleartext at
//!   all is safer still (§2.2).
//! - Servers revoke what was exposed (§2.4.1), but not as fast as an
//!   attacker who guesses credentials asks them to (§4):
//!   [`Detector::credentials`] and [`RateLimit`].
//! - Cookies that authenticate have the `Secure` attribute (§2.3): the
//!   `cookie` feature writes it.
//! - Clients send no credentials in cleartext (§3): the client of the
//!   `whitetext` crate refuses to.

mod credential;
mod rate_limit;
#[cfg(test)]
mod tests;

pub use credential::{Credential, Detector, Source};
pub use rate_limit::RateLimit;

use crate::{HeaderName, HeaderValue, ResponseHead, StatusCode};

/// The head of the answer to a request that brought credentials over an
/// insecure channel (§2.4): 403 (Forbidden), not to be stored.
///
/// Send it before looking at the credentials: a server MUST NOT let the
/// client see whether they are valid. That includes the time the answer
/// takes.
pub fn forbidden() -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::FORBIDDEN);
    let no_store = HeaderValue::from_static("no-store");
    head.headers.insert(HeaderName::CACHE_CONTROL, no_store);
    head
}
