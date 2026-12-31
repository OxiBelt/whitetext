//! The `Idempotency-Key` request field
//! (draft-ietf-httpapi-idempotency-key-header-09), without I/O.
//!
//! A client that got no answer to a `POST` or `PATCH` cannot tell whether
//! the server acted on it. With a key that is unique to the request, it can
//! send the request again: the resource recognizes the key and does not act
//! twice.
//!
//! ```
//! use whitetext_core::HeaderMap;
//! use whitetext_core::idempotency::IdempotencyKey;
//!
//! let key = IdempotencyKey::new("8e03978e-40d5-43e8-bc93-6894a57f9324")?;
//! let mut headers = HeaderMap::new();
//! key.apply(&mut headers);
//! assert_eq!(
//!     headers.get("idempotency-key").unwrap(),
//!     "\"8e03978e-40d5-43e8-bc93-6894a57f9324\""
//! );
//! assert_eq!(IdempotencyKey::from_headers(&headers), Ok(Some(key)));
//! # Ok::<(), whitetext_core::idempotency::InvalidKey>(())
//! ```
//!
//! The parts of the draft:
//!
//! - [`IdempotencyKey`]: the field (§2.1), and random UUIDs as keys (§2.2);
//! - [`Refusal`]: the error responses (§2.7), with a link to the
//!   [`Documentation`] of the resource;
//! - [`Ledger`]: the keys that a resource has seen, which tells first
//!   requests, retries and concurrent ones apart, and those that reuse a key
//!   for something else (§2.3 to §2.6);
//! - [`Retries`]: when a client sends its request again, as a
//!   [`RetryPolicy`] says.
//!
//! A key is not a credential, but whoever knows the key of another client
//! may be able to read the response to its request (§5). A resource should
//! therefore look keys up together with who sent them, as [`Ledger`] does,
//! and check their format first.

mod key;
mod ledger;
#[cfg(test)]
mod ledger_tests;
mod refusal;
mod retry;
#[cfg(test)]
mod tests;

pub use key::{IdempotencyKey, InvalidKey};
pub use ledger::{Begin, Ledger, Limits, Ticket};
pub use refusal::{Documentation, Refusal};
pub use retry::{Retries, RetryPolicy};
