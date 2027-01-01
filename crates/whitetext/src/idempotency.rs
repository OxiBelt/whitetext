//! The `Idempotency-Key` field
//! (draft-ietf-httpapi-idempotency-key-header-09).
//!
//! This module holds everything of `whitetext_core::idempotency`, which does
//! no I/O, and adds [`random_key`]. With the `h1` feature,
//! `Client::request_idempotent` sends a request with a key until its
//! response arrives, and `server::Idempotent` processes such a request once.
//!
//! ```
//! use whitetext::{HeaderMap, idempotency};
//!
//! let key = idempotency::random_key()?;
//! assert!(key.is_uuid());
//! let mut headers = HeaderMap::new();
//! key.apply(&mut headers);
//! # std::io::Result::Ok(())
//! ```

use std::io;

pub use whitetext_core::idempotency::*;

/// A key that no other request has: a UUID (version 4, §2.2) from random
/// bits of the operating system. Fails if the system has no random numbers
/// to give.
pub fn random_key() -> io::Result<IdempotencyKey> {
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
    Ok(IdempotencyKey::from_random(random))
}
