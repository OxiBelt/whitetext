//! Compressing HTTP Datagrams
//! (draft-ietf-masque-http-datagram-compression-02), and with `h1`
//! compressed tunnels on Tokio.
//!
//! This module holds everything of `whitetext_core::datagram_compression`,
//! which does the work without I/O, and with `h1` a `CompressedTunnel`: a
//! capsule tunnel of any protocol whose datagrams are compressed, with
//! contexts that it sets up by itself or that the application defines.

#[doc(inline)]
pub use whitetext_core::datagram_compression::*;

#[cfg(feature = "h1")]
mod shared;
#[cfg(feature = "h1")]
mod tunnel;

#[cfg(feature = "h1")]
pub(crate) use shared::Shared;
#[cfg(feature = "h1")]
pub use tunnel::{CompressedEvent, CompressedReceiver, CompressedSender, CompressedTunnel};
