//! WebTransport over HTTP/2 (draft-ietf-webtrans-http2-16), and with `h1`
//! sessions on Tokio.
//!
//! A session carries any number of streams, which either end opens, and
//! datagrams on one extended `CONNECT` stream of an HTTP/2 connection. This
//! module has it at four levels:
//!
//! - without I/O, everything of `whitetext_core::webtransport`: the
//!   capsules ([`Decoder`], [`Capsule`]) and on them the state of a
//!   [`Session`], and what `whitetext_h2::webtransport` adds to an HTTP/2
//!   connection;
//! - on Tokio (with `h1`) a `WebTransport`, whose streams implement
//!   `AsyncRead` and `AsyncWrite`. `WebTransport::new` runs a [`Session`]
//!   over any transport, `Client::webtransport` opens one with a request, on
//!   the HTTP/2 connection that the client has to the server, and a service
//!   accepts one with an `Accept` (`server::Builder::webtransport`).
//!
//! Sessions need TLS 1.3, or TLS 1.2 with the extended master secret (§7),
//! and so an `https` URI. The draft has no numbers for its HTTP/2 error
//! codes yet; [`error_code`] tells what stands in for them.

#[doc(inline)]
pub use whitetext_core::webtransport::*;
#[doc(inline)]
pub use whitetext_h2::webtransport::{SessionLimits, error_code};

#[cfg(feature = "h1")]
mod accept;
#[cfg(feature = "h1")]
mod carrier;
#[cfg(feature = "h1")]
mod driver;
#[cfg(feature = "h1")]
mod handle;
#[cfg(feature = "h1")]
mod shared;
#[cfg(feature = "h1")]
mod stream;

#[cfg(feature = "h1")]
pub use accept::{Accept, AllowedOrigins, Upgrade};
#[cfg(feature = "h1")]
pub(crate) use carrier::{Carrier, Link};
#[cfg(feature = "h1")]
pub use handle::WebTransport;
#[cfg(feature = "h1")]
pub use stream::{RecvStream, SendStream};
