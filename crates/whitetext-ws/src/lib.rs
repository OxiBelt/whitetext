//! The WebSocket Protocol (RFC 6455) of whitetext, without I/O.
//!
//! The crate turns the opening handshake and the frames of a WebSocket
//! connection into types and back, for clients and servers; the caller
//! moves the bytes, which makes it usable with any transport and runtime.
//! The high-level API of the `whitetext` crate builds on it.
//!
//! - [`handshake`]: the opening handshake over HTTP/1.1 `Upgrade` (§4) and
//!   over an HTTP/2 extended `CONNECT` (RFC 8441 §5), on the request and
//!   response heads of `whitetext-core`;
//! - [`frame`]: the base framing protocol (§5.2): frame headers, masking
//!   and close frame payloads;
//! - [`conn`]: a connection after the handshake (§5 to §7): messages,
//!   fragments, control frames, UTF-8 checks and the closing handshake,
//!   for clients and servers;
//! - [`uri`]: `ws` and `wss` URIs (§3) and their well-known URIs (RFC
//!   8307);
//! - [`extension`]: the `Sec-WebSocket-Extensions` field (§9.1);
//! - `deflate`, with the `permessage-deflate` feature: the compression
//!   extension `permessage-deflate` (RFC 7692), negotiated in the
//!   handshake and run by [`conn`].
//!
//! The `wss` scheme needs TLS, which the `whitetext` crate brings with its
//! `tls` feature; nothing here depends on the transport.
//!
//! The only extension (§9) is `permessage-deflate`, which sets RSV1 on
//! compressed messages; otherwise the reserved bits of frames stay zero
//! (§5.2). Other extensions are declined.
//! Subprotocols are tokens chosen by the application; their IANA registry
//! (§11.5, with the procedures of RFC 7936) has no bearing on the
//! protocol.
//!
//! Every function that reads peer data returns an error for invalid input
//! and never panics on it.
#![no_std]

extern crate alloc;

pub mod conn;
#[cfg(feature = "permessage-deflate")]
pub mod deflate;
pub mod extension;
pub mod frame;
pub mod handshake;
mod sha1;
pub mod uri;
