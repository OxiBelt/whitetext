//! Bound UDP proxying (draft-ietf-masque-connect-udp-listen-16), and with
//! `h1` bound UDP tunnels on Tokio.
//!
//! This module holds everything of `whitetext_core::connect_udp::bind` and,
//! with `h1`, a `BoundTunnel`: a UDP tunnel to any number of hosts, which
//! reach the client at a public address of the proxy. The client opens one
//! with `Client::bind_udp`; `server::UdpProxy::bind` serves them.

#[doc(inline)]
pub use whitetext_core::connect_udp::bind::*;

#[cfg(feature = "h1")]
mod tunnel;

#[cfg(feature = "h1")]
pub use tunnel::{
    Binding, BoundEvent, BoundReceiver, BoundSender, BoundTunnel, DEFAULT_MAX_CONTEXTS,
};
