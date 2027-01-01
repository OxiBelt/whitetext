//! Proxying UDP in HTTP (RFC 9298), and with `h1` UDP tunnels on Tokio.
//!
//! This module holds everything of `whitetext_core::connect_udp` and, with
//! `h1`, a `UdpTunnel`: UDP payloads in HTTP Datagrams over a `connect-udp`
//! tunnel. The client opens one with `Client::connect_udp`; a server
//! proxies UDP with `server::UdpProxy`.
//!
//! With the `connect-udp-ecn-dscp` feature, `ecn_dscp` holds the Context IDs
//! that stand for the ECN and DSCP bits of the IP packets, and a
//! `MarkedUdpTunnel` carries UDP payloads with them:
//! `Client::connect_udp_marked` opens one, and
//! `server::UdpProxy::ecn_dscp` serves them.

#[doc(inline)]
pub use whitetext_core::connect_udp::*;

#[cfg(all(feature = "h1", feature = "datagram-compression"))]
mod compression;
#[cfg(all(feature = "h1", feature = "connect-udp-ecn-dscp"))]
mod marked;
#[cfg(feature = "h1")]
mod tunnel;

#[cfg(all(feature = "h1", feature = "connect-udp-ecn-dscp"))]
pub use marked::{MarkedUdpReceiver, MarkedUdpSender, MarkedUdpTunnel};
#[cfg(feature = "h1")]
pub use tunnel::{UdpReceiver, UdpSender, UdpTunnel};
