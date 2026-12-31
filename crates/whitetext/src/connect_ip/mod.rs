//! Proxying IP in HTTP (RFC 9484), and with `h1` IP tunnels on Tokio.
//!
//! This module holds everything of `whitetext_core::connect_ip` and, with
//! `h1`, an `IpTunnel`: IP packets in HTTP Datagrams over a `connect-ip`
//! tunnel, with the capsules that assign addresses and advertise routes.
//! The client opens one with `Client::connect_ip`; a server proxies IP with
//! `server::IpProxy` on an `IpNetwork`.
//!
//! The packets come from and go to the application: its own network stack,
//! or a TUN interface of the operating system, which `IpTunnel::relay`
//! joins to the tunnel, and `IpNetwork` to the tunnels of all clients of a
//! proxy, through the `PacketDevice` trait. This crate opens
//! no interface and sets no routes itself, since both need privileges and
//! system calls that differ by platform.

#[doc(inline)]
pub use whitetext_core::connect_ip::*;

#[cfg(all(feature = "h1", feature = "datagram-compression"))]
mod compression;
#[cfg(feature = "h1")]
mod device;
#[cfg(feature = "h1")]
pub(crate) mod driver;
#[cfg(feature = "h1")]
pub(crate) mod network;
#[cfg(feature = "h1")]
mod tunnel;

#[cfg(feature = "h1")]
pub use device::PacketDevice;
#[cfg(feature = "h1")]
pub use network::{IpNetwork, IpNetworkBuilder};
#[cfg(feature = "h1")]
pub use tunnel::{IpEvent, IpReceiver, IpSender, IpTunnel};
