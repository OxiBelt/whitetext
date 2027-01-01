//! Proxying Ethernet frames in HTTP
//! (draft-ietf-masque-connect-ethernet-18), and with `h1` Ethernet tunnels
//! on Tokio.
//!
//! This module holds everything of `whitetext_core::connect_ethernet` and,
//! with `h1`, an `EthernetTunnel`: Ethernet frames in HTTP Datagrams over a
//! `connect-ethernet` tunnel. The client opens one with
//! `Client::connect_ethernet`; a server proxies Ethernet with
//! `server::EthernetProxy` on a `server::EthernetSegment`.
//!
//! The frames come from and go to the application: its own network stack,
//! or a TAP interface of the operating system, which
//! `EthernetTunnel::relay` joins to the tunnel through the `FrameDevice`
//! trait. This crate opens no interface, since that needs privileges and
//! system calls that differ by platform, and it is no bridge (§7): an
//! interface that joins the tunnel to a segment belongs in a bridge of the
//! operating system, which forwards broadcasts, learns addresses and
//! prevents loops with the Spanning Tree Protocol, whose frames the tunnel
//! carries like any other.

#[doc(inline)]
pub use whitetext_core::connect_ethernet::*;

#[cfg(feature = "h1")]
mod device;
#[cfg(feature = "h1")]
pub(crate) mod driver;
#[cfg(feature = "h1")]
mod tunnel;

#[cfg(feature = "h1")]
pub use device::{FrameDevice, MAX_FRAME_LEN};
#[cfg(feature = "h1")]
pub use tunnel::{EthernetReceiver, EthernetSender, EthernetTunnel};
