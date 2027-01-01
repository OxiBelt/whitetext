//! UDP sockets that read and set the ECN and DSCP bits of their packets.

use std::io;

#[cfg(any(target_os = "linux", target_os = "android"))]
use tokio::io::Interest;
use tokio::net::UdpSocket;
use whitetext_core::connect_udp::ecn_dscp::Marking;

/// A connected UDP socket with the markings of its packets.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Debug)]
pub(super) struct MarkedSocket {
    socket: UdpSocket,
    /// Whether it is an IPv6 socket.
    ipv6: bool,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl MarkedSocket {
    /// Asks the kernel for the markings of what arrives at `socket`. Gives
    /// the socket back if it cannot tell them: the proxy must not use the
    /// extension then (§5.1).
    pub(super) fn new(socket: UdpSocket) -> Result<Self, UdpSocket> {
        use nix::sys::socket::{setsockopt, sockopt};

        let Ok(address) = socket.local_addr() else {
            return Err(socket);
        };
        let ipv6 = address.is_ipv6();
        let set = if ipv6 {
            setsockopt(&socket, sockopt::Ipv6RecvTClass, &true)
        } else {
            setsockopt(&socket, sockopt::IpRecvTos, &true)
        };
        match set {
            Ok(()) => Ok(Self { socket, ipv6 }),
            Err(_) => Err(socket),
        }
    }

    /// Sends a packet with `payload` and `marking`.
    pub(super) async fn send(&self, payload: &[u8], marking: Marking) -> io::Result<()> {
        use std::os::fd::AsRawFd;

        use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};

        let iov = [io::IoSlice::new(payload)];
        let tos = marking.tos();
        let traffic_class = i32::from(tos);
        let control = [if self.ipv6 {
            ControlMessage::Ipv6TClass(&traffic_class)
        } else {
            ControlMessage::Ipv4Tos(&tos)
        }];
        let send = || {
            let socket = self.socket.as_raw_fd();
            Ok(sendmsg::<()>(
                socket,
                &iov,
                &control,
                MsgFlags::empty(),
                None,
            )?)
        };
        self.socket.async_io(Interest::WRITABLE, send).await?;
        Ok(())
    }

    /// Receives a packet: the length of its payload in `buf`, and its
    /// marking. Fails with the ICMP errors that the target causes.
    pub(super) async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Marking)> {
        use std::os::fd::AsRawFd;

        use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};

        let mut control = nix::cmsg_space!(i32);
        let recv = || {
            let mut iov = [io::IoSliceMut::new(buf)];
            let socket = self.socket.as_raw_fd();
            let message = recvmsg::<()>(socket, &mut iov, Some(&mut control), MsgFlags::empty())?;
            let marking = message.cmsgs()?.find_map(|control| match control {
                ControlMessageOwned::Ipv4Tos(tos) => Some(Marking::from_tos(tos)),
                ControlMessageOwned::Ipv6TClass(class) => {
                    u8::try_from(class).ok().map(Marking::from_tos)
                }
                _ => None,
            });
            Ok((message.bytes, marking.unwrap_or_default()))
        };
        // An ICMP error makes the socket fail, but not readable.
        let interest = Interest::READABLE.add(Interest::ERROR);
        self.socket.async_io(interest, recv).await
    }
}

/// Elsewhere the standard library and Tokio cannot read the markings, so
/// there is none, and the proxy does not use the extension (§5.1).
#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[derive(Debug)]
pub(super) enum MarkedSocket {}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl MarkedSocket {
    pub(super) fn new(socket: UdpSocket) -> Result<Self, UdpSocket> {
        Err(socket)
    }

    pub(super) async fn send(&self, _: &[u8], _: Marking) -> io::Result<()> {
        match *self {}
    }

    pub(super) async fn recv(&self, _: &mut [u8]) -> io::Result<(usize, Marking)> {
        match *self {}
    }
}
