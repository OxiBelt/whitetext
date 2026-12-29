//! Where the packets of a tunnel come from and go to.

use std::future::Future;
use std::io;
use std::sync::Arc;

/// A network interface that takes and gives whole IP packets, one per
/// call and without any framing: a TUN interface of the operating system
/// (on Linux with `IFF_NO_PI`), or a network stack in the process.
///
/// Both methods take `&self`, since packets go both ways at once.
///
/// ```
/// use std::io;
///
/// use tokio::sync::{Mutex, mpsc};
/// use whitetext::connect_ip::PacketDevice;
///
/// /// One end of an interface in memory.
/// struct Memory {
///     incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
///     outgoing: mpsc::Sender<Vec<u8>>,
/// }
///
/// impl PacketDevice for Memory {
///     async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
///         let Some(packet) = self.incoming.lock().await.recv().await else {
///             return Ok(0);
///         };
///         let n = packet.len().min(buf.len());
///         buf[..n].copy_from_slice(&packet[..n]);
///         Ok(n)
///     }
///
///     async fn send(&self, packet: &[u8]) -> io::Result<()> {
///         // Interfaces drop what they have no room for.
///         let _ = self.outgoing.try_send(packet.to_vec());
///         Ok(())
///     }
/// }
/// ```
pub trait PacketDevice: Send + Sync {
    /// Waits for the next packet that the interface sends, writes it to
    /// `buf`, which is large enough for any packet (65,535 bytes), and
    /// returns its length. 0 means that the interface was closed.
    ///
    /// It must be cancel safe: no packet may be lost when the future is
    /// dropped before it completes.
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;

    /// Hands a packet to the interface. An error drops this packet only.
    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
}

impl<D: PacketDevice + ?Sized> PacketDevice for &D {
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
        (**self).recv(buf)
    }

    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send {
        (**self).send(packet)
    }
}

impl<D: PacketDevice + ?Sized> PacketDevice for Arc<D> {
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
        (**self).recv(buf)
    }

    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send {
        (**self).send(packet)
    }
}
