//! Where the frames of a tunnel come from and go to.

use std::future::Future;
use std::io;
use std::sync::Arc;

use whitetext_core::connect_ethernet::DropReason;

/// The longest frame that passes between a tunnel and a [`FrameDevice`],
/// far more than the jumbo frames of common networks have.
pub const MAX_FRAME_LEN: usize = 64 * 1024;

/// A network interface that takes and gives whole Ethernet frames, one per
/// call, from the destination address on and without the Frame Check
/// Sequence: a TAP interface of the operating system (on Linux with
/// `IFF_NO_PI`), or a network stack in the process.
///
/// Both methods take `&self`, since frames go both ways at once.
///
/// ```
/// use std::io;
///
/// use tokio::sync::{Mutex, mpsc};
/// use whitetext::connect_ethernet::FrameDevice;
///
/// /// One end of an interface in memory.
/// struct Memory {
///     incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
///     outgoing: mpsc::Sender<Vec<u8>>,
/// }
///
/// impl FrameDevice for Memory {
///     async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
///         let Some(frame) = self.incoming.lock().await.recv().await else {
///             return Ok(0);
///         };
///         let n = frame.len().min(buf.len());
///         buf[..n].copy_from_slice(&frame[..n]);
///         Ok(n)
///     }
///
///     async fn send(&self, frame: &[u8]) -> io::Result<()> {
///         // Interfaces drop what they have no room for.
///         let _ = self.outgoing.try_send(frame.to_vec());
///         Ok(())
///     }
/// }
/// ```
pub trait FrameDevice: Send + Sync {
    /// Waits for the next frame that the interface sends, writes it to
    /// `buf`, which has [`MAX_FRAME_LEN`] bytes, and returns its length. 0
    /// means that the interface was closed.
    ///
    /// It must be cancel safe: no frame may be lost when the future is
    /// dropped before it completes.
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;

    /// Hands a frame of up to [`MAX_FRAME_LEN`] bytes to the interface. An
    /// error drops this frame only (§7), and the next one waits until the
    /// future completes.
    fn send(&self, frame: &[u8]) -> impl Future<Output = io::Result<()>> + Send;

    /// Learns that a frame from the tunnel was dropped before it got here,
    /// and why, such as to count those that are too large (§9.1). Does
    /// nothing by default. It must not block.
    fn dropped(&self, reason: DropReason) {
        let _ = reason;
    }
}

impl<D: FrameDevice + ?Sized> FrameDevice for &D {
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
        (**self).recv(buf)
    }

    fn send(&self, frame: &[u8]) -> impl Future<Output = io::Result<()>> + Send {
        (**self).send(frame)
    }

    fn dropped(&self, reason: DropReason) {
        (**self).dropped(reason);
    }
}

impl<D: FrameDevice + ?Sized> FrameDevice for Arc<D> {
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
        (**self).recv(buf)
    }

    fn send(&self, frame: &[u8]) -> impl Future<Output = io::Result<()>> + Send {
        (**self).send(frame)
    }

    fn dropped(&self, reason: DropReason) {
        (**self).dropped(reason);
    }
}
