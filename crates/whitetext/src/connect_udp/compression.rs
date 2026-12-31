//! UDP tunnels with compressed datagrams
//! (draft-ietf-masque-http-datagram-compression-02).

use whitetext_core::capsule::Event;
use whitetext_core::datagram_compression::Compressor;

use super::{UdpReceiver, UdpSender, UdpTunnel};
use crate::capsule::Tunnel;
use crate::datagram_compression::Shared;
use crate::error::Error;

impl UdpTunnel {
    /// Like [`new`](Self::new), for a tunnel whose ends agreed to compress
    /// its datagrams: `compressor` is for
    /// [`Layout::Opaque`](crate::datagram_compression::Layout::Opaque) and
    /// was made of the `HTTP-Datagram-Contexts` fields of the request and
    /// the response, as
    /// [`DatagramCompression`](crate::datagram_compression::DatagramCompression)
    /// does.
    ///
    /// Payloads are compressed and restored on the way. Capsules about
    /// contexts that break the rules fail with
    /// [`ErrorKind::DatagramContext`](crate::ErrorKind::DatagramContext).
    pub fn with_compression(tunnel: Tunnel, compressor: Compressor) -> Self {
        let mut tunnel = Self::new(tunnel);
        let shared = Shared::new(compressor);
        tunnel.sender.compression = Some(shared.clone());
        tunnel.receiver.compression = Some(shared);
        tunnel
    }

    /// The longest UDP payload that the peer takes: see
    /// [`UdpSender::peer_mtu`].
    pub fn peer_mtu(&self) -> Option<u64> {
        self.sender.peer_mtu()
    }

    /// Sends the acknowledgements that wait: see
    /// [`UdpSender::acknowledge`].
    pub async fn acknowledge(&mut self) -> Result<(), Error> {
        self.sender.acknowledge().await
    }
}

impl UdpSender {
    /// The longest UDP payload that the peer takes, if it set a limit with
    /// datagram compression. A longer one fails with
    /// [`ErrorKind::PacketTooLong`](crate::ErrorKind::PacketTooLong) and is
    /// not sent.
    pub fn peer_mtu(&self) -> Option<u64> {
        self.compression.as_ref()?.peer_mtu()
    }

    /// Sends the acknowledgements of the contexts with which the peer
    /// compresses its datagrams, if any wait. The next payload would send
    /// them too, but the peer compresses nothing until then.
    pub async fn acknowledge(&mut self) -> Result<(), Error> {
        match &self.compression {
            Some(compression) => compression.acknowledge(&mut self.inner).await,
            None => Ok(()),
        }
    }

    /// Waits until there is something to [`acknowledge`](Self::acknowledge),
    /// which is never without compression. It is cancel safe.
    pub fn unacknowledged(&self) -> impl Future<Output = ()> + Send + use<> {
        let compression = self.compression.clone();
        async move {
            match compression {
                Some(compression) => compression.unacknowledged().await,
                None => std::future::pending().await,
            }
        }
    }
}

impl UdpReceiver {
    /// What arrived as it was before compression, or `None` if it was only
    /// for the contexts.
    pub(super) fn decompress(&self, next: Result<Event, Error>) -> Result<Option<Event>, Error> {
        match &self.compression {
            Some(compression) => compression.restore(next?),
            None => next.map(Some),
        }
    }
}
