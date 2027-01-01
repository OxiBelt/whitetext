//! IP tunnels with compressed datagrams
//! (draft-ietf-masque-http-datagram-compression-02).

use whitetext_core::capsule::Event;
use whitetext_core::connect_ip::Role;
use whitetext_core::datagram_compression::Compressor;

use super::{IpReceiver, IpSender, IpTunnel};
use crate::capsule::Tunnel;
use crate::datagram_compression::Shared;
use crate::error::Error;

impl IpTunnel {
    /// Like [`new`](Self::new), for a tunnel whose ends agreed to compress
    /// its datagrams: `compressor` is for
    /// [`Layout::Ip`](crate::datagram_compression::Layout::Ip) and was made
    /// of the `HTTP-Datagram-Contexts` fields of the request and the
    /// response, as
    /// [`DatagramCompression`](crate::datagram_compression::DatagramCompression)
    /// does.
    ///
    /// Packets are compressed and restored on the way, and pass the same
    /// checks as without compression. Capsules about contexts that break
    /// the rules fail with
    /// [`ErrorKind::DatagramContext`](crate::ErrorKind::DatagramContext).
    pub fn with_compression(tunnel: Tunnel, role: Role, compressor: Compressor) -> Self {
        let mut tunnel = Self::new(tunnel, role);
        let shared = Shared::new(compressor);
        tunnel.sender.compression = Some(shared.clone());
        tunnel.receiver.compression = Some(shared);
        tunnel
    }

    /// The longest packet that the peer takes: see
    /// [`IpSender::peer_mtu`].
    pub fn peer_mtu(&self) -> Option<u64> {
        self.sender.peer_mtu()
    }

    /// Sends the acknowledgements that wait: see
    /// [`IpSender::acknowledge`].
    pub async fn acknowledge(&mut self) -> Result<(), Error> {
        self.sender.acknowledge().await
    }
}

impl IpSender {
    /// The longest packet that the peer takes, if it set a limit with
    /// datagram compression. A longer one fails with
    /// [`ErrorKind::PacketTooLong`](crate::ErrorKind::PacketTooLong) and is
    /// not sent, so an interface whose packets go through the tunnel needs
    /// an MTU no larger than this.
    pub fn peer_mtu(&self) -> Option<u64> {
        self.compression.as_ref()?.peer_mtu()
    }

    /// Sends the acknowledgements of the contexts with which the peer
    /// compresses its datagrams, if any wait. The next packet would send
    /// them too, but the peer compresses nothing until then.
    /// [`IpTunnel::relay`] does so by itself.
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

impl IpReceiver {
    /// What arrived as it was before compression, or `None` if it was only
    /// for the contexts.
    pub(super) fn decompress(&self, next: Result<Event, Error>) -> Result<Option<Event>, Error> {
        match &self.compression {
            Some(compression) => compression.restore(next?),
            None => next.map(Some),
        }
    }
}
