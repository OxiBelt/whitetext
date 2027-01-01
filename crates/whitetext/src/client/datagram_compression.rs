//! Compressing the datagrams of tunnels
//! (draft-ietf-masque-http-datagram-compression-02).

use super::Builder;
use crate::datagram_compression::DatagramCompression;

impl Builder {
    /// Offers proxies to compress the datagrams of IP tunnels
    /// ([`Client::connect_ip`](super::Client::connect_ip)), which is off by
    /// default: the request says in `HTTP-Datagram-Contexts` what this end
    /// takes, and the response what the proxy does. With a proxy that does
    /// not know the extension, the tunnel works as without, but packets
    /// longer than the `mtu` that this end offered are still dropped.
    ///
    /// Compression takes out what the packets of a flow have in common,
    /// their lengths and their checksums; it does not look at their data.
    /// An observer of the encrypted connection sees shorter packets.
    pub fn datagram_compression(mut self, compression: DatagramCompression) -> Self {
        self.config.datagram_compression = Some(compression);
        self
    }
}
