//! Compressing the datagrams of tunnels
//! (draft-ietf-masque-http-datagram-compression-02).

use super::Builder;
use crate::datagram_compression::DatagramCompression;

impl Builder {
    /// Offers proxies to compress the datagrams of tunnels
    /// (`Client::connect_ip` and `Client::connect_udp`), which is off by
    /// default: the request says in `HTTP-Datagram-Contexts` what this end
    /// takes, and the response what the proxy does. With a proxy that does
    /// not know the extension, the tunnel works as without, but packets
    /// longer than the `mtu` that this end offered are still dropped.
    ///
    /// Compression takes out what the packets of an IP flow have in common,
    /// their lengths and their checksums; it does not look at their data. Of
    /// UDP payloads it takes out bytes near the start that stay the same,
    /// such as the connection ID of QUIC.
    /// An observer of the encrypted connection sees shorter packets.
    pub fn datagram_compression(mut self, compression: DatagramCompression) -> Self {
        self.config.datagram_compression = Some(compression);
        self
    }
}
