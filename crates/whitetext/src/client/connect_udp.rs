//! Opening UDP tunnels through proxies (RFC 9298).

use whitetext_core::connect_udp::{Target, Template, UPGRADE_TOKEN};
use whitetext_core::{Method, RequestHead};

use super::Client;
use crate::capsule::Config;
use crate::connect_udp::UdpTunnel;
#[cfg(feature = "datagram-compression")]
use crate::datagram_compression::Layout;
use crate::error::{Error, ErrorKind};

impl Client {
    /// Opens a UDP tunnel to `target` through the UDP proxy of `template`
    /// (RFC 9298): the template expanded for the target is the URI of a
    /// `connect-udp` request that
    /// [`open_tunnel`](Self::open_tunnel) sends, over HTTP/1.1 or an
    /// extended `CONNECT` over HTTP/2, in cleartext or over TLS as the
    /// scheme of the template says. No datagram is sent before the proxy
    /// accepted the request. An `https` template without a TLS
    /// configuration, or a template of another scheme than `http`, fails
    /// with [`ErrorKind::UnsupportedScheme`]; a refusal fails with
    /// [`ErrorKind::TunnelRefused`], whose response may carry
    /// `Proxy-Status`.
    pub async fn connect_udp(
        &self,
        template: &Template,
        target: &Target,
    ) -> Result<UdpTunnel, Error> {
        let uri = template
            .expand(target)
            .map_err(|_| Error::new(ErrorKind::InvalidUri))?;
        #[cfg_attr(not(feature = "datagram-compression"), expect(unused_mut))]
        let mut head = RequestHead::from_uri(Method::GET, uri);
        #[cfg(feature = "datagram-compression")]
        if let Some(compression) = self.inner.config.datagram_compression {
            compression.offer(Layout::Opaque, &mut head.headers);
            let (tunnel, response) = self
                .open_tunnel(head, UPGRADE_TOKEN, Config::default())
                .await?;
            let compressor = compression.client(Layout::Opaque, &response.headers);
            return Ok(UdpTunnel::with_compression(tunnel, compressor));
        }
        let (tunnel, _) = self
            .open_tunnel(head, UPGRADE_TOKEN, Config::default())
            .await?;
        Ok(UdpTunnel::new(tunnel))
    }
}
