//! Opening UDP tunnels through proxies (RFC 9298).

#[cfg(feature = "connect-udp-ecn-dscp")]
use whitetext_core::HeaderName;
#[cfg(feature = "connect-udp-ecn-dscp")]
use whitetext_core::connect_udp::ecn_dscp::Contexts;
use whitetext_core::connect_udp::{Target, Template, UPGRADE_TOKEN};
use whitetext_core::{Method, RequestHead};

use super::Client;
use crate::capsule::Config;
#[cfg(feature = "connect-udp-ecn-dscp")]
use crate::connect_udp::MarkedUdpTunnel;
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

    /// Opens a UDP tunnel as [`connect_udp`](Self::connect_udp) does, whose
    /// payloads keep the ECN and DSCP bits of their IP packets
    /// (draft-ietf-masque-connect-udp-ecn-dscp-02). `contexts` are those of
    /// a [client](Contexts::client), which the request offers.
    ///
    /// If the proxy does not support the extension, the tunnel opens
    /// without it: see
    /// [`MarkedUdpTunnel::is_enabled`]. If it answers with an invalid
    /// `ECN-DSCP-Context-ID` field, the call fails with
    /// [`ErrorKind::EcnDscp`].
    ///
    /// The datagrams of these tunnels are not compressed, whatever
    /// `Builder::datagram_compression` says.
    #[cfg(feature = "connect-udp-ecn-dscp")]
    pub async fn connect_udp_marked(
        &self,
        template: &Template,
        target: &Target,
        mut contexts: Contexts,
    ) -> Result<MarkedUdpTunnel, Error> {
        let uri = template
            .expand(target)
            .map_err(|_| Error::new(ErrorKind::InvalidUri))?;
        let mut head = RequestHead::from_uri(Method::GET, uri);
        head.headers
            .append(HeaderName::ECN_DSCP_CONTEXT_ID, contexts.field_value());
        let (tunnel, response) = self
            .open_tunnel(head, UPGRADE_TOKEN, Config::default())
            .await?;
        contexts.accept(&response.headers)?;
        Ok(MarkedUdpTunnel::new(tunnel, contexts))
    }
}
