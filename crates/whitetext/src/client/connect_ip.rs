//! Opening IP tunnels through proxies (RFC 9484).

use whitetext_core::connect_ip::{Role, Scope, Template, UPGRADE_TOKEN};
use whitetext_core::{HeaderMap, Method, RequestHead, Scheme};

use super::Client;
use crate::capsule::Config;
use crate::connect_ip::IpTunnel;
#[cfg(feature = "datagram-compression")]
use crate::datagram_compression::Layout;
use crate::error::{Error, ErrorKind};

impl Client {
    /// Opens an IP tunnel for `scope` through the IP proxy of `template`
    /// (RFC 9484): the template expanded for the scope is the URI of a
    /// `connect-ip` request that [`open_tunnel`](Self::open_tunnel) sends,
    /// over HTTP/1.1 or an extended `CONNECT` over HTTP/2. No packet is
    /// sent before the proxy accepted the request.
    ///
    /// IP proxying runs over TLS only (§4), so a template of another scheme
    /// than `https`, or a client without a TLS configuration, fails with
    /// [`ErrorKind::UnsupportedScheme`]. A scope that the template has no
    /// variable for fails with [`ErrorKind::InvalidUri`], and a refusal
    /// with [`ErrorKind::TunnelRefused`], whose response may carry
    /// `Proxy-Status`.
    pub async fn connect_ip(&self, template: &Template, scope: &Scope) -> Result<IpTunnel, Error> {
        self.connect_ip_with(template, scope, HeaderMap::new())
            .await
    }

    /// Like [`connect_ip`](Self::connect_ip), with `fields` in the request,
    /// such as an `Authorization` field: proxies should serve authenticated
    /// clients only (§11).
    pub async fn connect_ip_with(
        &self,
        template: &Template,
        scope: &Scope,
        fields: HeaderMap,
    ) -> Result<IpTunnel, Error> {
        if *template.scheme() != Scheme::HTTPS {
            return Err(ErrorKind::UnsupportedScheme.into());
        }
        let uri = template
            .expand(scope)
            .map_err(|_| Error::new(ErrorKind::InvalidUri))?;
        let mut head = RequestHead::from_uri(Method::GET, uri);
        for (name, value) in fields.iter() {
            head.headers.append(name.clone(), value.clone());
        }
        #[cfg(feature = "datagram-compression")]
        if let Some(compression) = self.inner.config.datagram_compression {
            compression.offer(Layout::Ip, &mut head.headers);
            let (tunnel, response) = self
                .open_tunnel(head, UPGRADE_TOKEN, Config::default())
                .await?;
            let compressor = compression.client(Layout::Ip, &response.headers);
            return Ok(IpTunnel::with_compression(tunnel, Role::Client, compressor));
        }
        let (tunnel, _) = self
            .open_tunnel(head, UPGRADE_TOKEN, Config::default())
            .await?;
        Ok(IpTunnel::new(tunnel, Role::Client))
    }
}
