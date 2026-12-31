//! Opening Ethernet tunnels through proxies
//! (draft-ietf-masque-connect-ethernet-18).

use whitetext_core::connect_ethernet::{Link, Template, UPGRADE_TOKEN};
use whitetext_core::uri_template::Variables;
use whitetext_core::{HeaderMap, Method, RequestHead, Scheme};

use super::Client;
use crate::capsule::Config;
use crate::connect_ethernet::EthernetTunnel;
use crate::error::{Error, ErrorKind};

impl Client {
    /// Opens an Ethernet tunnel through the proxy of `template`
    /// (draft-ietf-masque-connect-ethernet-18): the expanded template is the
    /// URI of a `connect-ethernet` request that
    /// [`open_tunnel`](Self::open_tunnel) sends, over HTTP/1.1 or an
    /// extended `CONNECT` over HTTP/2. No frame is sent before the proxy
    /// accepted the request.
    ///
    /// Ethernet proxying runs over TLS only (§4), so a template of another
    /// scheme than `https`, or a client without a TLS configuration, fails
    /// with [`ErrorKind::UnsupportedScheme`]. A refusal fails with
    /// [`ErrorKind::TunnelRefused`], whose response may carry
    /// `Proxy-Status`.
    pub async fn connect_ethernet(&self, template: &Template) -> Result<EthernetTunnel, Error> {
        self.connect_ethernet_with(template, &Variables::new(), HeaderMap::new())
            .await
    }

    /// Like [`connect_ethernet`](Self::connect_ethernet), with values for
    /// the variables of the template, such as one that names a VLAN (§9.2),
    /// and with `fields` in the request, such as an `Authorization` field:
    /// proxies should serve authenticated clients only (§10).
    ///
    /// A template that does not expand to a URI with `variables` fails with
    /// [`ErrorKind::InvalidUri`].
    pub async fn connect_ethernet_with(
        &self,
        template: &Template,
        variables: &Variables,
        fields: HeaderMap,
    ) -> Result<EthernetTunnel, Error> {
        if *template.scheme() != Scheme::HTTPS {
            return Err(ErrorKind::UnsupportedScheme.into());
        }
        let uri = template
            .expand_with(variables)
            .map_err(|_| Error::new(ErrorKind::InvalidUri))?;
        let mut head = RequestHead::from_uri(Method::GET, uri);
        for (name, value) in fields.iter() {
            head.headers.append(name.clone(), value.clone());
        }
        let (tunnel, _) = self
            .open_tunnel(head, UPGRADE_TOKEN, Config::default())
            .await?;
        Ok(EthernetTunnel::new(tunnel, Link::new()))
    }
}
