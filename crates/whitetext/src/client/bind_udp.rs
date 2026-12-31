//! Opening bound UDP tunnels through proxies
//! (draft-ietf-masque-connect-udp-listen-16).

use whitetext_core::connect_udp::bind::{
    self, BindScope, Contexts, MAX_DATAGRAM, Role, header_value, is_signaled,
};
use whitetext_core::connect_udp::{Template, UPGRADE_TOKEN};
use whitetext_core::{HeaderMap, HeaderName, Method, RequestHead, ResponseHead};

use super::Client;
use crate::capsule::{Config, Tunnel};
use crate::connect_udp::UdpTunnel;
use crate::connect_udp::bind::{Binding, BoundTunnel, DEFAULT_MAX_CONTEXTS};
use crate::error::{Error, ErrorKind};

impl Client {
    /// Opens a bound UDP tunnel through the UDP proxy of `template`
    /// (draft-ietf-masque-connect-udp-listen-16): one to any number of
    /// peers, which reach this end at
    /// [`public_addresses`](BoundTunnel::public_addresses) of the proxy.
    ///
    /// The request is one for `connect-udp` with `Connect-UDP-Bind: ?1` and
    /// the target `*`, which goes out as with
    /// [`connect_udp`](Self::connect_udp). A proxy that does not serve
    /// bound tunnels should refuse it, which fails with
    /// [`ErrorKind::TunnelRefused`], as does a tunnel that is not bound.
    pub async fn bind_udp(&self, template: &Template) -> Result<BoundTunnel, Error> {
        let scope = BindScope::Any;
        let (tunnel, response) = self
            .request_bind(template, &scope, HeaderMap::new())
            .await?;
        if !is_signaled(&response.headers) {
            return Err(ErrorKind::TunnelRefused(Box::new(response)).into());
        }
        Ok(bound(tunnel, &response, &scope))
    }

    /// Like [`bind_udp`](Self::bind_udp), for `scope` and with `fields` in
    /// the request, such as an `Authorization` field.
    ///
    /// With a target, the client takes a plain tunnel to that target from a
    /// proxy that does not serve bound ones (§2). In a bound tunnel the
    /// target is reached with
    /// [`send_to_target`](BoundTunnel::send_to_target) from the start,
    /// without a context, and may be a name.
    pub async fn bind_udp_with(
        &self,
        template: &Template,
        scope: &BindScope,
        fields: HeaderMap,
    ) -> Result<Binding, Error> {
        let (tunnel, response) = self.request_bind(template, scope, fields).await?;
        if is_signaled(&response.headers) {
            return Ok(Binding::Bound(bound(tunnel, &response, scope)));
        }
        match scope {
            BindScope::Target(_) => Ok(Binding::Plain(UdpTunnel::new(tunnel))),
            BindScope::Any => Err(ErrorKind::TunnelRefused(Box::new(response)).into()),
        }
    }

    /// Asks for a bound tunnel, which the one that opens is if the response
    /// says so.
    async fn request_bind(
        &self,
        template: &Template,
        scope: &BindScope,
        fields: HeaderMap,
    ) -> Result<(Tunnel, ResponseHead), Error> {
        let uri = bind::expand(template, scope).map_err(|_| Error::new(ErrorKind::InvalidUri))?;
        let mut head = RequestHead::from_uri(Method::GET, uri);
        for (name, value) in fields.iter() {
            head.headers.append(name.clone(), value.clone());
        }
        head.headers.remove(HeaderName::CONNECT_UDP_BIND);
        head.headers
            .append(HeaderName::CONNECT_UDP_BIND, header_value());
        let config = Config::default().max_value_len(MAX_DATAGRAM);
        self.open_tunnel(head, UPGRADE_TOKEN, config).await
    }
}

/// The bound tunnel that `response` granted for `scope`.
fn bound(tunnel: Tunnel, response: &ResponseHead, scope: &BindScope) -> BoundTunnel {
    let mut contexts = Contexts::new(Role::Client, scope, DEFAULT_MAX_CONTEXTS);
    if let Some(addresses) = bind::public_addresses(&response.headers) {
        contexts.set_public_addresses(addresses);
    }
    BoundTunnel::new(tunnel, contexts)
}
