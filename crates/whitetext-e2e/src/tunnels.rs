//! The IP proxying scenarios (`tests/e2e/tunnels.py`, RFC 9484).
//!
//! Each end has a TUN interface of the kernel in a container of its own
//! ([`Stack`]).
//!
//! - `ip-server <protocol> <port> <stack>`: `server::IpProxy` with the
//!   default template on an `IpNetwork` whose device is `stack`. It leases
//!   addresses of 192.0.2.0/25 and 2001:db8::/112, routes only
//!   192.0.2.192/26 and 2001:db8:0:0:1::/80, and takes packets of up to
//!   [`MTU`] bytes. Without TLS it expects a proxy in front that ended it.
//! - `ip-client <protocol> <template> <stack>`: asks for
//!   [`PROHIBITED`], which the proxy does not route, then opens a tunnel for
//!   any target and relays it to `stack` until the results of its checks
//!   come. It prints the refusal's status and `Proxy-Status` error, the
//!   HTTP version and the results.

use std::net::IpAddr;
use std::time::Duration;

use whitetext::connect_ip::{
    AddressPool, IpEvent, IpNetwork, IpPrefix, IpTunnel, Scope, ScopeTarget, Template,
};
use whitetext::proxy_status::ProxyStatus;
use whitetext::server::IpProxy;
use whitetext::{Body, ErrorKind, Request, Response, ResponseHead, StatusCode};

use crate::stack::Stack;
use crate::{proxy, transport};

/// The largest packet of the proxy's network.
const MTU: u16 = 1400;
/// The addresses for clients.
const POOLS: [&str; 2] = ["192.0.2.0/25", "2001:db8::/112"];
/// What the proxy routes: a part of the network of `ip_stack.py`.
const ROUTES: [&str; 2] = ["192.0.2.192/26", "2001:db8:0:0:1::/80"];
/// A target that the proxy does not route.
const PROHIBITED: &str = "198.51.100.0/24";
/// How long the client may take.
const TIMEOUT: Duration = Duration::from_secs(60);

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn prefix(prefix: &str) -> Result<IpPrefix, String> {
    let (addr, len) = prefix.split_once('/').ok_or("no prefix length")?;
    let addr: IpAddr = addr.parse().map_err(text)?;
    IpPrefix::new(addr, len.parse().map_err(text)?).map_err(text)
}

async fn not_found(_: Request<Body>) -> Response<Body> {
    Response::new(
        ResponseHead::new(StatusCode::NOT_FOUND),
        Body::full("not found\n"),
    )
}

/// Runs the IP proxy of `protocol` on `port` until it fails.
pub(crate) async fn server(protocol: &str, port: u16, stack: &str) -> Result<(), String> {
    let mut network = IpNetwork::builder().mtu(MTU);
    for pool in POOLS {
        let pool = AddressPool::new(prefix(pool)?);
        network = network.pool(pool).map_err(|e| e.to_string())?;
    }
    let routes = ROUTES
        .map(prefix)
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    let (network, driver) = network
        .routes(routes)
        .build(Stack::connect(stack).await.map_err(text)?);
    // Requests are matched by path and query only.
    let template = Template::parse(&format!(
        "https://whitetext-ip:{port}/.well-known/masque/ip/{{target}}/{{ipproto}}/"
    ))
    .map_err(text)?;
    let service = IpProxy::new(template, network, not_found)
        .name(proxy::ID)
        .allow_cleartext(transport::scheme(protocol) == "http");
    let server = transport::server(protocol)?
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("IP proxy listening on port {port}");
    tokio::select! {
        served = server.serve(service) => served.map_err(text),
        driven = driver => Err(format!("the device ended: {driven:?}")),
    }
}

/// Runs the checks of `stack` through the proxy of `template`.
pub(crate) async fn client(protocol: &str, template: &str, stack: &str) -> Result<String, String> {
    tokio::time::timeout(TIMEOUT, exchange(protocol, template, stack))
        .await
        .map_err(|_| format!("no results within {TIMEOUT:?}"))?
}

async fn exchange(protocol: &str, template: &str, stack: &str) -> Result<String, String> {
    let template = Template::parse(template).map_err(text)?;
    let client = transport::client(protocol)?.build();
    let prohibited = Scope {
        target: ScopeTarget::Prefix(prefix(PROHIBITED)?),
        ipproto: None,
    };
    let refusal = match client.connect_ip(&template, &prohibited).await {
        Ok(_) => return Err(format!("{PROHIBITED} was not refused")),
        Err(error) => match error.into_kind() {
            ErrorKind::TunnelRefused(head) => head,
            other => return Err(format!("{PROHIBITED}: {other:?}")),
        },
    };
    let error = ProxyStatus::from_headers(&refusal.headers)
        .ok()
        .and_then(|status| status.members().first().and_then(|m| m.error()))
        .map_or_else(|| "none".to_owned(), |e| e.as_str().to_owned());

    let mut tunnel = client
        .connect_ip(&template, &Scope::any())
        .await
        .map_err(|error| format!("tunnel refused: {error}"))?;
    let addresses = addresses(&mut tunnel).await?;
    let device = Stack::connect(stack).await.map_err(text)?;
    device.set_up(&addresses.join(" ")).await;
    let relayed = tunnel.relay(&device, |_| {}).await;
    relayed.map_err(|error| format!("the tunnel failed: {error}"))?;
    Ok(format!(
        "{} {error}\n{}\n{}",
        refusal.status.as_u16(),
        transport::version(protocol),
        device.results().ok_or("the proxy ended the tunnel")?
    ))
}

/// The addresses that the proxy assigns, once its routes came too.
async fn addresses(tunnel: &mut IpTunnel) -> Result<Vec<String>, String> {
    loop {
        let event = tunnel.recv().await.ok_or("the proxy ended the tunnel")?;
        if let IpEvent::Routes(_) = event.map_err(text)? {
            let link = tunnel.link();
            let assigned = link.local_addresses().iter();
            return Ok(assigned.map(|a| a.prefix.addr().to_string()).collect());
        }
    }
}
