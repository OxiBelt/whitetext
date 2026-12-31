//! The IP proxying scenarios (`tests/e2e/tunnels.py`, RFC 9484).
//!
//! whitetext opens no network interface, so each end's packets come from
//! and go to a container with one (`tests/e2e/peer/ip_stack.py`): a TUN
//! interface of the kernel, joined to this peer by UDP datagrams. A
//! datagram is an IP packet, or a message that starts with a letter that no
//! IP version does: `s` and the addresses for the interface, `w` once it
//! has them, `r` and the results of the checks, which end the tunnel.
//!
//! - `ip-server <protocol> <port> <stack>`: `server::IpProxy` with the
//!   default template on an `IpNetwork` whose device is `stack`. It leases
//!   addresses of 192.0.2.0/25 and 2001:db8::/112, routes only
//!   192.0.2.192/26 and 2001:db8:0:0:1::/80, and takes packets of up to
//!   [`MTU`] bytes. Without TLS it expects a proxy in front that ended it.
//!   Its datagrams are compressed for clients that ask for it
//!   (draft-ietf-masque-http-datagram-compression-02).
//! - `ip-client <protocol> <template> <stack>`: asks for
//!   [`PROHIBITED`], which the proxy does not route, then opens a tunnel for
//!   any target and relays it to `stack` until the results of its checks
//!   come. It prints the refusal's status and `Proxy-Status` error, the
//!   HTTP version and the results. With a last argument `compressed`, the
//!   tunnel is, and the line of the version also has the largest packet
//!   that the proxy says it takes, [`COMPRESSED_MTU`].

use std::io;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use tokio::net::UdpSocket;
use whitetext::connect_ip::{
    AddressPool, IpEvent, IpNetwork, IpPrefix, IpTunnel, PacketDevice, Scope, ScopeTarget, Template,
};
use whitetext::datagram_compression::{Capabilities, DatagramCompression, Layout};
use whitetext::proxy_status::ProxyStatus;
use whitetext::server::IpProxy;
use whitetext::{Body, ErrorKind, Request, Response, ResponseHead, StatusCode};

use crate::{proxy, transport};

/// The largest packet of the proxy's network.
const MTU: u16 = 1400;
/// What the proxy offers as the limit of compressed packets: any, since the
/// network reports the larger ones.
const COMPRESSED_MTU: u64 = 65_535;
/// The addresses for clients.
const POOLS: [&str; 2] = ["192.0.2.0/25", "2001:db8::/112"];
/// What the proxy routes: a part of the network of `ip_stack.py`.
const ROUTES: [&str; 2] = ["192.0.2.192/26", "2001:db8:0:0:1::/80"];
/// A target that the proxy does not route.
const PROHIBITED: &str = "198.51.100.0/24";
/// How long the client may take.
const TIMEOUT: Duration = Duration::from_secs(60);
/// How often a message is repeated until its answer.
const REPEAT: Duration = Duration::from_millis(200);

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn prefix(prefix: &str) -> Result<IpPrefix, String> {
    let (addr, len) = prefix.split_once('/').ok_or("no prefix length")?;
    let addr: IpAddr = addr.parse().map_err(text)?;
    IpPrefix::new(addr, len.parse().map_err(text)?).map_err(text)
}

/// A TUN interface in another container.
struct Stack {
    socket: UdpSocket,
    /// The results of its checks, once it sent them.
    results: Mutex<Option<String>>,
}

impl Stack {
    /// The interface of the container at `address`, once its name
    /// resolves.
    async fn connect(address: &str) -> Result<Self, String> {
        let socket = UdpSocket::bind("0.0.0.0:0").await.map_err(text)?;
        socket.connect(address).await.map_err(text)?;
        Ok(Self {
            socket,
            results: Mutex::new(None),
        })
    }

    /// Gives the interface `addresses`.
    async fn set_up(&self, addresses: &[IpAddr]) -> Result<(), String> {
        let mut message = "s".to_owned();
        for address in addresses {
            message.push_str(&format!(" {address}"));
        }
        let mut buf = [0; 2048];
        loop {
            // It may not listen yet.
            let _ = self.socket.send(message.as_bytes()).await;
            let answer = tokio::time::timeout(REPEAT, self.socket.recv(&mut buf)).await;
            match answer {
                Ok(Ok(n)) if n > 0 && buf[0] == b'w' => return Ok(()),
                Ok(Err(_)) => tokio::time::sleep(REPEAT).await,
                _ => {}
            }
        }
    }
}

impl PacketDevice for Stack {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.socket.recv(buf).await {
                Ok(n) if n > 0 && matches!(buf[0] >> 4, 4 | 6) => return Ok(n),
                Ok(n) if n > 0 && buf[0] == b'r' => {
                    let results = String::from_utf8_lossy(&buf[1..n]).into_owned();
                    if let Ok(mut slot) = self.results.lock() {
                        *slot = Some(results);
                    }
                    return Ok(0);
                }
                Ok(_) => {}
                // The container is not there yet, or no longer.
                Err(_) => tokio::time::sleep(REPEAT).await,
            }
        }
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.socket.send(packet).await.map(drop)
    }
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
    let (network, driver) = network.routes(routes).build(Stack::connect(stack).await?);
    // Requests are matched by path and query only.
    let template = Template::parse(&format!(
        "https://whitetext-ip:{port}/.well-known/masque/ip/{{target}}/{{ipproto}}/"
    ))
    .map_err(text)?;
    let service = IpProxy::new(template, network, not_found)
        .name(proxy::ID)
        .allow_cleartext(transport::scheme(protocol) == "http")
        .datagram_compression(DatagramCompression::new().accept(Capabilities {
            mtu: Some(COMPRESSED_MTU),
            ..Capabilities::recommended(Layout::Ip)
        }));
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
pub(crate) async fn client(
    protocol: &str,
    template: &str,
    stack: &str,
    compressed: bool,
) -> Result<String, String> {
    tokio::time::timeout(TIMEOUT, exchange(protocol, template, stack, compressed))
        .await
        .map_err(|_| format!("no results within {TIMEOUT:?}"))?
}

async fn exchange(
    protocol: &str,
    template: &str,
    stack: &str,
    compressed: bool,
) -> Result<String, String> {
    let template = Template::parse(template).map_err(text)?;
    let mut client = transport::client(protocol)?;
    if compressed {
        client = client.datagram_compression(DatagramCompression::new());
    }
    let client = client.build();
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
    let mtu = tunnel.peer_mtu();
    let mtu = mtu.map_or_else(String::new, |mtu| format!(" compressed mtu {mtu}"));
    let device = Stack::connect(stack).await?;
    device.set_up(&addresses).await?;
    let relayed = tunnel.relay(&device, |_| {}).await;
    relayed.map_err(|error| format!("the tunnel failed: {error}"))?;
    let results = device.results.lock().ok().and_then(|mut slot| slot.take());
    Ok(format!(
        "{} {error}\n{}{mtu}\n{}",
        refusal.status.as_u16(),
        transport::version(protocol),
        results.ok_or("the proxy ended the tunnel")?
    ))
}

/// The addresses that the proxy assigns, once its routes came too.
async fn addresses(tunnel: &mut IpTunnel) -> Result<Vec<IpAddr>, String> {
    loop {
        let event = tunnel.recv().await.ok_or("the proxy ended the tunnel")?;
        if let IpEvent::Routes(_) = event.map_err(text)? {
            let link = tunnel.link();
            let assigned = link.local_addresses().iter();
            return Ok(assigned.map(|a| a.prefix.addr()).collect());
        }
    }
}
