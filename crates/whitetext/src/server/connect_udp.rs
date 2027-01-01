//! A service that proxies UDP (RFC 9298).

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
#[cfg(feature = "connect-udp-bind")]
use whitetext_core::connect_udp::bind::{self, BindScope};
use whitetext_core::connect_udp::{self, Target, TargetHost, Template, UPGRADE_TOKEN};
use whitetext_core::proxy_status::ErrorType;
#[cfg(feature = "connect-udp-bind")]
use whitetext_core::{HeaderName, StatusCode};
use whitetext_core::{Request, Response};

use super::Service;
#[cfg(feature = "connect-udp-bind")]
use super::connect_udp_bind::{BindAddresses, Bound, capsule_config};
use super::refusal::{failure, refuse};
use crate::activity::Activity;
use crate::body::Body;
use crate::capsule::{Accept, Config, Upgrade};
use crate::connect_udp::UdpTunnel;

#[cfg(feature = "connect-udp-ecn-dscp")]
mod marked;
#[cfg(feature = "connect-udp-ecn-dscp")]
mod socket;

#[cfg(feature = "connect-udp-ecn-dscp")]
pub use marked::{EcnDscp, UdpDirection};

/// The largest UDP payload a proxy reads from its target.
pub(super) const MAX_PAYLOAD: usize = connect_udp::MAX_UDP_PAYLOAD;
/// How long resolving a target's name may take.
const DNS_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a relay that is ending waits for a payload it is writing to
/// the client, before it aborts the stream instead.
pub(super) const FLUSH_TIMEOUT: Duration = Duration::from_secs(10);

/// Which destination addresses a [`UdpProxy`] may send to.
pub(super) type Allow = Arc<dyn Fn(SocketAddr) -> bool + Send + Sync>;

/// Wraps a [`Service`] so that `connect-udp` requests (RFC 9298) are
/// served as a UDP proxy and the others reach the service.
///
/// A request for `connect-udp` (an HTTP/1.1 `Upgrade` or, with
/// [`Builder::extended_connect`](super::Builder::extended_connect), an
/// HTTP/2 extended `CONNECT`) must match the proxy's [`Template`]: one
/// that breaks §3.2 or §3.4 gets 400, one outside the template 404. The
/// proxy resolves a DNS name before it answers (§3.1), within 10 seconds,
/// takes the first address that [`allow`](Self::allow) accepts (an
/// IPv4-mapped IPv6 address is checked and used as the IPv4 address it
/// maps), and opens a connected UDP socket to it, so that the kernel
/// passes on only packets from the target. Failures get the recommended
/// status with a `Proxy-Status` member (`dns_error`, `dns_timeout`,
/// `destination_ip_prohibited`, `destination_ip_unroutable`), named after
/// the template's host unless [`name`](Self::name) says otherwise. Over
/// HTTP/1.1, every refusal closes the connection, so that bytes a client
/// sent after its request are never read as a request.
///
/// Once the response is sent, the proxy relays UDP payloads both ways,
/// each direction on its own so that a client slow to read does not hold
/// up what it sends, until the client ends its stream, the socket fails
/// (an ICMP error, say, §3.1), or the tunnel is idle for
/// [`idle_timeout`](Self::idle_timeout) if one is set; then it ends the
/// response stream, once a payload it is writing to the client is written
/// (within 10 seconds, or the stream is aborted instead). Payloads too
/// large for the socket are dropped (§3.1), and so are those that arrive
/// from the target while the client has not read the earlier ones and the
/// socket's buffer is full. The socket's
/// don't-fragment bit is the operating system's default, which on Linux is
/// set for UDP when path MTU discovery is on. The ECN and DSCP bits of the
/// packets are lost, unless the `connect-udp-ecn-dscp` feature and its
/// method `ecn_dscp` keep them.
///
/// An open UDP proxy lets anyone reach whatever the server reaches. By
/// default it refuses the server's own loopback and link-local addresses
/// (which include cloud metadata services), but not private networks:
/// restrict the destinations with [`allow`](Self::allow) and the clients
/// with authentication in front of it.
///
/// With the `connect-udp-bind` feature, `bind` makes it serve bound
/// tunnels, to any number of peers, too.
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::connect_udp::Template;
/// use whitetext::server::{Server, UdpProxy};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let template = Template::parse(
///     "http://proxy.example:8080/.well-known/masque/udp/{target_host}/{target_port}/",
/// )?;
/// let proxy = UdpProxy::new(template, |_: Request<Body>| async {
///     Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty())
/// })
/// .allow(|addr| addr.port() == 53 && !addr.ip().is_loopback());
/// // HTTP/1.1 upgrades only; for HTTP/2 add `Builder::extended_connect(true)`.
/// Server::bind("0.0.0.0:8080").await?.serve(proxy).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct UdpProxy<S> {
    proxy: Proxy,
    inner: S,
}

/// The settings of a [`UdpProxy`].
#[derive(Clone)]
struct Proxy {
    template: Arc<Template>,
    name: String,
    allow: Allow,
    idle_timeout: Option<Duration>,
    config: Config,
    #[cfg(feature = "connect-udp-bind")]
    bind: BindAddresses,
    #[cfg(feature = "connect-udp-ecn-dscp")]
    ecn_dscp: Option<EcnDscp>,
}

impl<S: fmt::Debug> fmt::Debug for UdpProxy<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpProxy")
            .field("template", &self.proxy.template)
            .field("name", &self.proxy.name)
            .field("idle_timeout", &self.proxy.idle_timeout)
            .field("config", &self.proxy.config)
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<S> UdpProxy<S> {
    /// Serves `connect-udp` requests that match `template`, and passes
    /// every other request to `inner`. By default every destination but
    /// unspecified, broadcast, multicast, loopback and link-local
    /// addresses is allowed, and tunnels have no idle timeout.
    pub fn new(template: Template, inner: S) -> Self {
        let name = template
            .authority()
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let proxy = Proxy {
            template: Arc::new(template),
            name,
            allow: Arc::new(|address: SocketAddr| !is_local(address.ip())),
            idle_timeout: None,
            config: Config::default(),
            #[cfg(feature = "connect-udp-bind")]
            bind: BindAddresses::new(),
            #[cfg(feature = "connect-udp-ecn-dscp")]
            ecn_dscp: None,
        };
        Self { proxy, inner }
    }

    /// The name of the proxy in `Proxy-Status` members (RFC 9209 §2).
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.proxy.name = name.into();
        self
    }

    /// Which destinations tunnels may go to, replacing the default, which
    /// refuses loopback and link-local addresses. The unspecified,
    /// broadcast and multicast addresses are always refused. `allow` gets
    /// IPv4 addresses as such, never mapped into IPv6.
    pub fn allow(mut self, allow: impl Fn(SocketAddr) -> bool + Send + Sync + 'static) -> Self {
        self.proxy.allow = Arc::new(allow);
        self
    }

    /// Closes a tunnel after `timeout` without a payload either way. RFC
    /// 9298 §3.1 asks for at least two minutes; shorter values are taken
    /// as two minutes.
    pub fn idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.proxy.idle_timeout = timeout.map(|t| t.max(Duration::from_secs(120)));
        self
    }

    /// The limits of the tunnels' capsules.
    pub fn config(mut self, config: Config) -> Self {
        self.proxy.config = config;
        self
    }

    /// Serves bound tunnels (draft-ietf-masque-connect-udp-listen-16) on
    /// `addresses`, which are off by default: a request with
    /// `Connect-UDP-Bind: ?1` then gets a port of its own on each address,
    /// from which its client exchanges packets with any number of peers,
    /// or with all.
    ///
    /// [`allow`](Self::allow) has a say in every peer, whichever side sends
    /// first. Without it, clients can reach whatever the server reaches but
    /// loopback and link-local addresses, from an address that others may
    /// trust, and be reached there: serve authenticated clients only. The
    /// other settings apply to bound tunnels too, except those of the
    /// `connect-udp-ecn-dscp` feature: bound tunnels lose the ECN and DSCP
    /// bits.
    ///
    /// A request for a target of an IP version without an address here gets
    /// a plain tunnel. When no port is free, the request fails with
    /// `connection_limit_reached`, and with `proxy_internal_error` when an
    /// address cannot be listened on. A request marked as sent in TLS early
    /// data gets 425 (Too Early).
    #[cfg(feature = "connect-udp-bind")]
    pub fn bind(mut self, addresses: BindAddresses) -> Self {
        self.proxy.bind = addresses;
        self
    }

    /// Keeps the ECN and DSCP bits of the packets in both directions for
    /// clients that offer to
    /// (draft-ietf-masque-connect-udp-ecn-dscp-02), as `config` says. Other
    /// clients get tunnels without them.
    ///
    /// The proxy reads the bits of the packets on Linux and Android only.
    /// On other systems this has no effect, since a proxy that cannot read
    /// them must not take up the extension (§5.1).
    #[cfg(feature = "connect-udp-ecn-dscp")]
    pub fn ecn_dscp(mut self, config: EcnDscp) -> Self {
        self.proxy.ecn_dscp = Some(config);
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Service> Service for UdpProxy<S> {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let route = if connect_udp::is_connect_udp(&request.head) {
            Err(request)
        } else {
            Ok(self.inner.call(request))
        };
        let proxy = self.proxy.clone();
        async move {
            match route {
                Ok(answer) => answer.await,
                Err(request) => proxy.answer(request).await,
            }
        }
    }
}

impl Proxy {
    /// Answers a `connect-udp` request and starts its relay.
    async fn answer(&self, request: Request<Body>) -> Response<Body> {
        #[cfg(feature = "connect-udp-bind")]
        if self.bind.is_enabled() && bind::is_signaled(&request.head.headers) {
            return self.answer_bind(request).await;
        }
        let version = request.head.version;
        let target = match connect_udp::check_request(&request.head, &self.template) {
            Ok(target) => target,
            Err(error) => return refuse(error.status(), version),
        };
        match self.find(&target).await {
            Ok(addresses) => self.open_plain(request, addresses[0]).await,
            Err(error) => failure(&self.name, error, version),
        }
    }

    /// The addresses of `target` that tunnels may go to, at least one.
    async fn find(&self, target: &Target) -> Result<Vec<SocketAddr>, ErrorType> {
        let mut addresses = match tokio::time::timeout(DNS_TIMEOUT, resolve(target)).await {
            Ok(Ok(addresses)) if !addresses.is_empty() => addresses,
            Ok(_) => return Err(ErrorType::DnsError),
            Err(_) => return Err(ErrorType::DnsTimeout),
        };
        for address in &mut addresses {
            *address = SocketAddr::new(address.ip().to_canonical(), address.port());
        }
        addresses.retain(|a| is_unicast(a) && (self.allow)(*a));
        if addresses.is_empty() {
            return Err(ErrorType::DestinationIpProhibited);
        }
        Ok(addresses)
    }

    /// Opens a tunnel to `address`.
    async fn open_plain(&self, request: Request<Body>, address: SocketAddr) -> Response<Body> {
        let version = request.head.version;
        let socket = match connect(address).await {
            Ok(socket) => socket,
            Err(_) => return failure(&self.name, ErrorType::DestinationIpUnroutable, version),
        };
        let accept = match Accept::read(request, UPGRADE_TOKEN) {
            Ok(accept) => accept.config(self.config),
            Err(refusal) => return refusal,
        };
        #[cfg(feature = "connect-udp-ecn-dscp")]
        let socket = match &self.ecn_dscp {
            Some(ecn_dscp) => match ecn_dscp.clone().negotiate(accept.head(), socket) {
                Ok(relay) => return relay.start(accept, self.idle_timeout),
                Err(socket) => socket,
            },
            None => socket,
        };
        let (response, upgrade) = accept.accept();
        tokio::spawn(relay(upgrade, socket, self.idle_timeout));
        response
    }

    /// Answers a request for a bound tunnel, and starts its relay.
    #[cfg(feature = "connect-udp-bind")]
    async fn answer_bind(&self, request: Request<Body>) -> Response<Body> {
        let version = request.head.version;
        // Each replay would open a tunnel (RFC 8470 §5.2).
        if request.head.headers.contains(HeaderName::EARLY_DATA) {
            return refuse(StatusCode::TOO_EARLY, version);
        }
        let scope = match bind::check_request(&request.head, &self.template) {
            Ok(scope) => scope,
            Err(error) => return refuse(error.status(), version),
        };
        let mut target = None;
        if let BindScope::Target(wanted) = &scope {
            let addresses = match self.find(wanted).await {
                Ok(addresses) => addresses,
                Err(error) => return failure(&self.name, error, version),
            };
            target = addresses.iter().copied().find(|a| self.bind.has_family(a));
            if target.is_none() {
                return self.open_plain(request, addresses[0]).await;
            }
        }
        let sockets = match self.bind.open().await {
            Ok(sockets) => sockets,
            Err(error) => return failure(&self.name, error, version),
        };
        let accept = match Accept::read(request, UPGRADE_TOKEN) {
            Ok(accept) => accept.config(capsule_config(self.config)),
            Err(refusal) => return refusal,
        };
        let (mut response, upgrade) = accept.accept();
        sockets.announce(&mut response.head);
        let bound = Bound {
            scope,
            target,
            sockets,
            allow: Arc::clone(&self.allow),
            limit: self.bind.limit(),
            idle: self.idle_timeout,
        };
        tokio::spawn(bound.serve(upgrade));
        response
    }
}

async fn resolve(target: &Target) -> io::Result<Vec<SocketAddr>> {
    if let Some(address) = target.socket_addr() {
        return Ok(vec![address]);
    }
    let TargetHost::Name(host) = &target.host else {
        return Ok(Vec::new());
    };
    Ok(tokio::net::lookup_host((host.as_str(), target.port))
        .await?
        .collect())
}

/// Whether `ip` is a loopback or link-local address of the server's own.
fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unicast_link_local(),
    }
}

/// Whether `address` can be a UDP tunnel's single peer.
pub(super) fn is_unicast(address: &SocketAddr) -> bool {
    let ip = address.ip();
    !ip.is_unspecified()
        && !ip.is_multicast()
        && match address {
            SocketAddr::V4(v4) => !v4.ip().is_broadcast(),
            SocketAddr::V6(_) => true,
        }
}

/// A UDP socket connected to `address`.
async fn connect(address: SocketAddr) -> io::Result<UdpSocket> {
    let local = match address {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(address).await?;
    Ok(socket)
}

/// Relays UDP payloads between the tunnel and the socket, each direction
/// on its own, until either ends or the tunnel is idle for `idle`.
async fn relay(upgrade: Upgrade, socket: UdpSocket, idle: Option<Duration>) {
    let Ok(tunnel) = upgrade.await else {
        return;
    };
    let (mut sender, mut receiver) = UdpTunnel::new(tunnel).split();
    let activity = Activity::new();
    // Whether a payload is being written to the client, and whether the
    // relay is ending: a write cut short would leave part of a capsule on
    // the stream, which must then be aborted rather than finished.
    let sending = AtomicBool::new(false);
    let stop = AtomicBool::new(false);
    let end = {
        let outgoing = async {
            loop {
                match receiver.recv().await {
                    Some(Ok(payload)) => {
                        activity.touch();
                        if let Err(error) = socket.send(&payload).await
                            && is_fatal(&error)
                        {
                            return End::Finish;
                        }
                    }
                    // The client ended its stream.
                    None => return End::Finish,
                    // A malformed stream: abort it (RFC 9298 §5).
                    Some(Err(_)) => return End::Abort,
                }
            }
        };
        let incoming = async {
            let mut buf = vec![0; MAX_PAYLOAD];
            loop {
                match socket.recv(&mut buf).await {
                    Ok(n) => {
                        activity.touch();
                        sending.store(true, Ordering::Relaxed);
                        let sent = sender.send(&buf[..n]).await;
                        sending.store(false, Ordering::Relaxed);
                        if sent.is_err() {
                            return End::Abort;
                        }
                        activity.touch();
                        if stop.load(Ordering::Relaxed) {
                            return End::Finish;
                        }
                    }
                    Err(error) if is_fatal(&error) => return End::Finish,
                    Err(_) => {}
                }
            }
        };
        let expiry = async {
            activity.expire(idle).await;
            End::Finish
        };
        tokio::pin!(outgoing, incoming, expiry);
        let end = tokio::select! {
            end = &mut outgoing => end,
            end = &mut incoming => end,
            end = &mut expiry => end,
        };
        // `incoming` is still running unless it ended the relay. If it is
        // writing, let that write complete before finishing.
        if end == End::Finish && sending.load(Ordering::Relaxed) {
            stop.store(true, Ordering::Relaxed);
            tokio::time::timeout(FLUSH_TIMEOUT, &mut incoming)
                .await
                .unwrap_or(End::Abort)
        } else {
            end
        }
    };
    // The socket is no longer usable, or the tunnel is done: close the
    // request stream (§3.1).
    if end == End::Finish {
        let _ = sender.finish().await;
    }
}

/// How a relay ends.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    /// Close the response stream.
    Finish,
    /// Drop it without closing, which aborts it.
    Abort,
}

/// Whether a socket error means the socket is no longer usable (§3.1),
/// rather than that one datagram was not sent (too large, say).
fn is_fatal(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NotConnected
    )
}
