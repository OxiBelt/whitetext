//! A service that proxies UDP (RFC 9298).

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until};
use whitetext_core::connect_udp::{self, Target, TargetHost, Template, UPGRADE_TOKEN};
use whitetext_core::proxy_status::ErrorType;
use whitetext_core::{Request, Response};

use super::Service;
use super::refusal::{failure, refuse};
use crate::body::Body;
use crate::capsule::{Accept, Config, Upgrade};
use crate::connect_udp::UdpTunnel;
#[cfg(feature = "datagram-compression")]
use crate::datagram_compression::{Compressor, DatagramCompression, Layout};
use crate::error::Error;

#[cfg(feature = "connect-udp-ecn-dscp")]
mod marked;
#[cfg(feature = "connect-udp-ecn-dscp")]
mod socket;

#[cfg(feature = "connect-udp-ecn-dscp")]
pub use marked::{EcnDscp, UdpDirection};

/// The largest UDP payload a proxy reads from its target.
const MAX_PAYLOAD: usize = connect_udp::MAX_UDP_PAYLOAD;
/// How long resolving a target's name may take.
const DNS_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a relay that is ending waits for a payload it is writing to
/// the client, before it aborts the stream instead.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(10);

/// Which destination addresses a [`UdpProxy`] may send to.
type Allow = Arc<dyn Fn(SocketAddr) -> bool + Send + Sync>;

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
    template: Arc<Template>,
    name: String,
    allow: Allow,
    idle_timeout: Option<Duration>,
    config: Config,
    #[cfg(feature = "connect-udp-ecn-dscp")]
    ecn_dscp: Option<EcnDscp>,
    #[cfg(feature = "datagram-compression")]
    compression: Option<DatagramCompression>,
    inner: S,
}

impl<S: fmt::Debug> fmt::Debug for UdpProxy<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpProxy")
            .field("template", &self.template)
            .field("name", &self.name)
            .field("idle_timeout", &self.idle_timeout)
            .field("config", &self.config)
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
        Self {
            template: Arc::new(template),
            name,
            allow: Arc::new(|address: SocketAddr| !is_local(address.ip())),
            idle_timeout: None,
            config: Config::default(),
            #[cfg(feature = "connect-udp-ecn-dscp")]
            ecn_dscp: None,
            #[cfg(feature = "datagram-compression")]
            compression: None,
            inner,
        }
    }

    /// The name of the proxy in `Proxy-Status` members (RFC 9209 §2).
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Which destinations tunnels may go to, replacing the default, which
    /// refuses loopback and link-local addresses. The unspecified,
    /// broadcast and multicast addresses are always refused. `allow` gets
    /// IPv4 addresses as such, never mapped into IPv6.
    pub fn allow(mut self, allow: impl Fn(SocketAddr) -> bool + Send + Sync + 'static) -> Self {
        self.allow = Arc::new(allow);
        self
    }

    /// Closes a tunnel after `timeout` without a payload either way. RFC
    /// 9298 §3.1 asks for at least two minutes; shorter values are taken
    /// as two minutes.
    pub fn idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.idle_timeout = timeout.map(|t| t.max(Duration::from_secs(120)));
        self
    }

    /// The limits of the tunnels' capsules.
    pub fn config(mut self, config: Config) -> Self {
        self.config = config;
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
        self.ecn_dscp = Some(config);
        self
    }

    /// Takes compressed datagrams of clients that ask for it, and
    /// compresses the ones to them
    /// (draft-ietf-masque-http-datagram-compression-02), which is off by
    /// default. It takes out bytes near the start of the payloads that stay
    /// the same, such as the connection ID of QUIC. Payloads that are longer
    /// than a client takes are dropped.
    ///
    /// Each tunnel may hold the contexts of
    /// [`Capabilities::recommended`](crate::datagram_compression::Capabilities::recommended)
    /// in memory, or of what
    /// [`accept`](DatagramCompression::accept) says: with the former, up to
    /// 256 KiB of templates.
    ///
    /// The tunnel of a client that offers to keep the ECN and DSCP bits is
    /// not compressed if the proxy takes that up (method `ecn_dscp` of the
    /// `connect-udp-ecn-dscp` feature): a tunnel uses one of the two.
    #[cfg(feature = "datagram-compression")]
    pub fn datagram_compression(mut self, compression: DatagramCompression) -> Self {
        self.compression = Some(compression);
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
        let template = Arc::clone(&self.template);
        let name = self.name.clone();
        let allow = Arc::clone(&self.allow);
        let idle = self.idle_timeout;
        let config = self.config;
        #[cfg(feature = "connect-udp-ecn-dscp")]
        let ecn_dscp = self.ecn_dscp.clone();
        #[cfg(feature = "datagram-compression")]
        let compression = self.compression;
        async move {
            let request = match route {
                Ok(answer) => return answer.await,
                Err(request) => request,
            };
            let (accept, socket) = match open(request, &template, &name, &allow).await {
                Ok((accept, socket)) => (accept.config(config), socket),
                Err(refusal) => return refusal,
            };
            #[cfg(feature = "connect-udp-ecn-dscp")]
            let socket = match ecn_dscp {
                Some(ecn_dscp) => match ecn_dscp.negotiate(accept.head(), socket) {
                    Ok(relay) => return relay.start(accept, idle),
                    Err(socket) => socket,
                },
                None => socket,
            };
            #[cfg(feature = "datagram-compression")]
            let compressor = compression.map(|c| c.proxy(Layout::Opaque, &accept.head().headers));
            #[cfg_attr(not(feature = "datagram-compression"), expect(unused_mut))]
            let (mut response, upgrade) = accept.accept();
            #[cfg(feature = "datagram-compression")]
            if let Some(compression) = compression {
                compression.offer(Layout::Opaque, &mut response.head.headers);
            }
            let pending = Pending {
                upgrade,
                #[cfg(feature = "datagram-compression")]
                compressor,
            };
            tokio::spawn(relay(pending, socket, idle));
            response
        }
    }
}

/// Checks a `connect-udp` request and opens the socket to its target, or
/// refuses it.
async fn open(
    request: Request<Body>,
    template: &Template,
    name: &str,
    allow: &Allow,
) -> Result<(Accept, UdpSocket), Response<Body>> {
    let version = request.head.version;
    let target = match connect_udp::check_request(&request.head, template) {
        Ok(target) => target,
        Err(error) => return Err(refuse(error.status(), version)),
    };
    let addresses = match tokio::time::timeout(DNS_TIMEOUT, resolve(&target)).await {
        Ok(Ok(addresses)) if !addresses.is_empty() => addresses,
        Ok(_) => return Err(failure(name, ErrorType::DnsError, version)),
        Err(_) => return Err(failure(name, ErrorType::DnsTimeout, version)),
    };
    let Some(address) = addresses
        .into_iter()
        .map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()))
        .find(|a| is_unicast(a) && allow(*a))
    else {
        return Err(failure(name, ErrorType::DestinationIpProhibited, version));
    };
    let socket = match connect(address).await {
        Ok(socket) => socket,
        Err(_) => return Err(failure(name, ErrorType::DestinationIpUnroutable, version)),
    };
    Ok((Accept::read(request, UPGRADE_TOKEN)?, socket))
}

/// The tunnel of a client, once the response is sent.
struct Pending {
    upgrade: Upgrade,
    #[cfg(feature = "datagram-compression")]
    compressor: Option<Compressor>,
}

impl Pending {
    async fn open(self) -> Result<UdpTunnel, Error> {
        let tunnel = self.upgrade.await?;
        #[cfg(feature = "datagram-compression")]
        if let Some(compressor) = self.compressor {
            return Ok(UdpTunnel::with_compression(tunnel, compressor));
        }
        Ok(UdpTunnel::new(tunnel))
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
fn is_unicast(address: &SocketAddr) -> bool {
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
async fn relay(pending: Pending, socket: UdpSocket, idle: Option<Duration>) {
    let Ok(tunnel) = pending.open().await else {
        return;
    };
    let (mut sender, mut receiver) = tunnel.split();
    let start = Instant::now();
    // The time of the last payload either way, in milliseconds from
    // `start`.
    let last = AtomicU64::new(0);
    let touch = || {
        let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        last.store(elapsed, Ordering::Relaxed);
    };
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
                        touch();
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
                let read = tokio::select! {
                    read = socket.recv(&mut buf) => read.map(Some),
                    () = sender.unacknowledged() => Ok(None),
                };
                match read {
                    Ok(read) => {
                        sending.store(true, Ordering::Relaxed);
                        let sent = if let Some(n) = read {
                            touch();
                            sender.send(&buf[..n]).await
                        } else {
                            sender.acknowledge().await
                        };
                        sending.store(false, Ordering::Relaxed);
                        if sent.is_err_and(|error| !is_too_long(&error)) {
                            return End::Abort;
                        }
                        if read.is_some() {
                            touch();
                        }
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
            let Some(idle) = idle else {
                return std::future::pending().await;
            };
            loop {
                let since = Duration::from_millis(last.load(Ordering::Relaxed));
                // A deadline past what `Instant` holds never comes.
                let Some(at) = start.checked_add(since).and_then(|t| t.checked_add(idle)) else {
                    return std::future::pending().await;
                };
                if Instant::now() >= at {
                    return End::Finish;
                }
                sleep_until(at).await;
            }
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

/// Whether a payload was only longer than the client takes.
fn is_too_long(error: &Error) -> bool {
    match error.kind() {
        #[cfg(feature = "datagram-compression")]
        crate::error::ErrorKind::PacketTooLong(_) => true,
        _ => false,
    }
}

/// How a relay ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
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
