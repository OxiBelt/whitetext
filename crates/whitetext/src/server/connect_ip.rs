//! A service that proxies IP (RFC 9484).

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use whitetext_core::connect_ip::{
    self, IcmpError, PacketInfo, Role, ScopeTarget, Template, UPGRADE_TOKEN, echo_reply,
    icmp_error, is_mtu_probe_reply, mtu_probe, parse_packet,
};
use whitetext_core::proxy_status::ErrorType;
use whitetext_core::{HeaderName, Request, Response, StatusCode};

use super::Service;
use super::refusal::{failure, refuse};
use crate::activity::Activity;
use crate::body::Body;
use crate::capsule::{Accept, Config, Upgrade};
use crate::connect_ip::driver::{self, CONTROL_QUEUE, End, Outgoing, RateLimit, to_link};
use crate::connect_ip::network::{AttachError, Attachment};
use crate::connect_ip::{IpEvent, IpNetwork, IpReceiver, IpTunnel};
#[cfg(feature = "datagram-compression")]
use crate::datagram_compression::{Compressor, DatagramCompression, Layout};
use crate::error::{Error, ErrorKind};
use crate::tls::TlsInfo;

/// How long resolving a target's name may take.
const DNS_TIMEOUT: Duration = Duration::from_secs(10);
/// How many MTU probes a client may leave without an answer, and the time
/// between them.
const PROBES: u16 = 10;
const PROBE_INTERVAL: Duration = Duration::from_secs(3);
/// How long a client may take to read its first addresses and routes.
const BEGIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Wraps a [`Service`] so that `connect-ip` requests (RFC 9484) are served
/// as an IP proxy on an [`IpNetwork`] and the others reach the service.
///
/// A request for `connect-ip` (an HTTP/1.1 `Upgrade` or, with
/// [`Builder::extended_connect`](super::Builder::extended_connect), an
/// HTTP/2 extended `CONNECT`) has to come over TLS (§4) and match the
/// proxy's [`Template`]: one in cleartext gets 403, one that breaks §4.2,
/// §4.4 or §4.6 gets 400, one outside the template 404. A DNS name as the
/// target is resolved before the answer (§4.1), within 10 seconds. The
/// proxy refuses a scope that the network has no routes in, or a protocol
/// number of an IPv6 extension header (§4.8). Failures have a
/// `Proxy-Status` member (`dns_error`, `dns_timeout`,
/// `destination_ip_prohibited`, `http_request_denied`,
/// `connection_limit_reached`, `destination_unavailable`), named after the
/// template's host unless [`name`](Self::name) says otherwise. Over
/// HTTP/1.1, every refusal closes the connection.
///
/// Once the response is sent, the client gets an address of each IP
/// version that the scope and the network have, and the routes within the
/// scope: to the resolved addresses of a name, to the part of a prefix that
/// the network routes, or to all of them. Requests for addresses are
/// answered as the network's pools allow. Packets go both ways as long as
/// they fit these: only from the client's addresses, only along its
/// routes, and only of the scope's protocol or ICMP. Others are dropped,
/// and the client learns why from ICMP errors at a limited rate (§7.2.1).
///
/// A client with an IPv6 address must answer an echo request to `ff02::1`
/// as large as the IPv6 minimum MTU, or its tunnel ends after 30 seconds
/// (§7.2): see [`verify_mtu`](Self::verify_mtu).
///
/// An open IP proxy sends whatever its clients like under the proxy's
/// name, so serve authenticated clients only (§11): with a client
/// certificate, or with a service such as `RequireBasic` around this one.
///
/// ```no_run
/// # async fn run(
/// #     tls: whitetext::tls::browntls::ServerConfig,
/// #     network: whitetext::connect_ip::IpNetwork,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::connect_ip::Template;
/// use whitetext::server::{IpProxy, Server};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let template = Template::parse(
///     "https://proxy.example/.well-known/masque/ip/{target}/{ipproto}/",
/// )?;
/// let proxy = IpProxy::new(template, network, |_: Request<Body>| async {
///     Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty())
/// });
/// // HTTP/1.1 upgrades only; for HTTP/2 add `Builder::extended_connect(true)`.
/// let server = Server::builder().tls(tls).bind("0.0.0.0:443").await?;
/// server.serve(proxy).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct IpProxy<S> {
    proxy: Arc<Proxy>,
    inner: S,
}

#[derive(Clone, Debug)]
struct Proxy {
    template: Template,
    network: IpNetwork,
    name: String,
    allow_cleartext: bool,
    verify_mtu: bool,
    idle_timeout: Option<Duration>,
    #[cfg(feature = "datagram-compression")]
    compression: Option<DatagramCompression>,
}

impl<S: fmt::Debug> fmt::Debug for IpProxy<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpProxy")
            .field("proxy", &self.proxy)
            .field("inner", &self.inner)
            .finish()
    }
}

impl<S> IpProxy<S> {
    /// Serves `connect-ip` requests that match `template` on `network`,
    /// and passes every other request to `inner`.
    pub fn new(template: Template, network: IpNetwork, inner: S) -> Self {
        let host = template.authority().host();
        let name = host.trim_start_matches('[').trim_end_matches(']');
        let proxy = Proxy {
            name: name.to_owned(),
            template,
            network,
            allow_cleartext: false,
            verify_mtu: true,
            idle_timeout: None,
            #[cfg(feature = "datagram-compression")]
            compression: None,
        };
        Self {
            proxy: Arc::new(proxy),
            inner,
        }
    }

    /// The name of the proxy in `Proxy-Status` members (RFC 9209 §2).
    pub fn name(mut self, name: impl Into<String>) -> Self {
        Arc::make_mut(&mut self.proxy).name = name.into();
        self
    }

    /// Whether to serve requests that came in cleartext, which it does not
    /// by default, since IP proxying must run over TLS or an equivalent
    /// (§4). Only for a server behind a proxy that ends the TLS
    /// connections, on a network where nobody else reaches it.
    pub fn allow_cleartext(mut self, allow: bool) -> Self {
        Arc::make_mut(&mut self.proxy).allow_cleartext = allow;
        self
    }

    /// Whether to check that the tunnel of a client with an IPv6 address
    /// carries packets of 1280 bytes, and to end it when 10 echo requests,
    /// 3 seconds apart, get no answer. That is on by default: a router has
    /// to make sure of it (§7.2). Turn it off only if clients cannot answer
    /// and no intermediary between them and this proxy may use HTTP/3
    /// datagrams, whose size is limited; HTTP/1.1 and HTTP/2 carry packets
    /// of any size.
    pub fn verify_mtu(mut self, verify: bool) -> Self {
        Arc::make_mut(&mut self.proxy).verify_mtu = verify;
        self
    }

    /// Ends a tunnel after `timeout` without a packet either way (§4.1);
    /// `None`, the default, never does.
    pub fn idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        Arc::make_mut(&mut self.proxy).idle_timeout = timeout;
        self
    }

    /// Takes compressed datagrams of clients that ask for it, and
    /// compresses the ones to them
    /// (draft-ietf-masque-http-datagram-compression-02), which is off by
    /// default. Packets pass the same checks as without. Those that are
    /// longer than a client takes are dropped; ICMP tells their sender the
    /// client's MTU, unless they are IPv4 packets that a router may
    /// fragment, which this proxy does not.
    ///
    /// Each tunnel may hold the contexts of
    /// [`Capabilities::recommended`](crate::datagram_compression::Capabilities::recommended)
    /// in memory, or of what
    /// [`accept`](DatagramCompression::accept) says: with the former, up to
    /// 256 KiB of templates.
    #[cfg(feature = "datagram-compression")]
    pub fn datagram_compression(mut self, compression: DatagramCompression) -> Self {
        Arc::make_mut(&mut self.proxy).compression = Some(compression);
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Service> Service for IpProxy<S> {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let route = if connect_ip::is_connect_ip(&request.head) {
            Err(request)
        } else {
            Ok(self.inner.call(request))
        };
        let proxy = Arc::clone(&self.proxy);
        async move {
            match route {
                Ok(answer) => answer.await,
                Err(request) => proxy.answer(request).await,
            }
        }
    }
}

impl Proxy {
    /// Answers a `connect-ip` request and starts its tunnel.
    async fn answer(&self, request: Request<Body>) -> Response<Body> {
        let version = request.head.version;
        let fail = |error| failure(&self.name, error, version);
        if !self.allow_cleartext && TlsInfo::for_request(&request).is_none() {
            return fail(ErrorType::HttpRequestDenied);
        }
        // Each replay of a request in TLS early data, which only a proxy in
        // front can have accepted, would open a tunnel (RFC 8470 §5.2).
        if request.head.headers.contains(HeaderName::EARLY_DATA) {
            return refuse(StatusCode::TOO_EARLY, version);
        }
        let scope = match connect_ip::check_request(&request.head, &self.template) {
            Ok(scope) => scope,
            Err(error) => return refuse(error.status(), version),
        };
        // A route for protocol 0 would be one for all protocols, and no
        // packet counts as one of an extension header (§4.8).
        if scope.ipproto.is_some_and(is_extension_header) {
            return fail(ErrorType::HttpRequestDenied);
        }
        let mut resolved = Vec::new();
        if let ScopeTarget::Name(name) = &scope.target {
            resolved = match tokio::time::timeout(DNS_TIMEOUT, resolve(name)).await {
                Ok(Ok(addresses)) if !addresses.is_empty() => addresses,
                Ok(_) => return fail(ErrorType::DnsError),
                Err(_) => return fail(ErrorType::DnsTimeout),
            };
        }
        let attachment = match self.network.attach(&scope, &resolved) {
            Ok(attachment) => attachment,
            Err(AttachError::Prohibited) => return fail(ErrorType::DestinationIpProhibited),
            Err(AttachError::NoAddress) => return fail(ErrorType::ConnectionLimitReached),
            Err(AttachError::Closed) => return fail(ErrorType::DestinationUnavailable),
        };
        let accept = match Accept::read(request, UPGRADE_TOKEN) {
            Ok(accept) => accept.config(Config::default()),
            Err(refusal) => return refusal,
        };
        #[cfg(feature = "datagram-compression")]
        let compressor = self
            .compression
            .map(|compression| compression.proxy(Layout::Ip, &accept.head().headers));
        #[cfg_attr(not(feature = "datagram-compression"), expect(unused_mut))]
        let (mut response, upgrade) = accept.accept();
        #[cfg(feature = "datagram-compression")]
        if let Some(compression) = self.compression {
            compression.offer(Layout::Ip, &mut response.head.headers);
        }
        let tunnel = Pending {
            upgrade,
            #[cfg(feature = "datagram-compression")]
            compressor,
        };
        tokio::spawn(serve(
            tunnel,
            attachment,
            self.verify_mtu,
            self.idle_timeout,
        ));
        response
    }
}

/// The addresses of `name`, IPv4-mapped ones as the IPv4 addresses.
async fn resolve(name: &str) -> io::Result<Vec<IpAddr>> {
    let addresses = tokio::net::lookup_host((name, 0)).await?;
    Ok(addresses.map(|a| a.ip().to_canonical()).collect())
}

/// Whether `protocol` is an IPv6 extension header that
/// [`parse_packet`] looks behind in every packet.
fn is_extension_header(protocol: u8) -> bool {
    matches!(protocol, 0 | 43 | 44 | 60 | 135 | 139 | 140)
}

/// The tunnel of a client, once the response is sent.
struct Pending {
    upgrade: Upgrade,
    #[cfg(feature = "datagram-compression")]
    compressor: Option<Compressor>,
}

impl Pending {
    async fn open(self) -> Result<IpTunnel, Error> {
        let tunnel = self.upgrade.await?;
        #[cfg(feature = "datagram-compression")]
        if let Some(compressor) = self.compressor {
            return Ok(IpTunnel::with_compression(tunnel, Role::Proxy, compressor));
        }
        Ok(IpTunnel::new(tunnel, Role::Proxy))
    }
}

/// Runs the tunnel of a client until either end ends it.
async fn serve(
    pending: Pending,
    attachment: Attachment,
    verify_mtu: bool,
    idle: Option<Duration>,
) -> Result<(), Error> {
    let mut tunnel = pending.open().await?;
    #[cfg(feature = "datagram-compression")]
    if let Some(mtu) = tunnel.peer_mtu() {
        attachment.limit_mtu(mtu);
    }
    let begin = async {
        tunnel.assign_addresses(&attachment.leases).await?;
        tunnel.advertise_routes(attachment.routes.clone()).await
    };
    // Or a client that reads nothing keeps its address.
    let begun = tokio::time::timeout(BEGIN_TIMEOUT, begin).await;
    begun.map_err(|_| ErrorKind::Timeout)??;
    let (sender, receiver) = tunnel.split();
    let (control, queue) = mpsc::channel(CONTROL_QUEUE);
    let activity = Activity::new();
    let (answered, answer) = watch::channel(false);
    let client = Client {
        attachment: &attachment,
        control: &control,
        activity: &activity,
        answered,
        limit: RateLimit::new(),
        probe_id: probe_id(&attachment),
    };
    let probed = verify_mtu.then(|| client.probe_source()).flatten();
    let probe_id = client.probe_id;
    let reader = async {
        tokio::select! {
            read = client.read(receiver) => read,
            error = probe(probed, probe_id, &control, answer) => Err(error),
        }
    };
    let end = End {
        activity: &activity,
        idle,
        closed: attachment.closed(),
    };
    driver::run(sender, &attachment, queue, reader, end).await
}

/// An identifier of the MTU probes of a tunnel. It need not be secret:
/// only the client itself is asked.
fn probe_id(attachment: &Attachment) -> u16 {
    let mut lease = attachment.leases.iter().map(|lease| lease.prefix.addr());
    match lease.next() {
        Some(IpAddr::V4(v4)) => u16::from_be_bytes([v4.octets()[2], v4.octets()[3]]),
        Some(IpAddr::V6(v6)) => v6.segments()[7],
        None => 0,
    }
}

/// Checks that packets of 1280 bytes from `source` reach the client and
/// back (§7.2). Completes with an error if none does, and never otherwise.
async fn probe(
    source: Option<Ipv6Addr>,
    id: u16,
    control: &mpsc::Sender<Outgoing>,
    mut answer: watch::Receiver<bool>,
) -> Error {
    let Some(source) = source else {
        return std::future::pending().await;
    };
    for sequence in 0..PROBES {
        let packet = mtu_probe(source, id, sequence);
        let _ = control.try_send(Outgoing::Packet(packet));
        let answered = async { answer.wait_for(|answered| *answered).await.is_ok() };
        if let Ok(true) = tokio::time::timeout(PROBE_INTERVAL, answered).await {
            return std::future::pending().await;
        }
    }
    ErrorKind::Timeout.into()
}

/// What handles the capsules of a client.
struct Client<'a> {
    attachment: &'a Attachment,
    control: &'a mpsc::Sender<Outgoing>,
    activity: &'a Activity,
    /// Set once an MTU probe was answered.
    answered: watch::Sender<bool>,
    limit: RateLimit,
    probe_id: u16,
}

impl Client<'_> {
    /// The address that MTU probes come from, if the client can answer
    /// them.
    fn probe_source(&self) -> Option<Ipv6Addr> {
        let has_v6 = |lease: &connect_ip::AssignedAddress| lease.prefix.addr().is_ipv6();
        match self.attachment.router(false)? {
            IpAddr::V6(router) if self.attachment.leases.iter().any(has_v6) => Some(router),
            _ => None,
        }
    }

    /// Handles what the client sends until it ends the tunnel.
    async fn read(mut self, mut receiver: IpReceiver) -> Result<(), Error> {
        while let Some(event) = receiver.recv().await {
            match event? {
                IpEvent::Packet(packet) => {
                    self.activity.touch();
                    self.packet(packet).await;
                }
                IpEvent::Rejected(packet, rejection) => {
                    self.activity.touch();
                    if let Some(error) = rejection.icmp() {
                        self.report(error, &packet);
                    }
                }
                IpEvent::AddressRequest(requests) => {
                    let answer = self.attachment.request(&requests).map_err(|_| {
                        ErrorKind::IpCapsule(connect_ip::InvalidIpCapsule::REUSED_REQUEST_ID)
                    })?;
                    // An address that the client gave back is another's from
                    // here on, so it stops counting at once, not when the
                    // client reads the answer.
                    let answer = Outgoing::Capsule(receiver.assign(&answer)?);
                    let _ = self.control.send(answer).await;
                }
                IpEvent::Routes(routes) => {
                    receiver.accept_routes(self.attachment.accept_routes(&routes));
                }
                // The proxy has no use for addresses of the client's
                // network (§4.7.1), and accepts none.
                IpEvent::Addresses(_) => {}
            }
        }
        Ok(())
    }

    /// Handles a packet that passed the checks.
    async fn packet(&mut self, packet: Vec<u8>) {
        let Ok(info) = parse_packet(&packet) else {
            return;
        };
        if self.answers_probe(&info, &packet) {
            self.answered.send_replace(true);
        } else if to_link(&packet) {
            let router = self.attachment.router(info.destination.is_ipv4());
            if let Some(reply) = router.and_then(|router| echo_reply(&packet, router)) {
                let _ = self.control.try_send(Outgoing::Packet(reply));
            }
        } else if let Some(mtu) = self.attachment.too_big(&packet) {
            self.report(IcmpError::TooBig { mtu }, &packet);
        } else {
            self.attachment.forward(packet).await;
        }
    }

    fn answers_probe(&self, info: &PacketInfo, packet: &[u8]) -> bool {
        match (self.attachment.router(false), info.destination) {
            (Some(IpAddr::V6(router)), IpAddr::V6(to)) if router == to => {
                is_mtu_probe_reply(packet, router, self.probe_id)
            }
            _ => false,
        }
    }

    /// Tells the client why `packet` was dropped.
    fn report(&mut self, error: IcmpError, packet: &[u8]) {
        let v4 = packet.first().is_some_and(|b| b >> 4 == 4);
        if let Some(router) = self.attachment.router(v4)
            && let Some(message) = icmp_error(error, router, packet)
            && self.limit.allow()
        {
            let _ = self.control.try_send(Outgoing::Packet(message));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn probes_without_an_answer_end_the_tunnel() {
        let source: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let start = tokio::time::Instant::now();
        let (control, mut queue) = mpsc::channel(CONTROL_QUEUE);
        let (answered, answer) = watch::channel(false);
        let error = probe(Some(source), 7, &control, answer.clone()).await;
        assert!(matches!(error.kind(), ErrorKind::Timeout));
        assert_eq!(start.elapsed(), Duration::from_secs(30));
        assert_eq!(queue.len(), 10);
        while queue.try_recv().is_ok() {}
        // An answer to the second one, and no address to probe from.
        let probing = probe(Some(source), 7, &control, answer.clone());
        let answering = async {
            tokio::time::sleep(PROBE_INTERVAL + Duration::from_secs(1)).await;
            answered.send_replace(true);
            tokio::time::sleep(PROBE_INTERVAL * 20).await;
        };
        tokio::select! {
            error = probing => panic!("{error}"),
            () = answering => {}
        }
        assert_eq!(queue.len(), 2);
        let none = probe(None, 7, &control, answer);
        let none = tokio::time::timeout(PROBE_INTERVAL * 20, none);
        assert!(none.await.is_err());
    }
}
