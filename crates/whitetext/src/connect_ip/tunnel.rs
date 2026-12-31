//! IP packets and addresses over a `connect-ip` tunnel.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use whitetext_core::capsule::{Capsule, DATAGRAM, Event};
use whitetext_core::connect_ip::{
    ADDRESS_ASSIGN, ADDRESS_REQUEST, AssignedAddress, Datagram, InvalidIpCapsule, IpCapsule,
    IpPrefix, Link, PacketInfo, ROUTE_ADVERTISEMENT, Rejection, RequestedAddress, Role, RouteSet,
    decode_datagram, decrement_hop_limit, echo_reply, encode_ip_packet, parse_packet,
};

use crate::capsule::{Receiver, Sender, Tunnel};
#[cfg(feature = "datagram-compression")]
use crate::datagram_compression::Shared;
use crate::error::Error;

/// An IP tunnel through a proxy (RFC 9484): IP packets in HTTP Datagrams
/// with Context ID 0, carried in `DATAGRAM` capsules, and the capsules
/// that assign addresses and advertise routes (§4.7).
///
/// The client opens one with
/// [`Client::connect_ip`](crate::client::Client::connect_ip). The tunnel
/// keeps a [`Link`], the addresses and routes of both ends, and passes
/// only packets that fit it: what [`send`](Self::send) refuses and what
/// arrives as [`IpEvent::Rejected`] are described there. Capsules of other
/// types and datagrams of other contexts, which extensions define, are
/// dropped (§5, RFC 9297 §3.2).
///
/// A client that needs an address must ask for it (§4.7.1), and learns
/// the proxy's answer and its routes as events:
///
/// ```no_run
/// # #[cfg(feature = "h1")]
/// # async fn run(
/// #     tls: whitetext::tls::browntls::ClientConfig,
/// #     packet: Vec<u8>,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::client::Client;
/// use whitetext::connect_ip::{IpEvent, IpPrefix, Scope, Template};
///
/// let template = Template::parse(
///     "https://proxy.example/.well-known/masque/ip/{target}/{ipproto}/",
/// )?;
/// let client = Client::builder().tls(tls).build();
/// let mut tunnel = client.connect_ip(&template, &Scope::any()).await?;
/// let any = IpPrefix::new("0.0.0.0".parse()?, 32)?;
/// tunnel.request_addresses(&[any]).await?;
/// while let Some(event) = tunnel.recv().await {
///     match event? {
///         IpEvent::Addresses(addresses) => println!("this end has {addresses:?}"),
///         IpEvent::Routes(routes) => {
///             println!("the proxy routes {:?}", routes.ranges());
///             tunnel.send(&packet).await?;
///         }
///         IpEvent::Packet(packet) => println!("{} bytes", packet.len()),
///         _ => {}
///     }
/// }
/// # Ok(())
/// # }
/// ```
///
/// A server that is not to use the crate's own proxy accepts a request
/// with [`capsule::Accept`](crate::capsule::Accept), after
/// [`check_request`](crate::connect_ip::check_request) and a check that it
/// came over TLS (§4), and makes the tunnel with [`new`](Self::new).
///
/// The tunnel does not answer pings itself. An end that has an IPv6
/// address must answer ICMPv6 echo requests to `ff02::1`, with which its
/// peer checks the MTU (§7.2): [`relay`](Self::relay) does, and
/// [`reply_to_echo`](Self::reply_to_echo) is for applications that read
/// the packets.
#[derive(Debug)]
pub struct IpTunnel {
    pub(super) sender: IpSender,
    pub(super) receiver: IpReceiver,
}

impl IpTunnel {
    /// The IP tunnel over the capsules of `tunnel`, at the end that `role`
    /// says.
    pub fn new(tunnel: Tunnel, role: Role) -> Self {
        let (sender, receiver) = tunnel.split();
        let link = Arc::new(Mutex::new(Link::new(role)));
        Self {
            sender: IpSender {
                inner: sender,
                link: Arc::clone(&link),
                #[cfg(feature = "datagram-compression")]
                compression: None,
            },
            receiver: IpReceiver {
                inner: receiver,
                link,
                #[cfg(feature = "datagram-compression")]
                compression: None,
                failed: false,
            },
        }
    }

    /// Sends an IP packet: see [`IpSender::send`].
    pub async fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        self.sender.send(packet).await
    }

    /// Sends an IP packet of another host: see [`IpSender::forward`].
    pub async fn forward(&mut self, packet: &mut [u8]) -> Result<(), Error> {
        self.sender.forward(packet).await
    }

    /// Answers an echo request: see [`IpSender::reply_to_echo`].
    pub async fn reply_to_echo(&mut self, packet: &[u8]) -> Result<bool, Error> {
        self.sender.reply_to_echo(packet).await
    }

    /// Asks the peer for addresses: see [`IpSender::request_addresses`].
    pub async fn request_addresses(
        &mut self,
        prefixes: &[IpPrefix],
    ) -> Result<Vec<RequestedAddress>, Error> {
        self.sender.request_addresses(prefixes).await
    }

    /// Assigns the peer's addresses: see [`IpSender::assign_addresses`].
    pub async fn assign_addresses(&mut self, addresses: &[AssignedAddress]) -> Result<(), Error> {
        self.sender.assign_addresses(addresses).await
    }

    /// Advertises routes: see [`IpSender::advertise_routes`].
    pub async fn advertise_routes(&mut self, routes: RouteSet) -> Result<(), Error> {
        self.sender.advertise_routes(routes).await
    }

    /// The next event: see [`IpReceiver::recv`].
    pub async fn recv(&mut self) -> Option<Result<IpEvent, Error>> {
        self.receiver.recv().await
    }

    /// Accepts routes of the peer: see [`IpReceiver::accept_routes`].
    pub fn accept_routes(&mut self, routes: RouteSet) {
        self.receiver.accept_routes(routes);
    }

    /// Accepts addresses that the peer assigned: see
    /// [`IpReceiver::accept_addresses`].
    pub fn accept_addresses(&mut self, addresses: &[AssignedAddress]) {
        self.receiver.accept_addresses(addresses);
    }

    /// The addresses and routes of both ends as they are now.
    pub fn link(&self) -> Link {
        self.sender.link()
    }

    /// Ends this direction of the tunnel: see [`Sender::finish`].
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.sender.finish().await
    }

    /// The sending and the receiving half, for separate tasks.
    pub fn split(self) -> (IpSender, IpReceiver) {
        (self.sender, self.receiver)
    }
}

/// What arrives over an [`IpTunnel`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IpEvent {
    /// A packet that passed the checks of [`Link::check_incoming`]. One
    /// for a link-local address, multicast or not, is an ICMPv6 message to
    /// this end, from any source address, which must not forward it
    /// (§7.2). Answer it with [`IpSender::reply_to_echo`].
    Packet(Vec<u8>),
    /// A packet that did not pass. It is to be dropped; an end that
    /// forwards packets reports why with the ICMP message that
    /// [`icmp_error`](crate::connect_ip::icmp_error) makes of
    /// [`Rejection::icmp`] (§7.2.1), within a rate limit.
    Rejected(Vec<u8>, Rejection),
    /// The addresses that the peer now assigns to this end, in place of
    /// the earlier ones, with its refusals
    /// ([`AssignedAddress::is_refusal`]) of requests (§4.7.1). At a proxy
    /// they do not count until [`IpReceiver::accept_addresses`].
    Addresses(Vec<AssignedAddress>),
    /// The peer asks for addresses. Answer with
    /// [`IpSender::assign_addresses`] and an address or a
    /// [refusal](AssignedAddress::refusal) for each Request ID (§4.7.2).
    AddressRequest(Vec<RequestedAddress>),
    /// The routes that the peer now advertises, in place of the earlier
    /// ones (§4.7.3). At a proxy they do not count until
    /// [`IpReceiver::accept_routes`].
    Routes(RouteSet),
}

/// The sending half of an [`IpTunnel`].
///
/// Cancelling a call may leave part of a capsule written, after which the
/// tunnel is broken, as with [`Sender::send`]. With compression, later calls
/// may then fail with
/// [`ErrorKind::ConnectionClosed`](crate::ErrorKind::ConnectionClosed).
#[derive(Debug)]
pub struct IpSender {
    pub(super) inner: Sender,
    link: Arc<Mutex<Link>>,
    /// The contexts, if the ends agreed on compression.
    #[cfg(feature = "datagram-compression")]
    pub(super) compression: Option<Shared>,
}

impl IpSender {
    /// Sends a full IP packet of this end in an HTTP Datagram (§6).
    ///
    /// A packet that [`Link::check_outgoing`] refuses fails with
    /// [`ErrorKind::IpPacket`] and is not sent; the tunnel goes on. Before
    /// the peer advertised routes, that is every packet. Other errors are
    /// the tunnel's, as with [`Sender::send`].
    ///
    /// [`ErrorKind::IpPacket`]: crate::ErrorKind::IpPacket
    pub async fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        self.check(packet)?;
        self.send_unchecked(packet).await
    }

    /// Sends an IP packet that this end forwards for another host, as
    /// [`send`](Self::send) does, after taking one off its hop limit
    /// (§7.2). A packet whose limit runs out is not sent and fails with
    /// [`Rejection::HopLimit`].
    pub async fn forward(&mut self, packet: &mut [u8]) -> Result<(), Error> {
        self.check(packet)?;
        if !decrement_hop_limit(packet).map_err(Rejection::Malformed)? {
            return Err(Rejection::HopLimit.into());
        }
        self.send_unchecked(packet).await
    }

    /// Answers `packet` with an [`echo_reply`] if it is an ICMP echo
    /// request to a single address that the peer assigned to this end or to
    /// all nodes of the link, as every end with an IPv6 address must (§7.2):
    /// a proxy may end the tunnel of a client that does not. An end with a
    /// prefix only answers for its second address. Returns whether
    /// it was one. The reply is sent whatever its destination is, since
    /// the peer need not have a route to its own address.
    pub async fn reply_to_echo(&mut self, packet: &[u8]) -> Result<bool, Error> {
        let own = own_address(&lock(&self.link), packet);
        let Some(reply) = own.and_then(|own| echo_reply(packet, own)) else {
            return Ok(false);
        };
        self.send_unchecked(&reply).await?;
        Ok(true)
    }

    fn check(&self, packet: &[u8]) -> Result<PacketInfo, Rejection> {
        lock(&self.link).check_outgoing(packet)
    }

    /// Sends a packet whatever its addresses are, such as an ICMP message
    /// of this end to a peer that has no route to its own address.
    pub(super) async fn send_unchecked(&mut self, packet: &[u8]) -> Result<(), Error> {
        #[cfg(feature = "datagram-compression")]
        if let Some(compression) = &self.compression {
            return compression.send(&mut self.inner, packet).await;
        }
        let mut datagram = Vec::with_capacity(1 + packet.len());
        encode_ip_packet(packet, &mut datagram);
        self.inner.send_datagram(&datagram).await
    }

    /// Sends a capsule that the [`Link`] made or knows of.
    pub(super) async fn send_capsule(&mut self, capsule: &Capsule) -> Result<(), Error> {
        self.inner.send(capsule).await
    }

    /// Asks the peer to assign addresses (§4.7.2): each prefix is one
    /// request, for that address or prefix or, with an all-zero address,
    /// for any of its length. Returns the requests with their Request IDs,
    /// which the answers in [`IpEvent::Addresses`] carry. Fails with
    /// [`ErrorKind::IpCapsule`] when `prefixes` is empty.
    ///
    /// [`ErrorKind::IpCapsule`]: crate::ErrorKind::IpCapsule
    pub async fn request_addresses(
        &mut self,
        prefixes: &[IpPrefix],
    ) -> Result<Vec<RequestedAddress>, Error> {
        let (capsule, requested) = lock(&self.link).request(prefixes)?;
        self.inner.send(&capsule).await?;
        Ok(requested)
    }

    /// Assigns the peer `addresses`, all that it has from now on (§4.7.1).
    pub async fn assign_addresses(&mut self, addresses: &[AssignedAddress]) -> Result<(), Error> {
        let capsule = lock(&self.link).assign(addresses)?;
        self.inner.send(&capsule).await
    }

    /// Advertises `routes`, all that this end forwards packets to from now
    /// on (§4.7.3).
    pub async fn advertise_routes(&mut self, routes: RouteSet) -> Result<(), Error> {
        let capsule = lock(&self.link).advertise(routes)?;
        self.inner.send(&capsule).await
    }

    /// The addresses and routes of both ends as they are now.
    pub fn link(&self) -> Link {
        lock(&self.link).clone()
    }

    /// Ends this direction of the tunnel: see [`Sender::finish`].
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.inner.finish().await
    }
}

/// What the driver asks of a tunnel that may have compression.
#[cfg(not(feature = "datagram-compression"))]
impl IpSender {
    pub(super) fn unacknowledged(&self) -> impl Future<Output = ()> + Send + use<> {
        std::future::pending()
    }

    #[expect(clippy::unused_async)]
    pub(super) async fn acknowledge(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

/// The receiving half of an [`IpTunnel`].
#[derive(Debug)]
pub struct IpReceiver {
    inner: Receiver,
    link: Arc<Mutex<Link>>,
    #[cfg(feature = "datagram-compression")]
    pub(super) compression: Option<Shared>,
    failed: bool,
}

impl IpReceiver {
    /// The next packet or change of addresses or routes, or `None` once
    /// the peer ended the tunnel.
    ///
    /// A malformed capsule fails with [`ErrorKind::IpCapsule`], as does an
    /// address or route capsule longer than the tunnel's
    /// [`max_value_len`](crate::capsule::Config::max_value_len): the
    /// stream must then be aborted (§4.7), so drop the tunnel without
    /// finishing it. Datagrams longer than that are dropped. Otherwise it
    /// fails as [`Receiver::recv`] does. After an error it returns `None`.
    /// It is cancel safe.
    ///
    /// [`ErrorKind::IpCapsule`]: crate::ErrorKind::IpCapsule
    pub async fn recv(&mut self) -> Option<Result<IpEvent, Error>> {
        if self.failed {
            return None;
        }
        loop {
            let next = self.inner.recv().await?;
            #[cfg(feature = "datagram-compression")]
            let next = self.decompress(next).transpose();
            #[cfg(feature = "datagram-compression")]
            let Some(next) = next else { continue };
            let read = match next {
                Ok(Event::Capsule(capsule)) => self.read(capsule).map_err(Error::from),
                Ok(Event::Skipped {
                    capsule_type: ADDRESS_ASSIGN | ADDRESS_REQUEST | ROUTE_ADVERTISEMENT,
                    ..
                }) => Err(InvalidIpCapsule::TOO_LONG.into()),
                Ok(_) => Ok(None),
                Err(error) => Err(error),
            };
            match read {
                Ok(None) => {}
                Ok(Some(event)) => return Some(Ok(event)),
                Err(error) => {
                    self.failed = true;
                    return Some(Err(error));
                }
            }
        }
    }

    /// Takes `routes` for the peer's, see [`Link::accept_routes`]: what a
    /// proxy accepts of the client's last [`IpEvent::Routes`]. Call it
    /// before the next [`recv`](Self::recv), so that no packet is refused
    /// that relies on them.
    pub fn accept_routes(&mut self, routes: RouteSet) {
        lock(&self.link).accept_routes(routes);
    }

    /// Takes `addresses` for this end's, see [`Link::accept_addresses`]: what
    /// a proxy accepts of the client's last [`IpEvent::Addresses`], before
    /// the next [`recv`](Self::recv).
    pub fn accept_addresses(&mut self, addresses: &[AssignedAddress]) {
        lock(&self.link).accept_addresses(addresses);
    }

    /// Assigns the peer `addresses` with the capsule that it returns, for
    /// the sending half to send in turn. Packets from others count as forged
    /// from now on, even if the peer never reads the capsule.
    pub(crate) fn assign(
        &mut self,
        addresses: &[AssignedAddress],
    ) -> Result<Capsule, InvalidIpCapsule> {
        lock(&self.link).assign(addresses)
    }

    /// See [`own_address`].
    pub(super) fn own_address(&self, packet: &[u8]) -> Option<IpAddr> {
        own_address(&lock(&self.link), packet)
    }

    /// The addresses that this end assigned to the peer.
    pub(super) fn peer_addresses(&self) -> Vec<AssignedAddress> {
        lock(&self.link).peer_addresses().to_vec()
    }

    /// The event of a capsule, if it is one.
    fn read(&self, mut capsule: Capsule) -> Result<Option<IpEvent>, InvalidIpCapsule> {
        if capsule.capsule_type == DATAGRAM {
            // Unknown contexts and empty datagrams are dropped (§6).
            let Some(Datagram::Ip(packet)) = decode_datagram(&capsule.value) else {
                return Ok(None);
            };
            let checked = lock(&self.link).check_incoming(packet);
            let context_len = capsule.value.len() - packet.len();
            capsule.value.drain(..context_len);
            return Ok(Some(match checked {
                Ok(_) => IpEvent::Packet(capsule.value),
                Err(rejection) => IpEvent::Rejected(capsule.value, rejection),
            }));
        }
        let received = lock(&self.link).receive(&capsule)?;
        Ok(received.map(|received| match received {
            IpCapsule::AddressAssign(addresses) => IpEvent::Addresses(addresses),
            IpCapsule::AddressRequest(requests) => IpEvent::AddressRequest(requests),
            // The link checked the ranges.
            IpCapsule::RouteAdvertisement(ranges) => {
                IpEvent::Routes(RouteSet::from_ranges(ranges).unwrap_or_default())
            }
        }))
    }
}

/// The address that this end answers `packet` from: of the addresses that
/// the peer assigned, the one that the packet is for or else the first of
/// its IP version. Of a prefix, if it has nothing else, that is the one
/// after the first, which is the network's or that of any router in it
/// (RFC 4291 §2.6.1).
fn own_address(link: &Link, packet: &[u8]) -> Option<IpAddr> {
    let to = parse_packet(packet).ok()?.destination;
    let assigned = link.local_addresses().iter().map(|a| a.prefix);
    let mut of_version = assigned.filter(|p| p.addr().is_ipv4() == to.is_ipv4());
    let hosts = of_version.clone().filter(IpPrefix::is_host);
    let mut hosts = hosts.map(|p| p.addr());
    if let Some(own) = hosts
        .clone()
        .find(|own| *own == to)
        .or_else(|| hosts.next())
    {
        return Some(own);
    }
    Some(match of_version.next()?.addr() {
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4) | 1).into()),
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) | 1).into()),
    })
}

/// The link, whose methods leave it whole even if one panicked.
fn lock(link: &Mutex<Link>) -> MutexGuard<'_, Link> {
    link.lock().unwrap_or_else(PoisonError::into_inner)
}
