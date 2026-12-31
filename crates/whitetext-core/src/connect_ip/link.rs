//! What an end of an IP tunnel knows of the link, and the packets that may
//! use it (§4.7, §7.2, §11).

use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;

use super::packet::{Parsed, parse_whole};
use super::scope::is_icmp;
use super::{
    AssignedAddress, IcmpError, InvalidIpCapsule, InvalidPacket, IpCapsule, IpPrefix, PacketInfo,
    RequestedAddress, RouteSet,
};
#[cfg(feature = "connect-ip-dns")]
use super::{DNS_ASSIGN, DnsConfiguration, Nat64Prefix, PREF64};
use crate::capsule::Capsule;

/// Which end of the tunnel a [`Link`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The client that asked for the tunnel.
    Client,
    /// The IP proxy that serves it.
    Proxy,
}

/// The state of an IP tunnel at one end: the addresses that each end
/// assigned to the other and the routes that each advertised, which
/// capsules replace as a whole (§4.7).
///
/// [`check_outgoing`](Self::check_outgoing) and
/// [`check_incoming`](Self::check_incoming) decide which packets may pass:
///
/// - A packet comes from an address that its sender was assigned or
///   advertised a route to. A proxy counts only the routes of a client
///   that it [accepted](Self::accept_routes), which keeps clients from
///   forging source addresses (§11, BCP 38).
/// - It goes to an address that its receiver advertised a route to, for
///   the packet's protocol, or was assigned. ICMP needs no route for its
///   protocol (§4.7.3). What a client assigns to a proxy does not count
///   until the proxy [accepts](Self::accept_addresses) it, or the client
///   could open every destination to itself. What a proxy assigns to a
///   client does, so a client that forwards packets to other hosts must
///   check for itself that they go where it means to let the proxy.
/// - It goes there directly: packets with a source route, an IPv6 Routing
///   header with segments left or the IPv4 options, do not pass, since
///   their last destination would not be checked (§11, RFC 5095).
/// - ICMP messages from the proxy to the client may come from anywhere,
///   since the routers on a packet's path send them (§7.2.1).
/// - Link-local addresses do not pass, nor does the IPv4 broadcast
///   address, but for ICMPv6 messages to a link-local multicast address,
///   such as the echo of [`mtu_probe`](super::mtu_probe), and echo replies
///   to a link-local address. The receiver handles these itself and never
///   forwards them (§7.2).
/// - Nothing else is refused for its address alone. Take
///   [`UNROUTABLE`](super::UNROUTABLE) out of the routes that an end
///   advertises.
/// - A client that was not assigned an address may have one by other
///   means (§4.7.1), so until the first `ADDRESS_ASSIGN` arrives or it
///   advertises a route its own addresses are not checked. A proxy has to
///   assign the client's addresses or accept its routes.
///
/// ```
/// use whitetext_core::connect_ip::{
///     AssignedAddress, IpPrefix, Link, Role, RouteSet, UNROUTABLE,
/// };
///
/// let mut proxy = Link::new(Role::Proxy);
/// let mut client = Link::new(Role::Client);
/// let assign = proxy.assign(&[AssignedAddress {
///     request_id: 0,
///     prefix: IpPrefix::host("192.0.2.11".parse()?),
/// }])?;
/// let mut everywhere = RouteSet::from_prefixes([IpPrefix::ALL_IPV4]);
/// for prefix in &UNROUTABLE {
///     everywhere = everywhere.without(prefix);
/// }
/// let advertise = proxy.advertise(everywhere)?;
/// client.receive(&assign)?;
/// client.receive(&advertise)?;
/// assert_eq!(client.local_addresses().len(), 1);
/// assert!(client.peer_routes().contains("203.0.113.9".parse()?, 17));
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct Link {
    role: Role,
    /// The Request ID of the next requested address.
    next_request_id: u64,
    /// What the peer assigned to this end; `None` before it did.
    local_addresses: Option<Addresses>,
    /// What this end assigned to the peer.
    peer_addresses: Addresses,
    /// What this end advertised; `None` before it did.
    local_routes: Option<Routes>,
    /// What the peer advertised.
    peer_routes: Routes,
    #[cfg(feature = "connect-ip-dns")]
    names: Names,
}

/// The DNS and NAT64 configuration that the peer sent.
#[cfg(feature = "connect-ip-dns")]
#[derive(Clone, Debug, Default)]
struct Names {
    expected: bool,
    dns: Vec<DnsConfiguration>,
    nat64: Vec<Nat64Prefix>,
}

/// Assigned addresses, with what is quick to search of them: a peer may
/// assign thousands.
#[derive(Clone, Debug, Default)]
struct Addresses {
    list: Vec<AssignedAddress>,
    merged: RouteSet,
}

impl Addresses {
    /// The addresses of `assigned`, without the refusals.
    fn new(assigned: &[AssignedAddress]) -> Self {
        let assigned = assigned.iter().filter(|a| !a.is_refusal());
        let list: Vec<_> = assigned.copied().collect();
        Self {
            merged: RouteSet::from_prefixes(list.iter().map(|a| a.prefix)),
            list,
        }
    }

    fn contains(&self, addr: IpAddr) -> bool {
        self.merged.contains_addr(addr)
    }
}

/// Advertised routes, with their addresses for any protocol, since looking
/// for these in the routes of each protocol may take long.
#[derive(Clone, Debug, Default)]
struct Routes {
    set: RouteSet,
    merged: RouteSet,
}

impl Routes {
    const NONE: &Self = &Self {
        set: RouteSet::new(),
        merged: RouteSet::new(),
    };

    fn new(set: RouteSet) -> Self {
        Self {
            merged: set.any_protocol(),
            set,
        }
    }

    fn contains(&self, addr: IpAddr, protocol: u8) -> bool {
        // Every route carries ICMP.
        self.merged.contains_addr(addr)
            && (is_icmp(addr, protocol) || self.set.contains(addr, protocol))
    }
}

impl Link {
    /// A tunnel that has just been opened.
    pub fn new(role: Role) -> Self {
        Self {
            role,
            next_request_id: 1,
            local_addresses: None,
            peer_addresses: Addresses::default(),
            local_routes: None,
            peer_routes: Routes::default(),
            #[cfg(feature = "connect-ip-dns")]
            names: Names::default(),
        }
    }

    /// Which end this is.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The addresses that the peer assigned to this end: for a proxy, those
    /// that it [accepted](Self::accept_addresses).
    pub fn local_addresses(&self) -> &[AssignedAddress] {
        self.local_addresses.as_ref().map_or(&[], |a| &a.list)
    }

    /// The addresses that this end assigned to the peer.
    pub fn peer_addresses(&self) -> &[AssignedAddress] {
        &self.peer_addresses.list
    }

    /// The routes that this end advertised, or `None` before it did.
    pub fn local_routes(&self) -> Option<&RouteSet> {
        self.local_routes.as_ref().map(|r| &r.set)
    }

    /// The routes that the peer advertised: for a proxy, those of the
    /// client that it [accepted](Self::accept_routes).
    pub fn peer_routes(&self) -> &RouteSet {
        &self.peer_routes.set
    }

    /// Reads a capsule from the peer. A client takes the addresses that its
    /// proxy assigns, without the refusals among them, and the routes that
    /// it advertises in place of the earlier ones. For a proxy, those of a
    /// client withdraw the earlier ones and do not count until
    /// [`accept_addresses`](Self::accept_addresses) and
    /// [`accept_routes`](Self::accept_routes).
    /// `Ok(None)` for other capsule types.
    ///
    /// A malformed capsule fails, and so does a `ROUTE_ADVERTISEMENT`
    /// that breaks a rule of §4.7.3: the stream must then be aborted.
    pub fn receive(&mut self, capsule: &Capsule) -> Result<Option<IpCapsule>, InvalidIpCapsule> {
        #[cfg(feature = "connect-ip-dns")]
        if !self.names.expected && matches!(capsule.capsule_type, DNS_ASSIGN | PREF64) {
            return Ok(None);
        }
        let Some(received) = IpCapsule::decode(capsule)? else {
            return Ok(None);
        };
        match &received {
            IpCapsule::AddressAssign(addresses) => {
                self.local_addresses = Some(match self.role {
                    Role::Client => Addresses::new(addresses),
                    Role::Proxy => Addresses::default(),
                });
            }
            IpCapsule::AddressRequest(_) => {}
            IpCapsule::RouteAdvertisement(ranges) => {
                let routes = RouteSet::from_ranges(ranges.clone())?;
                self.peer_routes = match self.role {
                    Role::Client => Routes::new(routes),
                    Role::Proxy => Routes::default(),
                };
            }
            #[cfg(feature = "connect-ip-dns")]
            IpCapsule::DnsAssign(dns) => self.names.dns.clone_from(dns),
            #[cfg(feature = "connect-ip-dns")]
            IpCapsule::Pref64(nat64) => self.names.nat64.clone_from(nat64),
        }
        Ok(Some(received))
    }

    /// Takes `routes` for the peer's: what a proxy accepts of the routes
    /// that its client advertised last, by its policy (§4.7.3). Packets of
    /// the client may then come from these addresses.
    pub fn accept_routes(&mut self, routes: RouteSet) {
        self.peer_routes = Routes::new(routes);
    }

    /// Takes `addresses` for this end's: what a proxy accepts of the
    /// addresses that its client assigned last (§4.7.1), such as one in the
    /// network behind the client. The client may then send packets of every
    /// protocol to them, whatever routes this end advertised, so accept
    /// only addresses that are the proxy's own.
    pub fn accept_addresses(&mut self, addresses: &[AssignedAddress]) {
        self.local_addresses = Some(Addresses::new(addresses));
    }

    /// The `ADDRESS_REQUEST` that asks the peer for `prefixes` (§4.7.2),
    /// each with a Request ID of its own, and the requests in it. Fails
    /// when `prefixes` is empty.
    pub fn request(
        &mut self,
        prefixes: &[IpPrefix],
    ) -> Result<(Capsule, Vec<RequestedAddress>), InvalidIpCapsule> {
        let mut request_id = self.next_request_id;
        let mut requested = Vec::with_capacity(prefixes.len());
        for prefix in prefixes {
            requested.push(RequestedAddress {
                request_id,
                prefix: *prefix,
            });
            request_id += 1;
        }
        let capsule = IpCapsule::AddressRequest(requested.clone()).to_capsule()?;
        self.next_request_id = request_id;
        Ok((capsule, requested))
    }

    /// The `ADDRESS_ASSIGN` that gives the peer `addresses`, all that it
    /// now has (§4.7.1). Refusals of requests may be among them.
    pub fn assign(&mut self, addresses: &[AssignedAddress]) -> Result<Capsule, InvalidIpCapsule> {
        let capsule = IpCapsule::AddressAssign(addresses.to_vec()).to_capsule()?;
        self.peer_addresses = Addresses::new(addresses);
        Ok(capsule)
    }

    /// The `ROUTE_ADVERTISEMENT` of `routes`, all that this end now routes
    /// (§4.7.3).
    pub fn advertise(&mut self, routes: RouteSet) -> Result<Capsule, InvalidIpCapsule> {
        let capsule = IpCapsule::from(routes.clone()).to_capsule()?;
        self.local_routes = Some(Routes::new(routes));
        Ok(capsule)
    }

    /// Whether this end takes the DNS configurations and NAT64 prefixes of
    /// its peer, which it does not at first. Until then
    /// [`receive`](Self::receive) ignores their capsules like ones of
    /// unknown types, even malformed ones. Turning it off forgets what came.
    ///
    /// Whoever sets the DNS configuration of a host can direct its
    /// connections elsewhere, so only expect one from a peer that you trust
    /// with that, such as the IP proxy of your VPN; a proxy does not from its
    /// clients (draft-ietf-masque-connect-ip-dns-07 §3.5, §5).
    #[cfg(feature = "connect-ip-dns")]
    pub fn expect_dns(&mut self, expected: bool) {
        if !expected {
            self.names = Names::default();
        }
        self.names.expected = expected;
    }

    /// Whether this end [expects](Self::expect_dns) DNS configurations and
    /// NAT64 prefixes.
    #[cfg(feature = "connect-ip-dns")]
    pub fn expects_dns(&self) -> bool {
        self.names.expected
    }

    /// The DNS configurations that the peer sent last. None means that it has
    /// no DNS service for this end.
    ///
    /// A nameserver may be outside of the tunnel, where others see the
    /// queries. Whether one is inside is up to the
    /// [`peer_routes`](Self::peer_routes).
    #[cfg(feature = "connect-ip-dns")]
    pub fn dns(&self) -> &[DnsConfiguration] {
        &self.names.dns
    }

    /// The NAT64 prefixes that the peer sent last.
    #[cfg(feature = "connect-ip-dns")]
    pub fn nat64_prefixes(&self) -> &[Nat64Prefix] {
        &self.names.nat64
    }

    /// The `DNS_ASSIGN` of `configurations`, all that this end has for the
    /// peer from now on; none withdraws the earlier ones. Fails if this end
    /// did not [advertise](Self::advertise) its routes first
    /// ([`InvalidIpCapsule::DNS_BEFORE_ROUTES`]), or if a configuration is
    /// not valid.
    #[cfg(feature = "connect-ip-dns")]
    pub fn assign_dns(
        &self,
        configurations: &[DnsConfiguration],
    ) -> Result<Capsule, InvalidIpCapsule> {
        if self.local_routes.is_none() {
            return Err(InvalidIpCapsule::DNS_BEFORE_ROUTES);
        }
        IpCapsule::DnsAssign(configurations.to_vec()).to_capsule()
    }

    /// The `PREF64` of `prefixes`, those of all NAT64 translators that the
    /// peer can use from now on; none withdraws the earlier ones.
    #[cfg(feature = "connect-ip-dns")]
    pub fn assign_nat64(&self, prefixes: &[Nat64Prefix]) -> Result<Capsule, InvalidIpCapsule> {
        IpCapsule::Pref64(prefixes.to_vec()).to_capsule()
    }

    /// Checks a packet that this end is about to send to the peer.
    pub fn check_outgoing(&self, packet: &[u8]) -> Result<PacketInfo, Rejection> {
        let parsed = parse_whole(packet).map_err(Rejection::Malformed)?;
        let info = parsed.info;
        if is_link_message(&parsed)? {
            return Ok(info);
        }
        let icmp_of_proxy = self.role == Role::Proxy && is_icmp(info.source, info.protocol);
        if !icmp_of_proxy && !self.is_local(info.source, info.protocol) {
            return Err(Rejection::Source);
        }
        let assigned = self.peer_addresses.contains(info.destination);
        check_destination(&info, assigned, &self.peer_routes)?;
        Ok(info)
    }

    /// Checks a packet that arrived from the peer. One that fails is a
    /// forwarding error, not a protocol violation (§7.2): it is dropped,
    /// and may be reported with ICMP.
    pub fn check_incoming(&self, packet: &[u8]) -> Result<PacketInfo, Rejection> {
        let parsed = parse_whole(packet).map_err(Rejection::Malformed)?;
        let info = parsed.info;
        if is_link_message(&parsed)? {
            return Ok(info);
        }
        let icmp_of_proxy = self.role == Role::Client && is_icmp(info.source, info.protocol);
        if !icmp_of_proxy
            && !self.peer_addresses.contains(info.source)
            && !self.peer_routes.contains(info.source, info.protocol)
        {
            return Err(Rejection::Source);
        }
        if self.has_unknown_addresses() {
            return Ok(info);
        }
        let own = self.local_addresses.as_ref();
        let assigned = own.is_some_and(|a| a.contains(info.destination));
        let routes = self.local_routes.as_ref().unwrap_or(Routes::NONE);
        check_destination(&info, assigned, routes)?;
        Ok(info)
    }

    /// Whether `addr` is on this end's side of the link.
    fn is_local(&self, addr: IpAddr, protocol: u8) -> bool {
        self.has_unknown_addresses()
            || (self.local_addresses.as_ref()).is_some_and(|a| a.contains(addr))
            || (self.local_routes.as_ref()).is_some_and(|r| r.contains(addr, protocol))
    }

    /// Whether this is a client whose addresses were set by other means.
    fn has_unknown_addresses(&self) -> bool {
        self.role == Role::Client && self.local_addresses.is_none() && self.local_routes.is_none()
    }
}

impl AssignedAddress {
    /// The refusal of the address request `request_id` for an address of
    /// the IP version of `requested` (§4.7.2).
    pub fn refusal(request_id: u64, requested: &IpPrefix) -> Self {
        let prefix = IpPrefix::host(match requested.addr() {
            IpAddr::V4(_) => IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(core::net::Ipv6Addr::UNSPECIFIED),
        });
        Self { request_id, prefix }
    }

    /// Whether this refuses a request instead of assigning an address: the
    /// all-zero address with the full length (§4.7.2).
    pub fn is_refusal(&self) -> bool {
        self.prefix.is_host() && self.prefix.addr().is_unspecified()
    }
}

fn check_destination(info: &PacketInfo, assigned: bool, routes: &Routes) -> Result<(), Rejection> {
    if assigned || routes.contains(info.destination, info.protocol) {
        Ok(())
    } else if routes.merged.contains_addr(info.destination) {
        Err(Rejection::Protocol)
    } else {
        Err(Rejection::Destination)
    }
}

/// Whether the packet is an ICMPv6 message to the nodes of the link, or an
/// echo reply to one of them, which pass whatever their source is. Fails for
/// other link-local addresses and for source routes.
fn is_link_message(packet: &Parsed<'_>) -> Result<bool, Rejection> {
    const ECHO_REPLY: u8 = 129;
    let info = &packet.info;
    if packet.source_routed {
        return Err(Rejection::SourceRoute);
    }
    if let IpAddr::V6(to) = info.destination
        && is_icmp(info.destination, info.protocol)
    {
        let to_all = to.is_multicast() && to.octets()[1] & 0x0f == 2;
        let kind = packet.payload.and_then(|p| p.first());
        if to_all || to.is_unicast_link_local() && kind == Some(&ECHO_REPLY) {
            return Ok(true);
        }
    }
    if is_link_local(info.source) || is_link_local(info.destination) {
        return Err(Rejection::LinkLocal);
    }
    Ok(false)
}

/// Whether `addr` is of no use beyond its link.
fn is_link_local(addr: IpAddr) -> bool {
    match addr {
        // 224.0.0.0/24 is the multicast of the local network.
        IpAddr::V4(v4) => {
            v4.is_link_local() || v4.is_broadcast() || v4.octets()[..3] == [224, 0, 0]
        }
        IpAddr::V6(v6) => {
            v6.is_unicast_link_local() || v6.is_multicast() && v6.octets()[1] & 0x0f <= 2
        }
    }
}

/// Why a packet may not pass through an IP tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rejection {
    /// It is not an IP packet.
    Malformed(InvalidPacket),
    /// Its source address is not the sender's.
    Source,
    /// The receiver has no route to its destination address.
    Destination,
    /// The receiver has a route to its destination address, but not for
    /// its protocol.
    Protocol,
    /// Its source or destination address is a link-local one.
    LinkLocal,
    /// It has a source route, whose hosts were not checked.
    SourceRoute,
    /// Its hop limit ran out.
    HopLimit,
}

impl Rejection {
    /// The ICMP error to report it with (§7.2.1), if any.
    pub fn icmp(&self) -> Option<IcmpError> {
        match self {
            Self::Malformed(_) | Self::LinkLocal => None,
            Self::Source => Some(IcmpError::SourcePolicy),
            Self::Destination => Some(IcmpError::NoRoute),
            Self::Protocol | Self::SourceRoute => Some(IcmpError::Prohibited),
            Self::HopLimit => Some(IcmpError::TimeExceeded),
        }
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed(error) => return error.fmt(f),
            Self::Source => "source address not assigned to the sender",
            Self::Destination => "no route to the destination address",
            Self::Protocol => "no route for the protocol",
            Self::LinkLocal => "link-local address",
            Self::SourceRoute => "source route",
            Self::HopLimit => "hop limit exceeded",
        })
    }
}

impl core::error::Error for Rejection {}
