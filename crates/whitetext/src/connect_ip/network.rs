//! The network of an IP proxy: its packet device, shared by the tunnels
//! of all its clients.

#[cfg(feature = "connect-ip-dns")]
mod names;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{mpsc, watch};
use whitetext_core::connect_ip::{
    AddressPool, AssignedAddress, IcmpError, InvalidPrefix, IpPrefix, MIN_IPV6_MTU,
    RequestedAddress, RouteSet, Scope, ScopeTarget, UNROUTABLE, decrement_hop_limit, icmp_error,
    parse_packet,
};

use super::PacketDevice;
use super::driver::{MAX_PACKET, RateLimit};

/// How many packets wait for the client of a tunnel. More are dropped, as
/// the queue of any interface does.
const TUNNEL_QUEUE: usize = 128;
/// How many packets of all clients wait for the device. When it is full,
/// the tunnels are read no further.
const DEVICE_QUEUE: usize = 256;
/// The most address ranges that are accepted of one client's routes.
const MAX_CLIENT_RANGES: usize = 1024;
/// The owner of the routers' addresses, which is no tunnel.
const ROUTER: u64 = u64::MAX;

/// The network behind an IP proxy (RFC 9484): the [`PacketDevice`] that
/// connects it, the addresses that clients get, and the routes they may
/// use. [`server::IpProxy`](crate::server::IpProxy) serves it.
///
/// Every client gets addresses of its own from the pools, and the network
/// hands each packet of the device to the tunnel whose client has its
/// destination address. All else is up to what is behind the device: on
/// Linux, a TUN interface that has the [router
/// address](AddressPool::router) of each pool, IP forwarding turned on,
/// and a route or address translation for the pools. Packets between two
/// clients also go through the device, whose firewall can stop them.
///
/// Cloning it is cheap, and the clones are the same network. It works
/// while the future that [`build`](IpNetworkBuilder::build) returned with
/// it runs.
///
/// ```no_run
/// # async fn run(
/// #     tun: impl whitetext::connect_ip::PacketDevice + 'static,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::connect_ip::{AddressPool, IpNetwork, IpPrefix};
///
/// let clients = IpPrefix::new("10.8.0.0".parse()?, 16)?;
/// let office = IpPrefix::new("192.0.2.0".parse()?, 24)?;
/// let (network, driver) = IpNetwork::builder()
///     .pool(AddressPool::new(clients))?
///     .routes([office])
///     .build(tun);
/// tokio::spawn(driver);
/// # Ok(())
/// # }
/// ```
#[cfg_attr(
    feature = "connect-ip-dns",
    doc = r#"
It may also have nameservers and NAT64 translators for the clients
(draft-ietf-masque-connect-ip-dns-07), here for a part of all names, and
change them later:

```no_run
# async fn run(
#     builder: whitetext::connect_ip::IpNetworkBuilder,
#     tun: impl whitetext::connect_ip::PacketDevice + 'static,
# ) -> Result<(), Box<dyn std::error::Error>> {
use whitetext::connect_ip::{DnsConfiguration, Nameserver};

let office = DnsConfiguration {
    nameservers: vec![Nameserver::unencrypted(["192.0.2.53".parse()?])],
    internal_domains: vec!["corp.example".parse()?],
    search_domains: vec!["corp.example".parse()?],
};
let (network, driver) = builder.dns([office])?.build(tun);
tokio::spawn(driver);
// The nameserver is gone.
network.set_dns([])?;
# Ok(())
# }
```"#
)]
#[derive(Clone)]
pub struct IpNetwork {
    shared: Arc<Shared>,
    /// Packets of the clients for the device.
    outgoing: mpsc::Sender<Vec<u8>>,
}

impl fmt::Debug for IpNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpNetwork")
            .field("routes", &self.shared.routes)
            .field("mtu", &self.shared.mtu)
            .finish_non_exhaustive()
    }
}

impl IpNetwork {
    /// A network without addresses, to be set up.
    pub fn builder() -> IpNetworkBuilder {
        IpNetworkBuilder {
            pools: Vec::new(),
            routes: None,
            excluded: Vec::new(),
            client_routes: Vec::new(),
            max_addresses: 1,
            mtu: None,
            decrement: true,
            #[cfg(feature = "connect-ip-dns")]
            names: names::Names::default(),
        }
    }

    /// How many tunnels are open.
    pub fn tunnels(&self) -> usize {
        self.shared.table().tunnels.len()
    }

    /// Opens a tunnel for `scope`, whose name, if it has one, resolved to
    /// `resolved`.
    pub(crate) fn attach(
        &self,
        scope: &Scope,
        resolved: &[IpAddr],
    ) -> Result<Attachment, AttachError> {
        let shared = &self.shared;
        let routes = match &scope.target {
            ScopeTarget::Any => shared.routes.clone(),
            ScopeTarget::Prefix(prefix) => shared.routes.within(prefix),
            ScopeTarget::Name(_) => {
                let hosts = resolved.iter().map(|addr| IpPrefix::host(*addr));
                shared.routes.intersection(&RouteSet::from_prefixes(hosts))
            }
        };
        let mut routes = match scope.ipproto {
            None => routes,
            Some(protocol) => routes.for_protocol(protocol),
        };
        if routes.is_empty() {
            return Err(AttachError::Prohibited);
        }
        let mut table = shared.table();
        if table.closed {
            return Err(AttachError::Closed);
        }
        let id = table.next_id;
        table.next_id += 1;
        let mut leases = Vec::new();
        let mut routers = Vec::new();
        for v4 in [true, false] {
            let of_version = routes.of_version(v4);
            if of_version.is_empty() {
                continue;
            }
            let Some((prefix, router)) = table.lease(v4, None, id) else {
                // Routes are of no use without an address (§4.6).
                routes = routes.of_version(!v4);
                continue;
            };
            leases.push(AssignedAddress {
                request_id: 0,
                prefix,
            });
            if let Some(router) = router {
                if !is_link_local(router) {
                    routes = routes.with_icmp_to(router);
                }
                routers.push(router);
            }
        }
        if leases.is_empty() {
            return Err(AttachError::NoAddress);
        }
        let (queue, packets) = mpsc::channel(TUNNEL_QUEUE);
        let tunnel = Entry {
            queue,
            leases: leases.clone(),
            routes: Vec::new(),
            limit: RateLimit::new(),
        };
        table.tunnels.insert(id, tunnel);
        drop(table);
        Ok(Attachment {
            network: self.clone(),
            id,
            leases,
            routes,
            routers,
            #[cfg(feature = "connect-ip-dns")]
            for_network: names::is_for_network(scope),
            packets: tokio::sync::Mutex::new(packets),
        })
    }
}

/// Sets up an [`IpNetwork`].
#[derive(Clone, Debug)]
#[must_use]
pub struct IpNetworkBuilder {
    pools: Vec<AddressPool>,
    /// `None` for all addresses.
    routes: Option<Vec<IpPrefix>>,
    excluded: Vec<IpPrefix>,
    client_routes: Vec<IpPrefix>,
    max_addresses: usize,
    mtu: Option<u16>,
    decrement: bool,
    #[cfg(feature = "connect-ip-dns")]
    names: names::Names,
}

impl IpNetworkBuilder {
    /// Adds a pool of addresses for the clients. They get addresses, and
    /// so routes, only of the IP versions that have a pool. A client gets
    /// one from the first pool of each version that is not used up.
    ///
    /// Clients may drop the ICMP errors of a pool whose [router
    /// address](AddressPool::with_router) is a link-local one, since such
    /// packets are not to leave their link.
    ///
    /// Fails, with the only error there is, if the pool has addresses of an
    /// earlier one.
    pub fn pool(mut self, pool: AddressPool) -> Result<Self, InvalidPrefix> {
        let new = pool.prefix();
        let overlaps = |other: &AddressPool| {
            let other = other.prefix();
            other.contains(new.addr()) || new.contains(other.addr())
        };
        if self.pools.iter().any(overlaps) {
            return Err(InvalidPrefix);
        }
        self.pools.push(pool);
        Ok(self)
    }

    /// Where clients may send packets, replacing the default, which is
    /// everywhere: the Internet and private networks alike. The prefixes
    /// of [`UNROUTABLE`], such as loopback and link-local addresses, are
    /// always left out.
    pub fn routes(mut self, routes: impl IntoIterator<Item = IpPrefix>) -> Self {
        self.routes = Some(routes.into_iter().collect());
        self
    }

    /// Takes `prefixes` out of the routes.
    pub fn exclude(mut self, prefixes: impl IntoIterator<Item = IpPrefix>) -> Self {
        self.excluded.extend(prefixes);
        self
    }

    /// The networks that may be behind clients (§8.2), none by default. A
    /// client that advertises routes within `prefixes` gets the packets
    /// for them, and may send packets from there. The first client that
    /// advertises an address has it until its tunnel ends or it withdraws
    /// the route. A range of which another client has a part is left out
    /// whole, and a client that advertises more than 1024 ranges gets none.
    /// Any client may take any of these addresses, so use a network of its
    /// own for clients that differ in what they may have.
    pub fn accept_routes(mut self, prefixes: impl IntoIterator<Item = IpPrefix>) -> Self {
        self.client_routes.extend(prefixes);
        self
    }

    /// How many addresses of each IP version a client may ask for: 1 by
    /// default, and at least 1.
    pub fn max_addresses(mut self, max: usize) -> Self {
        self.max_addresses = max.max(1);
        self
    }

    /// The largest packet that passes in either direction, by default any.
    /// A larger one is answered with an ICMP error that names the MTU,
    /// but an IPv4 packet that may be fragmented passes, for the device's
    /// network stack or the client's to do so. IPv6 needs 1280 bytes at
    /// least, and a smaller MTU counts as that.
    pub fn mtu(mut self, mtu: u16) -> Self {
        let min = u16::try_from(MIN_IPV6_MTU).unwrap_or(u16::MAX);
        self.mtu = Some(mtu.max(min));
        self
    }

    /// Whether the network takes one off the hop limit of a packet before
    /// it goes to a client (§7.2), which it does by default. Turn it off
    /// when the network stack behind the device does.
    pub fn decrement_hop_limit(mut self, decrement: bool) -> Self {
        self.decrement = decrement;
        self
    }

    /// The network on `device`, and the future that carries its packets:
    /// run it in a task of its own. The future ends with the error of the
    /// device, or without one when the device was closed, which ends every
    /// tunnel, or when the network and all its tunnels are gone.
    pub fn build<D>(
        self,
        device: D,
    ) -> (
        IpNetwork,
        impl Future<Output = io::Result<()>> + Send + use<D>,
    )
    where
        D: PacketDevice + 'static,
    {
        let routes = self.routes.map_or_else(
            || RouteSet::from_prefixes(EVERYWHERE),
            RouteSet::from_prefixes,
        );
        let without = |routes: RouteSet, prefixes: &[IpPrefix]| {
            prefixes.iter().fold(routes, |r, prefix| r.without(prefix))
        };
        let routes = without(without(routes, &UNROUTABLE), &self.excluded);
        let mut client_routes = RouteSet::from_prefixes(self.client_routes);
        client_routes = without(client_routes, &UNROUTABLE);
        for pool in &self.pools {
            // Clients must not take the addresses of others.
            client_routes = client_routes.without(&pool.prefix());
            if let Some(router) = pool.router() {
                client_routes = client_routes.without(&IpPrefix::host(router));
            }
        }
        // One pool may have the router address of another.
        let mut owners = BTreeMap::new();
        for router in self.pools.iter().filter_map(AddressPool::router) {
            own(&mut owners, router, router, ROUTER);
        }
        let shared = Arc::new(Shared {
            closed: watch::Sender::new(false),
            table: Mutex::new(Table {
                closed: false,
                next_id: 0,
                pools: self.pools,
                owners,
                tunnels: HashMap::new(),
                limit: RateLimit::new(),
            }),
            routes,
            client_routes,
            max_addresses: self.max_addresses,
            mtu: self.mtu,
            decrement: self.decrement,
            #[cfg(feature = "connect-ip-dns")]
            names: watch::Sender::new(self.names),
        });
        let (outgoing, queue) = mpsc::channel(DEVICE_QUEUE);
        let network = IpNetwork {
            shared: Arc::clone(&shared),
            outgoing,
        };
        // Made here, so that it works for a driver that never runs too.
        (network, drive(device, Close(shared), queue))
    }
}

/// Both IP versions whole.
const EVERYWHERE: [IpPrefix; 2] = [IpPrefix::ALL_IPV4, IpPrefix::ALL_IPV6];

/// Carries packets between the device and the tunnels.
async fn drive<D: PacketDevice>(
    device: D,
    shared: Close,
    mut queue: mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    let send = async {
        while let Some(packet) = queue.recv().await {
            // An error drops the packet.
            let _ = device.send(&packet).await;
        }
        Ok(())
    };
    let receive = async {
        let mut buf = vec![0; MAX_PACKET];
        loop {
            let len = match device.recv(&mut buf).await? {
                0 => return Ok(()),
                len => len.min(MAX_PACKET),
            };
            if let Some(error) = shared.0.dispatch(&mut buf[..len]) {
                let _ = device.send(&error).await;
            }
        }
    };
    tokio::select! {
        ended = send => ended,
        ended = receive => ended,
    }
}

/// Ends the tunnels however the driver ends.
struct Close(Arc<Shared>);

impl Drop for Close {
    fn drop(&mut self) {
        let mut table = self.0.table();
        table.closed = true;
        table.tunnels.clear();
        drop(table);
        self.0.closed.send_replace(true);
    }
}

struct Shared {
    /// Tells the tunnels when the device is gone.
    closed: watch::Sender<bool>,
    table: Mutex<Table>,
    /// Where clients may send packets.
    routes: RouteSet,
    /// What clients may advertise.
    client_routes: RouteSet,
    max_addresses: usize,
    mtu: Option<u16>,
    decrement: bool,
    /// What clients are told about names.
    #[cfg(feature = "connect-ip-dns")]
    names: watch::Sender<names::Names>,
}

struct Table {
    /// Whether the device is gone.
    closed: bool,
    next_id: u64,
    pools: Vec<AddressPool>,
    /// The tunnel that each range of addresses belongs to, or [`ROUTER`],
    /// by its first address. The ranges do not overlap.
    owners: BTreeMap<IpAddr, Owned>,
    tunnels: HashMap<u64, Entry>,
    /// Limits the ICMP errors to the device about addresses that no tunnel
    /// has.
    limit: RateLimit,
}

struct Owned {
    end: IpAddr,
    tunnel: u64,
}

struct Entry {
    queue: mpsc::Sender<Vec<u8>>,
    leases: Vec<AssignedAddress>,
    /// The first addresses of the ranges it has for the client's routes.
    routes: Vec<IpAddr>,
    /// Limits the ICMP errors to the device about packets for the client,
    /// for each tunnel, so that others cannot use them up.
    limit: RateLimit,
}

impl Shared {
    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `packet` is too large to pass.
    fn too_big(&self, packet: &[u8]) -> Option<u16> {
        let mtu = self.mtu?;
        // An IPv4 packet without don't-fragment may be fragmented.
        let fits = packet.len() <= usize::from(mtu) || packet[0] >> 4 == 4 && packet[6] & 0x40 == 0;
        (!fits).then_some(mtu)
    }

    /// Hands a packet of the device to its tunnel, or returns the ICMP
    /// error for the device to pass on.
    fn dispatch(&self, packet: &mut [u8]) -> Option<Vec<u8>> {
        let info = parse_packet(packet).ok()?;
        let mut table = self.table();
        let owner = table.owner(info.destination);
        let Table {
            tunnels,
            pools,
            limit,
            ..
        } = &mut *table;
        let (error, limit) = match owner.and_then(|id| tunnels.get_mut(&id)) {
            None => {
                // Only for the addresses that clients would have.
                let ours = pools.iter().any(|p| p.prefix().contains(info.destination));
                (ours.then_some(IcmpError::AddressUnreachable)?, limit)
            }
            Some(tunnel) => {
                let error = if let Some(mtu) = self.too_big(packet) {
                    IcmpError::TooBig { mtu }
                } else if self.decrement && !decrement_hop_limit(packet).ok()? {
                    IcmpError::TimeExceeded
                } else {
                    // A full queue drops the packet.
                    let _ = tunnel.queue.try_send(packet.to_vec());
                    return None;
                };
                (error, &mut tunnel.limit)
            }
        };
        let v4 = info.source.is_ipv4();
        let mut routers = pools.iter().filter_map(AddressPool::router);
        let router = routers.find(|router| router.is_ipv4() == v4)?;
        let message = icmp_error(error, router, packet)?;
        limit.allow().then_some(message)
    }
}

impl Table {
    /// The tunnel that has `addr`.
    fn owner(&self, addr: IpAddr) -> Option<u64> {
        let (_, owned) = self.owners.range(..=addr).next_back()?;
        // Addresses of IPv4 come before those of IPv6.
        (owned.end >= addr).then_some(owned.tunnel)
    }

    /// Leases an address to `tunnel`, `preferred` if it is free: the
    /// lease, and the router address of its pool.
    fn lease(
        &mut self,
        v4: bool,
        preferred: Option<IpPrefix>,
        tunnel: u64,
    ) -> Option<(IpPrefix, Option<IpAddr>)> {
        let of_version = |pool: &&mut AddressPool| pool.prefix().addr().is_ipv4() == v4;
        // The pool of the preferred address first.
        let mut pools: Vec<_> = self.pools.iter_mut().filter(of_version).collect();
        if let Some(preferred) = preferred {
            pools.sort_by_key(|pool| !pool.prefix().contains(preferred.addr()));
        }
        let owners = &mut self.owners;
        for pool in pools {
            while let Some(prefix) = pool.lease(preferred) {
                // One with the router of another pool stays taken, so this
                // goes on at most once for each pool.
                if own(owners, prefix.addr(), prefix.last_addr(), tunnel) {
                    return Some((prefix, pool.router()));
                }
            }
        }
        None
    }

    /// Takes back a lease of `tunnel`.
    fn release(&mut self, lease: &IpPrefix, tunnel: u64) {
        if disown(&mut self.owners, lease.addr(), tunnel) {
            for pool in &mut self.pools {
                pool.release(lease);
            }
        }
    }
}

/// Makes `start` to `end` the tunnel's, unless a part of it has an owner.
fn own(owners: &mut BTreeMap<IpAddr, Owned>, start: IpAddr, end: IpAddr, tunnel: u64) -> bool {
    let last = owners.range(..=end).next_back();
    if last.is_some_and(|(_, owned)| owned.end >= start) {
        return false;
    }
    owners.insert(start, Owned { end, tunnel });
    true
}

/// Takes the range from `start` on back, if it is the tunnel's.
fn disown(owners: &mut BTreeMap<IpAddr, Owned>, start: IpAddr, tunnel: u64) -> bool {
    let owned = owners.get(&start).is_some_and(|o| o.tunnel == tunnel);
    if owned {
        owners.remove(&start);
    }
    owned
}

/// Whether packets of `addr` must stay on their link.
fn is_link_local(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

/// The tunnel of a client on a network, which gives its addresses back when
/// dropped. As a [`PacketDevice`], it gives the packets for the client.
pub(crate) struct Attachment {
    network: IpNetwork,
    id: u64,
    /// The addresses that the client has from the start.
    pub(crate) leases: Vec<AssignedAddress>,
    /// The routes that the client gets.
    pub(crate) routes: RouteSet,
    /// The proxy's addresses on the link, at most one of each version.
    routers: Vec<IpAddr>,
    /// Whether the client gets the DNS configuration.
    #[cfg(feature = "connect-ip-dns")]
    for_network: bool,
    packets: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
}

/// Why a network does not take a tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttachError {
    /// It has no routes in the scope.
    Prohibited,
    /// Its addresses are used up.
    NoAddress,
    /// Its device is gone.
    Closed,
}

/// A Request ID that the client used before (§4.7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReusedRequestId;

impl Attachment {
    /// Completes once the device is gone.
    pub(crate) async fn closed(&self) {
        let mut closed = self.network.shared.closed.subscribe();
        // The sender lives as long as the network.
        let _ = closed.wait_for(|closed| *closed).await;
    }

    /// The proxy's address on the link.
    pub(crate) fn router(&self, v4: bool) -> Option<IpAddr> {
        self.routers.iter().copied().find(|r| r.is_ipv4() == v4)
    }

    /// Whether `packet` of the client is too large to pass.
    pub(crate) fn too_big(&self, packet: &[u8]) -> Option<u16> {
        self.network.shared.too_big(packet)
    }

    /// Hands a packet of the client to the device, once there is room.
    pub(crate) async fn forward(&self, packet: Vec<u8>) {
        let _ = self.network.outgoing.send(packet).await;
    }

    /// Answers requests of the client for addresses (§4.7.2): all that it
    /// has now, and refusals.
    ///
    /// The address that the client has from the start answers its first
    /// request of the IP version, or gives way to the one it asks for if
    /// that is free. More addresses are leased up to the network's limit.
    pub(crate) fn request(
        &self,
        requests: &[RequestedAddress],
    ) -> Result<Vec<AssignedAddress>, ReusedRequestId> {
        let shared = &self.network.shared;
        let mut table = shared.table();
        let mut refusals = Vec::new();
        let Some(tunnel) = table.tunnels.get(&self.id) else {
            return Ok(Vec::new());
        };
        let mut leases = tunnel.leases.clone();
        // Before anything changes.
        let mut used: HashSet<u64> = leases.iter().map(|lease| lease.request_id).collect();
        if !requests.iter().all(|r| used.insert(r.request_id)) {
            return Err(ReusedRequestId);
        }
        for request in requests {
            let id = request.request_id;
            let v4 = request.prefix.addr().is_ipv4();
            let of_version = |lease: &AssignedAddress| lease.prefix.addr().is_ipv4() == v4;
            // A version without a lease was not to be had, or is not in
            // the scope.
            let held = leases.iter().filter(|lease| of_version(lease)).count();
            let unspecified = request.prefix.addr().is_unspecified();
            let preferred = (!unspecified).then_some(request.prefix);
            let first = leases
                .iter_mut()
                .find(|lease| of_version(lease) && lease.request_id == 0);
            if let Some(lease) = first {
                if let Some(wanted) = preferred
                    && wanted != lease.prefix
                    && let Some((got, _)) = table.lease(v4, preferred, self.id)
                {
                    // Another address than the wanted one is no better.
                    let unused = if got == wanted {
                        std::mem::replace(&mut lease.prefix, got)
                    } else {
                        got
                    };
                    table.release(&unused, self.id);
                }
                lease.request_id = id;
            } else if (1..shared.max_addresses).contains(&held)
                && let Some((prefix, _)) = table.lease(v4, preferred, self.id)
            {
                leases.push(AssignedAddress {
                    request_id: id,
                    prefix,
                });
            } else {
                refusals.push(AssignedAddress::refusal(id, &request.prefix));
            }
        }
        if let Some(tunnel) = table.tunnels.get_mut(&self.id) {
            tunnel.leases.clone_from(&leases);
        }
        leases.append(&mut refusals);
        Ok(leases)
    }

    /// Takes the routes that the client advertised in place of its earlier
    /// ones, as far as the network accepts them and no other client has
    /// them: those that count.
    pub(crate) fn accept_routes(&self, advertised: &RouteSet) -> RouteSet {
        let shared = &self.network.shared;
        let accepted = advertised.intersection(&shared.client_routes);
        let mut table = shared.table();
        let Table {
            tunnels, owners, ..
        } = &mut *table;
        let Some(tunnel) = tunnels.get_mut(&self.id) else {
            return RouteSet::new();
        };
        for start in tunnel.routes.drain(..) {
            disown(owners, start, self.id);
        }
        if accepted.ranges().len() > MAX_CLIENT_RANGES {
            return RouteSet::new();
        }
        let mut owned = accepted.any_protocol().ranges().to_vec();
        owned.retain(|range| own(owners, range.start, range.end, self.id));
        tunnel.routes.extend(owned.iter().map(|range| range.start));
        // In order and apart, as they were.
        let owned = RouteSet::from_ranges(owned).unwrap_or_default();
        accepted.intersection(&owned)
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        let mut table = self.network.shared.table();
        // Without an entry, the network closed.
        let Some(tunnel) = table.tunnels.remove(&self.id) else {
            return;
        };
        for lease in &tunnel.leases {
            table.release(&lease.prefix, self.id);
        }
        for start in &tunnel.routes {
            disown(&mut table.owners, *start, self.id);
        }
    }
}

impl PacketDevice for Attachment {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(packet) = self.packets.lock().await.recv().await else {
            return Ok(0);
        };
        let len = packet.len().min(buf.len());
        buf[..len].copy_from_slice(&packet[..len]);
        Ok(len)
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.forward(packet.to_vec()).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
