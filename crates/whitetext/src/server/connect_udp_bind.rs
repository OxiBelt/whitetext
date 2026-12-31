//! Bound UDP tunnels of a UDP proxy
//! (draft-ietf-masque-connect-udp-listen-16).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use whitetext_core::connect_udp::bind::{
    BindScope, Contexts, MAX_DATAGRAM, Role, header_value, public_addresses_value,
};
use whitetext_core::proxy_status::ErrorType;
use whitetext_core::{HeaderName, ResponseHead};

use super::connect_udp::{Allow, End, FLUSH_TIMEOUT, Idle, MAX_PAYLOAD, is_unicast};
use crate::capsule::{Config, Upgrade};
use crate::connect_udp::bind::{BoundEvent, BoundReceiver, BoundTunnel, DEFAULT_MAX_CONTEXTS};
use crate::error::ErrorKind;

/// How many ports of a range are tried for a tunnel.
const MAX_TRIES: usize = 1024;
/// How many before other tasks get a turn.
const TRIES: usize = 64;

/// Where a [`UdpProxy`](super::UdpProxy) listens for the clients of bound
/// tunnels: an address of each IP version that it has, on which every
/// tunnel gets a port of its own.
///
/// ```
/// # fn run() -> std::io::Result<()> {
/// use whitetext::server::BindAddresses;
///
/// let addresses = BindAddresses::new()
///     .address("192.0.2.45".parse().unwrap())?
///     .address("2001:db8::1234".parse().unwrap())?
///     .ports(49152..=65535);
/// # Ok(())
/// # }
/// # run().unwrap();
/// ```
#[derive(Clone, Debug)]
pub struct BindAddresses {
    v4: Option<Address>,
    v6: Option<Address>,
    ports: Option<RangeInclusive<u16>>,
    max_contexts: usize,
}

#[derive(Clone, Copy, Debug)]
struct Address {
    /// The address that the sockets are bound to.
    local: IpAddr,
    /// The address that peers send to.
    public: IpAddr,
}

impl Default for BindAddresses {
    fn default() -> Self {
        Self::new()
    }
}

impl BindAddresses {
    /// No address yet: with none, the proxy serves no bound tunnels.
    pub fn new() -> Self {
        Self {
            v4: None,
            v6: None,
            ports: None,
            max_contexts: DEFAULT_MAX_CONTEXTS,
        }
    }

    /// Listens on `address`, an address of this host that peers can send
    /// to, in place of an earlier one of the same IP version. Fails for an
    /// address that nobody can send to, such as `0.0.0.0`.
    pub fn address(self, address: IpAddr) -> io::Result<Self> {
        self.translated(address, address)
    }

    /// Listens on `local`, which may be unspecified, for what peers send to
    /// `public`: for a host behind a static address translation that leaves
    /// the ports as they are, as cloud providers have. Fails when the IP
    /// versions differ or nobody can send to `public`.
    pub fn translated(mut self, local: IpAddr, public: IpAddr) -> io::Result<Self> {
        let usable = is_unicast(&SocketAddr::new(public, 1)) && public.to_canonical() == public;
        if !usable || local.is_ipv4() != public.is_ipv4() || local.to_canonical() != local {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an address that peers can send to",
            ));
        }
        let address = Some(Address { local, public });
        match public {
            IpAddr::V4(_) => self.v4 = address,
            IpAddr::V6(_) => self.v6 = address,
        }
        Ok(self)
    }

    /// The ports for tunnels, such as those that a firewall lets through:
    /// each gets a free one at random. By default the operating system
    /// chooses. Port 0 is left out. The proxy tries 1024 ports in a row
    /// before it refuses a tunnel for want of one.
    pub fn ports(mut self, ports: RangeInclusive<u16>) -> Self {
        self.ports = Some((*ports.start()).max(1)..=*ports.end());
        self
    }

    /// How many contexts may be open in a tunnel (§9), 1024 by default. The
    /// proxy refuses more.
    pub fn max_contexts(mut self, max: usize) -> Self {
        self.max_contexts = max;
        self
    }

    /// Whether there is an address to listen on.
    pub(super) fn is_enabled(&self) -> bool {
        self.v4.is_some() || self.v6.is_some()
    }

    /// Whether peers of the IP version of `address` can be reached.
    pub(super) fn has_family(&self, address: &SocketAddr) -> bool {
        match address {
            SocketAddr::V4(_) => self.v4.is_some(),
            SocketAddr::V6(_) => self.v6.is_some(),
        }
    }

    /// Opens a socket on each address for a tunnel.
    pub(super) async fn open(&self) -> Result<Sockets, ErrorType> {
        let open = async |address: Option<Address>| match address {
            Some(address) => self.open_one(address).await.map(Some),
            None => Ok(None),
        };
        let sockets = async {
            Ok(Sockets {
                v4: open(self.v4).await?,
                v6: open(self.v6).await?,
            })
        };
        sockets
            .await
            .map_err(|error: io::Error| match error.kind() {
                io::ErrorKind::AddrInUse => ErrorType::ConnectionLimitReached,
                _ => ErrorType::ProxyInternalError,
            })
    }

    /// Binds a socket, and the address that peers reach it at.
    async fn open_one(&self, address: Address) -> io::Result<(UdpSocket, SocketAddr)> {
        let bind = async |port| {
            let socket = UdpSocket::bind((address.local, port)).await?;
            let port = socket.local_addr()?.port();
            Ok((socket, SocketAddr::new(address.public, port)))
        };
        let Some(ports) = &self.ports else {
            return bind(0).await;
        };
        let first = usize::from(*ports.start());
        let count = ports.len();
        let random = u32::from_le_bytes(*crate::random::bytes().first_chunk().unwrap_or(&[0; 4]));
        let offset = random as usize % count.max(1);
        let mut failure = io::Error::from(io::ErrorKind::AddrInUse);
        for i in 0..count.min(MAX_TRIES) {
            // Within the range, so it fits.
            let port = u16::try_from(first + (offset + i) % count).unwrap_or(0);
            match bind(port).await {
                // Windows keeps some ports to itself.
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                    ) =>
                {
                    failure = error;
                }
                result => return result,
            }
            if i % TRIES == TRIES - 1 {
                tokio::task::yield_now().await;
            }
        }
        Err(failure)
    }

    /// The limit of [`max_contexts`](Self::max_contexts).
    pub(super) fn limit(&self) -> usize {
        self.max_contexts
    }
}

/// The sockets of a tunnel, with their public addresses.
#[derive(Debug)]
pub(super) struct Sockets {
    v4: Option<(UdpSocket, SocketAddr)>,
    v6: Option<(UdpSocket, SocketAddr)>,
}

impl Sockets {
    fn public(&self) -> Vec<SocketAddr> {
        let sockets = [&self.v4, &self.v6].into_iter().flatten();
        sockets.map(|(_, public)| *public).collect()
    }

    /// Adds the fields of a bound tunnel to the response that opens it
    /// (§6, §7).
    pub(super) fn announce(&self, head: &mut ResponseHead) {
        head.headers
            .append(HeaderName::CONNECT_UDP_BIND, header_value());
        if let Some(value) = public_addresses_value(&self.public()) {
            head.headers.append(HeaderName::PROXY_PUBLIC_ADDRESS, value);
        }
    }

    /// Sends `payload` to `to`. As UDP does, it loses what cannot be sent.
    async fn send(&self, to: SocketAddr, payload: &[u8]) {
        let socket = match to {
            SocketAddr::V4(_) => &self.v4,
            SocketAddr::V6(_) => &self.v6,
        };
        if let Some((socket, _)) = socket {
            let _ = socket.send_to(payload, to).await;
        }
    }
}

/// The capsules that a bound tunnel takes: those of `config`, but at least
/// every datagram.
pub(super) fn capsule_config(config: Config) -> Config {
    config.max_value_len(config.max_value_len.max(MAX_DATAGRAM))
}

/// A tunnel to serve.
pub(super) struct Bound {
    pub(super) scope: BindScope,
    /// The address of the target, if the scope has one.
    pub(super) target: Option<SocketAddr>,
    pub(super) sockets: Sockets,
    pub(super) allow: Allow,
    pub(super) limit: usize,
    pub(super) idle: Option<Duration>,
}

impl Bound {
    /// Relays UDP payloads between the tunnel and its sockets, until the
    /// client ends the tunnel, breaks its rules or leaves it idle.
    pub(super) async fn serve(self, upgrade: Upgrade) {
        let Ok(tunnel) = upgrade.await else {
            return;
        };
        let mut contexts = Contexts::new(Role::Proxy, &self.scope, self.limit);
        contexts.set_public_addresses(self.sockets.public());
        if let Some(target) = self.target {
            contexts.resolve_target(target);
        }
        let allow = Arc::clone(&self.allow);
        // Every peer of the uncompressed context is checked on its own.
        let tunnel = BoundTunnel::new(tunnel, contexts)
            .allow(move |peer| peer.is_none_or(|peer| may_reach(&allow, peer)));
        let (mut sender, receiver) = tunnel.split();
        let idle = Idle::new();
        let incoming = async |socket: &Option<(UdpSocket, SocketAddr)>| {
            let Some((socket, _)) = socket else {
                return std::future::pending().await;
            };
            let mut buf = vec![0; MAX_PAYLOAD];
            loop {
                let (n, from) = match socket.recv_from(&mut buf).await {
                    Ok(received) => received,
                    Err(error) if is_of_a_peer(&error) => continue,
                    Err(_) => return End::Finish,
                };
                if !may_reach(&self.allow, from) {
                    continue;
                }
                match sender.send(from, &buf[..n]).await {
                    Ok(()) => idle.touch(),
                    // No context lets the peer in (§8.1).
                    Err(error) if matches!(error.kind(), ErrorKind::Bind(_)) => {}
                    Err(_) => return End::Abort,
                }
            }
        };
        let end = tokio::select! {
            end = self.outgoing(receiver, &idle) => end,
            end = incoming(&self.sockets.v4) => end,
            end = incoming(&self.sockets.v6) => end,
            () = idle.expired(self.idle) => End::Finish,
        };
        // What was taken from the sockets still goes out. Dropping the
        // sender aborts the stream.
        if end == End::Finish {
            let _ = tokio::time::timeout(FLUSH_TIMEOUT, sender.finish()).await;
        }
    }

    /// Sends what comes from the client on to its peers.
    async fn outgoing(&self, mut receiver: BoundReceiver, idle: &Idle) -> End {
        while let Some(event) = receiver.recv().await {
            let (to, payload) = match event {
                Ok(BoundEvent::Datagram(peer, payload)) => (Some(peer), payload),
                Ok(BoundEvent::Target(payload)) => (self.target, payload),
                Ok(_) => continue,
                // The client broke the protocol (§3), or is gone.
                Err(_) => return End::Abort,
            };
            idle.touch();
            if let Some(to) = to
                && may_reach(&self.allow, to)
            {
                self.sockets.send(to, &payload).await;
            }
        }
        End::Finish
    }
}

/// Whether a tunnel may exchange packets with `peer`, which `allow` has a
/// say in. IPv4-mapped IPv6 addresses never pass: an IPv6 socket might send
/// to the IPv4 address, which `allow` was not asked about.
fn may_reach(allow: &Allow, peer: SocketAddr) -> bool {
    peer.port() != 0 && peer.ip().to_canonical() == peer.ip() && is_unicast(&peer) && allow(peer)
}

/// Whether a socket error tells of an earlier packet to one peer, which is
/// no reason to end the tunnel to the others. Windows reports ICMP errors
/// this way.
fn is_of_a_peer(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

    #[test]
    fn addresses_are_checked() {
        let new = BindAddresses::new;
        assert!(!new().is_enabled());
        let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        assert!(new().address(any).is_err());
        assert!(new().address(mapped).is_err());
        assert!(new().address(Ipv4Addr::BROADCAST.into()).is_err());
        assert!(new().translated(any, V6).is_err());
        let v4 = new().translated(any, V4).unwrap();
        assert!(v4.has_family(&SocketAddr::new(V4, 1)));
        assert!(!v4.has_family(&SocketAddr::new(V6, 1)));
    }

    #[tokio::test]
    async fn ports_of_a_range_run_out() {
        // Below the ports that operating systems give to other sockets.
        let mut port = 30_000;
        let taken = loop {
            match UdpSocket::bind((V4, port)).await {
                Ok(socket) => break socket,
                Err(_) => port += 1,
            }
        };
        let addresses = BindAddresses::new().address(V4).unwrap();
        let full = addresses.clone().ports(port..=port).open().await;
        assert_eq!(full.unwrap_err(), ErrorType::ConnectionLimitReached);
        #[allow(clippy::reversed_empty_ranges)]
        let empty = addresses.clone().ports(2..=1).open().await;
        assert_eq!(empty.unwrap_err(), ErrorType::ConnectionLimitReached);
        drop(taken);
        let sockets = addresses.ports(port..=port).open().await.unwrap();
        assert_eq!(sockets.public(), [SocketAddr::new(V4, port)]);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_tunnels_expire() {
        let idle = Idle::new();
        let limit = Duration::from_secs(120);
        let wait = async |seconds| {
            let seconds = Duration::from_secs(seconds);
            tokio::time::timeout(seconds, idle.expired(Some(limit))).await
        };
        assert!(wait(100).await.is_err());
        idle.touch();
        assert!(wait(100).await.is_err());
        assert!(wait(21).await.is_ok());
        let never = tokio::time::timeout(limit * 1000, idle.expired(None));
        assert!(never.await.is_err());
    }

    #[test]
    fn peers_are_checked() {
        let allow: Allow = Arc::new(|peer: SocketAddr| peer.port() != 9);
        for (peer, reached) in [
            ("192.0.2.1:53", true),
            ("[2001:db8::1]:53", true),
            ("192.0.2.1:9", false),
            ("192.0.2.1:0", false),
            ("0.0.0.0:53", false),
            ("255.255.255.255:53", false),
            ("224.0.0.1:53", false),
            ("[ff02::1]:53", false),
            ("[::ffff:192.0.2.1]:53", false),
        ] {
            assert_eq!(may_reach(&allow, peer.parse().unwrap()), reached, "{peer}");
        }
    }
}
