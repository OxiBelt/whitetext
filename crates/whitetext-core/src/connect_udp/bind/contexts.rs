//! The Context IDs of a bound UDP tunnel at one end (§3).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;
use core::net::SocketAddr;

use super::{
    BindCapsule, BindScope, BindViolation, Context, decode_uncompressed, encode_uncompressed,
    without_zone,
};
use crate::capsule::varint;
use crate::connect_udp::{MAX_UDP_PAYLOAD, UDP_CONTEXT_ID, encode_udp_payload};

/// How many ranges of closed Context IDs of the peer are remembered. A peer
/// that allocates them in order needs one.
const MAX_RANGES: usize = 1024;

/// Which end of the tunnel a [`Contexts`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// The client that asked for the tunnel.
    Client,
    /// The UDP proxy that serves it.
    Proxy,
}

/// The state of a bound UDP tunnel at one end: which Context IDs are open,
/// what they stand for, and so how a UDP payload travels to or from a peer
/// (§3, §4, §5).
///
/// - Either end [opens](Self::open) a compressed context for a peer, and
///   the client the uncompressed one, through which every other peer is
///   reached. Without that the proxy passes on only packets from peers
///   that have a context, as a firewall does (§8.1).
/// - [`receive`](Self::receive) takes the peer's capsules, accepts or
///   refuses its registrations, and gives the capsules to answer with.
/// - [`encode`](Self::encode) and [`decode`](Self::decode) write and read
///   the HTTP Datagrams.
/// - Context ID 0 goes to the target of the request if that had one (§3).
///
/// Capsules must be sent in the order in which they were made, and a
/// datagram after the capsules that were made before it was encoded.
///
/// ```
/// use whitetext_core::connect_udp::bind::{
///     BindCapsule, BindScope, Contexts, Datagram, Role,
/// };
///
/// let mut client = Contexts::new(Role::Client, &BindScope::Any, 16);
/// let mut proxy = Contexts::new(Role::Proxy, &BindScope::Any, 16);
///
/// // The client lets every peer send to it.
/// let (_, assign) = client.open(None)?;
/// let received = proxy.receive(&assign, |_| true)?;
/// assert_eq!(received.replies, [BindCapsule::Ack(2)]);
/// client.receive(&received.replies[0], |_| true)?;
///
/// // The proxy passes a packet on.
/// let peer = "192.0.2.42:50000".parse()?;
/// let mut datagram = Vec::new();
/// proxy.encode(peer, b"hello", &mut datagram)?;
/// let decoded = client.decode(&datagram)?;
/// assert_eq!(decoded, Some(Datagram::Peer(peer, b"hello")));
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct Contexts {
    role: Role,
    target: Zero,
    limit: usize,
    /// The next Context ID that this end allocates.
    next_id: u64,
    open: BTreeMap<u64, Entry>,
    /// The compressed contexts by their peer.
    by_peer: BTreeMap<SocketAddr, u64>,
    uncompressed: Option<u64>,
    /// The Context IDs that the peer allocated so far.
    seen: Seen,
    /// The public addresses of the proxy, if they are known.
    public: Vec<SocketAddr>,
}

/// What Context ID 0 stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Zero {
    /// Nothing: the request was for `*`.
    Forbidden,
    /// The target of the request, with its address if it is known.
    Target(Option<SocketAddr>),
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    peer: Option<SocketAddr>,
    /// Whether the other end knows of the context for sure: it opened or
    /// acknowledged it.
    settled: bool,
}

/// What [`Contexts::receive`] made of a capsule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Received {
    /// What changed, if anything did.
    pub event: Option<ContextEvent>,
    /// The capsules to answer with, at most two. An end must limit how many
    /// it holds back while it cannot send them, and abort the stream beyond
    /// that (§9).
    pub replies: Vec<BindCapsule>,
}

/// A change of the open contexts that the peer made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContextEvent {
    /// The peer opened this context, and this end accepted it.
    Opened(Context),
    /// The peer asked for this context, and this end refused it.
    Refused(Context),
    /// The peer accepted this context, which this end had opened.
    Accepted(Context),
    /// The peer closed this context, or refused it if it had not accepted
    /// it before.
    Closed(Context),
}

/// A UDP payload that came in an HTTP Datagram of a bound tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Datagram<'a> {
    /// To or from the target of the request (Context ID 0, §3).
    Target(&'a [u8]),
    /// To or from this peer.
    Peer(SocketAddr, &'a [u8]),
}

impl Contexts {
    /// A tunnel for `scope` that has just been opened, with room for
    /// `limit` contexts of both ends together (§9). When the target of the
    /// scope is a name, a proxy sets its address with
    /// [`resolve_target`](Self::resolve_target).
    pub fn new(role: Role, scope: &BindScope, limit: usize) -> Self {
        Self {
            role,
            target: match scope {
                BindScope::Any => Zero::Forbidden,
                BindScope::Target(target) => Zero::Target(target.socket_addr()),
            },
            limit,
            next_id: match role {
                Role::Client => 2,
                Role::Proxy => 1,
            },
            open: BTreeMap::new(),
            by_peer: BTreeMap::new(),
            uncompressed: None,
            seen: Seen::default(),
            public: Vec::new(),
        }
    }

    /// The public addresses of the proxy, of its `Proxy-Public-Address`
    /// field ([`public_addresses`](super::public_addresses)). From then on,
    /// peers of an IP version that none of them has are out of reach
    /// (§7): their contexts are neither opened nor accepted, and nothing is
    /// sent to them. An empty list lifts that.
    pub fn set_public_addresses(&mut self, addresses: Vec<SocketAddr>) {
        self.public = addresses;
    }

    /// The addresses of [`set_public_addresses`](Self::set_public_addresses).
    pub fn public_addresses(&self) -> &[SocketAddr] {
        &self.public
    }

    /// The address that the target of the request stands for, whose
    /// payloads then travel in Context ID 0. Does nothing in a tunnel for
    /// `*`.
    pub fn resolve_target(&mut self, address: SocketAddr) {
        if let Zero::Target(known) = &mut self.target {
            *known = Some(without_zone(address));
        }
    }

    /// Which end this is.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Opens a context: a compressed one for `peer`, or with `None` the
    /// uncompressed one, which only a client may (§4). Returns it with the
    /// capsule to send. It can be used at once, before the peer accepts it
    /// (§3.1).
    ///
    /// Fails when there is one already ([`BindError::AlreadyOpen`]), at the
    /// limit, for a peer of an IP version that the proxy does not have
    /// ([`BindError::AddressFamily`]), and at a proxy without an open
    /// uncompressed context: the client would then get packets from peers
    /// that it did not choose (§3.1).
    pub fn open(&mut self, peer: Option<SocketAddr>) -> Result<(Context, BindCapsule), BindError> {
        let peer = peer.map(without_zone);
        if self.role == Role::Proxy && (peer.is_none() || self.uncompressed.is_none()) {
            return Err(BindError::ClientOnly);
        }
        if !self.has_family(peer) {
            return Err(BindError::AddressFamily);
        }
        if self.find(peer).is_some() {
            return Err(BindError::AlreadyOpen);
        }
        if self.open.len() >= self.limit || self.next_id > varint::MAX {
            return Err(BindError::TooManyContexts);
        }
        let context = Context {
            id: self.next_id,
            peer,
        };
        self.next_id += 2;
        self.insert(context, false);
        Ok((context, BindCapsule::Assign(context)))
    }

    /// Closes the context `id`, whichever end opened it (§3.3): the capsule
    /// to send, or `None` when it is not open.
    pub fn close(&mut self, id: u64) -> Option<BindCapsule> {
        self.remove(id).map(|_| BindCapsule::Close(id))
    }

    /// Takes a capsule of the peer.
    ///
    /// `allow` says whether to accept a context for a peer, or with `None`
    /// the uncompressed one. A proxy must refuse peers that it would not
    /// open a plain tunnel to (§9). Whatever `allow` says, contexts over the
    /// limit are refused, and a client refuses those of a proxy while its
    /// uncompressed context is closed, since the proxy may not open any
    /// then. If both ends opened a context for the same peer, the client's
    /// stays (§3.1).
    ///
    /// Fails when the peer broke the protocol: the stream must then be
    /// aborted. That is a Context ID that was used before or that the
    /// peer may not allocate, a second context for one peer, the
    /// uncompressed context opened twice or by a proxy, and an
    /// acknowledgement of a context that this end never opened.
    pub fn receive(
        &mut self,
        capsule: &BindCapsule,
        allow: impl FnOnce(Option<SocketAddr>) -> bool,
    ) -> Result<Received, BindViolation> {
        match *capsule {
            BindCapsule::Assign(context) => self.assigned(context, allow),
            BindCapsule::Ack(id) => {
                if !self.allocated(id) {
                    return Err(BindViolation("acknowledgement of an unknown Context ID"));
                }
                // This end may have closed it in the meantime.
                let event = self.open.get_mut(&id).and_then(|entry| {
                    let first = !core::mem::replace(&mut entry.settled, true);
                    let peer = entry.peer;
                    first.then_some(ContextEvent::Accepted(Context { id, peer }))
                });
                Ok(Received {
                    event,
                    replies: Vec::new(),
                })
            }
            BindCapsule::Close(id) => {
                if id == UDP_CONTEXT_ID {
                    return Err(BindViolation("capsule for Context ID 0"));
                }
                Ok(Received {
                    event: self.remove(id).map(ContextEvent::Closed),
                    replies: Vec::new(),
                })
            }
        }
    }

    fn assigned(
        &mut self,
        context: Context,
        allow: impl FnOnce(Option<SocketAddr>) -> bool,
    ) -> Result<Received, BindViolation> {
        let Context { id, peer } = context;
        if id == UDP_CONTEXT_ID || id % 2 == self.next_id % 2 {
            return Err(BindViolation("Context ID that the peer may not allocate"));
        }
        if self.open.contains_key(&id) || !self.seen.insert(id / 2) {
            return Err(BindViolation("Context ID used again"));
        }
        if peer.is_none() && self.role == Role::Client {
            return Err(BindViolation("uncompressed context opened by a proxy"));
        }
        let mut replies = Vec::new();
        if let Some(open) = self.find(peer) {
            if !self.allocated(open) {
                return Err(BindViolation("second context for the same peer"));
            }
            // Both ends opened one: that of the proxy closes.
            if self.role == Role::Client {
                return Ok(Received {
                    event: Some(ContextEvent::Refused(context)),
                    replies: alloc::vec![BindCapsule::Close(id)],
                });
            }
            replies.extend(self.close(open));
        }
        let accepted = self.open.len() < self.limit
            && (self.role == Role::Proxy || self.uncompressed.is_some())
            && self.has_family(peer)
            && allow(peer);
        let event = if accepted {
            self.insert(context, true);
            replies.push(BindCapsule::Ack(id));
            ContextEvent::Opened(context)
        } else {
            replies.push(BindCapsule::Close(id));
            ContextEvent::Refused(context)
        };
        Ok(Received {
            event: Some(event),
            replies,
        })
    }

    /// Appends the payload of an HTTP Datagram that carries `payload` to
    /// `peer`, at a client, or from it, at a proxy: in the compressed
    /// context of the peer, in Context ID 0 if it is the target of the
    /// request, or else in the uncompressed context. A context that the
    /// other end has yet to accept is used only if there is no other way.
    ///
    /// Fails, appending nothing, with [`BindError::NoContext`] when there is
    /// no context for the peer, for which a proxy drops the packet (§8),
    /// with [`BindError::AddressFamily`], and for a payload longer than
    /// [`MAX_UDP_PAYLOAD`].
    pub fn encode(
        &self,
        peer: SocketAddr,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), BindError> {
        match self.checked_route(peer, payload)? {
            Route::Target => out.push(0),
            Route::Compressed(id) => {
                varint::encode(id, out);
            }
            Route::Uncompressed(id) => {
                return encode_uncompressed(id, without_zone(peer), payload, out)
                    .map_err(|_| BindError::TooLong);
            }
        }
        out.extend_from_slice(payload);
        Ok(())
    }

    /// Appends the payload of an HTTP Datagram that carries `payload` to or
    /// from the target of the request, whose address a client need not
    /// know. Fails with [`BindError::NoContext`] in a tunnel for `*`.
    pub fn encode_to_target(&self, payload: &[u8], out: &mut Vec<u8>) -> Result<(), BindError> {
        self.check_target(payload)?;
        encode_udp_payload(payload, out).map_err(|_| BindError::TooLong)
    }

    /// Whether [`encode`](Self::encode) takes `payload` for `peer`.
    pub fn check(&self, peer: SocketAddr, payload: &[u8]) -> Result<(), BindError> {
        self.checked_route(peer, payload).map(|_| ())
    }

    /// Whether [`encode_to_target`](Self::encode_to_target) takes `payload`.
    pub fn check_target(&self, payload: &[u8]) -> Result<(), BindError> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(BindError::TooLong);
        }
        match self.target {
            Zero::Forbidden => Err(BindError::NoContext),
            Zero::Target(_) => Ok(()),
        }
    }

    /// Reads the payload of an HTTP Datagram. `Ok(None)` is one to drop:
    /// its context is unknown or closed (§3.3), it is cut short, or the
    /// payload in a context is longer than [`MAX_UDP_PAYLOAD`].
    ///
    /// Fails when the stream must be aborted: for Context ID 0 in a tunnel
    /// for `*` (§3), or with a payload longer than [`MAX_UDP_PAYLOAD`] in
    /// it otherwise (RFC 9298 §5).
    pub fn decode<'a>(&self, datagram: &'a [u8]) -> Result<Option<Datagram<'a>>, BindViolation> {
        let Some((id, len)) = varint::decode(datagram) else {
            return Ok(None);
        };
        let payload = &datagram[len..];
        if id == UDP_CONTEXT_ID {
            if self.target == Zero::Forbidden {
                return Err(BindViolation("datagram with Context ID 0"));
            }
            if payload.len() > MAX_UDP_PAYLOAD {
                return Err(BindViolation("UDP payload longer than 65527 bytes"));
            }
            return Ok(Some(Datagram::Target(payload)));
        }
        Ok(match self.open.get(&id).map(|entry| entry.peer) {
            Some(Some(peer)) if payload.len() <= MAX_UDP_PAYLOAD => {
                Some(Datagram::Peer(peer, payload))
            }
            Some(None) => {
                decode_uncompressed(payload).map(|(peer, payload)| Datagram::Peer(peer, payload))
            }
            _ => None,
        })
    }

    /// The open context of `peer`, or with `None` the uncompressed one.
    pub fn context(&self, peer: Option<SocketAddr>) -> Option<Context> {
        let peer = peer.map(without_zone);
        self.find(peer).map(|id| Context { id, peer })
    }

    /// The open contexts, in the order of their Context IDs.
    pub fn iter(&self) -> impl Iterator<Item = Context> {
        self.open.iter().map(|(&id, entry)| Context {
            id,
            peer: entry.peer,
        })
    }

    /// How many contexts are open.
    pub fn len(&self) -> usize {
        self.open.len()
    }

    /// Whether no context is open.
    pub fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    /// Whether the proxy has an address of the IP version of `peer`, as
    /// far as this end knows.
    fn has_family(&self, peer: Option<SocketAddr>) -> bool {
        self.public.is_empty()
            || peer.is_none_or(|peer| self.public.iter().any(|a| a.is_ipv4() == peer.is_ipv4()))
    }

    fn checked_route(&self, peer: SocketAddr, payload: &[u8]) -> Result<Route, BindError> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(BindError::TooLong);
        }
        if !self.has_family(Some(peer)) {
            return Err(BindError::AddressFamily);
        }
        self.route(without_zone(peer)).ok_or(BindError::NoContext)
    }

    fn route(&self, peer: SocketAddr) -> Option<Route> {
        let settled = |id: &u64| self.open.get(id).is_some_and(|entry| entry.settled);
        let compressed = self.by_peer.get(&peer).copied();
        let uncompressed = self.uncompressed;
        if let Some(id) = compressed.filter(settled) {
            return Some(Route::Compressed(id));
        }
        if self.target == Zero::Target(Some(peer)) {
            return Some(Route::Target);
        }
        if let Some(id) = uncompressed.filter(settled) {
            return Some(Route::Uncompressed(id));
        }
        // Sent ahead of the acknowledgement (§3.1).
        compressed
            .map(Route::Compressed)
            .or(uncompressed.map(Route::Uncompressed))
    }

    fn find(&self, peer: Option<SocketAddr>) -> Option<u64> {
        match peer {
            Some(peer) => self.by_peer.get(&peer).copied(),
            None => self.uncompressed,
        }
    }

    /// Whether this end allocated `id` at some time.
    fn allocated(&self, id: u64) -> bool {
        id != UDP_CONTEXT_ID && id % 2 == self.next_id % 2 && id < self.next_id
    }

    fn insert(&mut self, context: Context, settled: bool) {
        let Context { id, peer } = context;
        self.open.insert(id, Entry { peer, settled });
        match peer {
            Some(peer) => {
                self.by_peer.insert(peer, id);
            }
            None => self.uncompressed = Some(id),
        }
    }

    fn remove(&mut self, id: u64) -> Option<Context> {
        let peer = self.open.remove(&id)?.peer;
        match peer {
            Some(peer) => {
                self.by_peer.remove(&peer);
            }
            None => self.uncompressed = None,
        }
        Some(Context { id, peer })
    }
}

/// How a payload travels.
enum Route {
    Target,
    Compressed(u64),
    Uncompressed(u64),
}

/// A set of numbers as disjoint ranges that do not touch. It forgets the
/// lowest range beyond [`MAX_RANGES`], so that a peer cannot make it grow
/// without end.
#[derive(Clone, Debug, Default)]
struct Seen {
    /// The last number of each range by its first.
    ranges: BTreeMap<u64, u64>,
}

impl Seen {
    /// Adds `n`; `false` if it is in the set.
    fn insert(&mut self, n: u64) -> bool {
        let before = self.ranges.range(..=n).next_back().map(|(&a, &b)| (a, b));
        if before.is_some_and(|(_, last)| last >= n) {
            return false;
        }
        let last = self.ranges.remove(&(n + 1)).unwrap_or(n);
        let first = match before {
            Some((first, end)) if end + 1 == n => first,
            _ => n,
        };
        self.ranges.insert(first, last);
        if self.ranges.len() > MAX_RANGES {
            self.ranges.pop_first();
        }
        true
    }
}

/// Why a bound tunnel cannot do what this end asked of it. The tunnel goes
/// on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BindError {
    /// There is a context for that peer, or an uncompressed one, already.
    AlreadyOpen,
    /// A proxy may not open the uncompressed context, nor any other while
    /// the client has none open (§3.1, §4).
    ClientOnly,
    /// As many contexts are open as the limit allows (§9).
    TooManyContexts,
    /// The proxy has no public address of the peer's IP version (§7).
    AddressFamily,
    /// No context carries payloads to or from that peer.
    NoContext,
    /// The UDP payload is longer than [`MAX_UDP_PAYLOAD`].
    TooLong,
}

impl fmt::Display for BindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AlreadyOpen => "context already open",
            Self::ClientOnly => "context that only the client may open",
            Self::TooManyContexts => "too many open contexts",
            Self::AddressFamily => "IP version that the proxy does not have",
            Self::NoContext => "no context for the peer",
            Self::TooLong => "UDP payload longer than 65527 bytes",
        })
    }
}

impl core::error::Error for BindError {}
