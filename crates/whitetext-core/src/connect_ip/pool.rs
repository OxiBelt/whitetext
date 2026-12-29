//! The addresses that an IP proxy assigns to its clients (§4.7.1).

use alloc::collections::BTreeMap;
use core::net::IpAddr;

use super::IpPrefix;
use super::scope::{InvalidPrefix, bits, from_u128, to_u128};

/// A prefix from which addresses are leased to peers: single addresses, or
/// with [`with_lease_len`](Self::with_lease_len) prefixes for networks.
///
/// The pool goes round: a returned lease is not given out again before the
/// others were, unless it is asked for, so that a client does not keep an
/// address over its tunnels (§11). The first address after the prefix's own
/// is the [`router`](Self::router), the proxy's address on the tunnels'
/// link, and never leased. Neither are, as single addresses, the network
/// and broadcast addresses of an IPv4 prefix and the subnet-router anycast
/// address of an IPv6 prefix.
///
/// ```
/// use whitetext_core::connect_ip::{AddressPool, IpPrefix};
///
/// let mut pool = AddressPool::new(IpPrefix::new("192.0.2.0".parse()?, 29)?);
/// assert_eq!(pool.router(), Some("192.0.2.1".parse()?));
/// let lease = pool.lease(None).ok_or("empty")?;
/// assert_eq!(lease.to_string(), "192.0.2.2/32");
/// pool.release(&lease);
/// assert_eq!(pool.lease(None).ok_or("empty")?.to_string(), "192.0.2.3/32");
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct AddressPool {
    prefix: IpPrefix,
    lease_len: u8,
    router: Option<IpAddr>,
    /// The index of the lease to try first.
    next: u128,
    /// The indices of the leases given out and of those that stay free.
    taken: Taken,
}

impl AddressPool {
    /// The pool of the addresses of `prefix`. A prefix without room for
    /// network, router and client addresses (longer than /30 or /126) has
    /// no router address unless [`with_router`](Self::with_router) gives
    /// one, and leases every address it holds.
    pub fn new(prefix: IpPrefix) -> Self {
        let addr = prefix.addr();
        let has_room = u32::from(prefix.prefix_len()) + 2 <= bits(addr);
        Self {
            prefix,
            lease_len: IpPrefix::host(addr).prefix_len(),
            router: has_room.then(|| from_u128(addr, to_u128(addr) + 1)),
            next: 0,
            taken: Taken::default(),
        }
        .unused()
    }

    /// The pool without leases, only with those that stay free marked.
    fn unused(mut self) -> Self {
        self.next = 0;
        self.taken = Taken::default();
        let last = self.last_index();
        let router = self.router.and_then(|r| self.holder(r));
        for index in [Some(0), Some(last), router].into_iter().flatten() {
            if self.is_reserved(index) {
                self.taken.insert(index);
            }
        }
        self
    }

    /// Leases prefixes of `len` bits instead of single addresses: at least
    /// the pool's length and at most the address length. The prefix that
    /// holds the router address is not leased. Set this before leasing: the
    /// pool forgets its leases.
    pub fn with_lease_len(mut self, len: u8) -> Result<Self, InvalidPrefix> {
        if len < self.prefix.prefix_len() || u32::from(len) > bits(self.prefix.addr()) {
            return Err(InvalidPrefix);
        }
        self.lease_len = len;
        Ok(self.unused())
    }

    /// Takes `router` for the proxy's address on the link, of the IP
    /// version of the pool but not necessarily in it. Set this before
    /// leasing: the pool forgets its leases.
    pub fn with_router(mut self, router: IpAddr) -> Result<Self, InvalidPrefix> {
        if router.is_ipv4() != self.prefix.addr().is_ipv4() {
            return Err(InvalidPrefix);
        }
        self.router = Some(router);
        Ok(self.unused())
    }

    /// The pool's prefix.
    pub fn prefix(&self) -> IpPrefix {
        self.prefix
    }

    /// The proxy's address on the link, if it has one.
    pub fn router(&self) -> Option<IpAddr> {
        self.router
    }

    /// Leases `preferred` if it is a free lease of the pool, or else the
    /// next free one; `None` once all are taken.
    pub fn lease(&mut self, preferred: Option<IpPrefix>) -> Option<IpPrefix> {
        let last = self.last_index();
        let preferred = preferred.and_then(|p| self.index(&p));
        if let Some(index) = preferred
            && self.taken.free_from(index) == Some(index)
        {
            self.taken.insert(index);
            return Some(self.at(index));
        }
        let within = |index: &u128| *index <= last;
        let index = (self.taken.free_from(self.next).filter(within))
            .or_else(|| self.taken.free_from(0).filter(within))?;
        self.taken.insert(index);
        self.next = if index == last { 0 } else { index + 1 };
        Some(self.at(index))
    }

    /// Takes back a lease. A prefix that is not one is ignored.
    pub fn release(&mut self, lease: &IpPrefix) {
        if let Some(index) = self.index(lease)
            && !self.is_reserved(index)
        {
            self.taken.remove(index);
        }
    }

    /// The index of `lease`, if it is one of the pool's, given out or not.
    fn index(&self, lease: &IpPrefix) -> Option<u128> {
        (lease.prefix_len() == self.lease_len)
            .then(|| self.holder(lease.addr()))
            .flatten()
    }

    /// The index of the lease that has `addr`, if the pool does.
    fn holder(&self, addr: IpAddr) -> Option<u128> {
        self.prefix.contains(addr).then(|| {
            let offset = to_u128(addr) - to_u128(self.prefix.addr());
            offset.checked_shr(self.shift()).unwrap_or(0)
        })
    }

    /// The lease with `index`, at most [`last_index`](Self::last_index).
    fn at(&self, index: u128) -> IpPrefix {
        let offset = index.checked_shl(self.shift()).unwrap_or(0);
        IpPrefix {
            addr: from_u128(self.prefix.addr(), to_u128(self.prefix.addr()) + offset),
            len: self.lease_len,
        }
    }

    /// How many address bits a lease leaves to its holder.
    fn shift(&self) -> u32 {
        bits(self.prefix.addr()) - u32::from(self.lease_len)
    }

    fn last_index(&self) -> u128 {
        let count_bits = u32::from(self.lease_len - self.prefix.prefix_len());
        match count_bits {
            0 => 0,
            n => u128::MAX >> (128 - n),
        }
    }

    /// Whether the lease with `index` must stay free.
    fn is_reserved(&self, index: u128) -> bool {
        let lease = self.at(index);
        if self.router.is_some_and(|router| lease.contains(router)) {
            return true;
        }
        let has_room = u32::from(self.prefix.prefix_len()) + 2 <= bits(self.prefix.addr());
        lease.is_host()
            && has_room
            && (index == 0 || self.prefix.addr().is_ipv4() && index == self.last_index())
    }
}

/// A set of indices as ranges, each from its key to its value and apart from
/// the others, so that a free index is found at once however many are taken.
#[derive(Clone, Debug, Default)]
struct Taken {
    ranges: BTreeMap<u128, u128>,
}

impl Taken {
    /// The range that has `index`.
    fn range(&self, index: u128) -> Option<(u128, u128)> {
        let (start, end) = self.ranges.range(..=index).next_back()?;
        (*end >= index).then_some((*start, *end))
    }

    /// The first index from `index` on that is not in the set.
    fn free_from(&self, index: u128) -> Option<u128> {
        match self.range(index) {
            Some((_, end)) => end.checked_add(1),
            None => Some(index),
        }
    }

    fn insert(&mut self, index: u128) {
        if self.range(index).is_some() {
            return;
        }
        let (mut start, mut end) = (index, index);
        if let Some(before) = index.checked_sub(1).and_then(|i| self.range(i)) {
            start = before.0;
        }
        if let Some(after) = index.checked_add(1).and_then(|i| self.ranges.remove(&i)) {
            end = after;
        }
        self.ranges.insert(start, end);
    }

    fn remove(&mut self, index: u128) {
        let Some((start, end)) = self.range(index) else {
            return;
        };
        self.ranges.remove(&start);
        if start < index {
            self.ranges.insert(start, index - 1);
        }
        if index < end {
            self.ranges.insert(index + 1, end);
        }
    }
}
