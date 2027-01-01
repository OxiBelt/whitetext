//! Which MAC addresses the other end of a tunnel may send from (§10).

use alloc::collections::BTreeSet;

use super::MacAddr;

/// The source addresses that one end of a tunnel lets the other use (§10).
///
/// Whoever sends a frame writes its source address. A client with a free
/// choice can pass for another host of the segment, poison the tables of
/// its switches, or fill them. A tunnel for one host needs one address; a
/// tunnel that joins two segments needs all of the other segment's.
///
/// No filter allows a [multicast](MacAddr::is_multicast) address, which is
/// never one of a source. The filter reads the Ethernet header only: a host
/// with an address of its own can still send ARP or NDP messages about
/// others.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceFilter {
    allowed: BTreeSet<MacAddr>,
    more: More,
}

/// What happens to an address that is not in the set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum More {
    /// It is allowed.
    Allow,
    /// It is added while the set has fewer addresses than this.
    Learn(usize),
}

impl SourceFilter {
    /// Allows every address: for a tunnel to another segment, whose bridge
    /// is trusted.
    pub fn any() -> Self {
        Self {
            allowed: BTreeSet::new(),
            more: More::Allow,
        }
    }

    /// Allows the first `count` addresses that are used, for as long as the
    /// filter lives. That bounds what a client can do to the tables of
    /// switches, but it can still take the address of another host.
    pub fn first(count: usize) -> Self {
        Self {
            allowed: BTreeSet::new(),
            more: More::Learn(count),
        }
    }

    /// Allows `addresses` only.
    pub fn only(addresses: impl IntoIterator<Item = MacAddr>) -> Self {
        Self {
            allowed: addresses.into_iter().collect(),
            more: More::Learn(0),
        }
    }

    /// Whether a frame may come from `source`, which a filter of
    /// [`first`](Self::first) remembers.
    pub fn allows(&mut self, source: MacAddr) -> bool {
        if source.is_multicast() {
            return false;
        }
        match self.more {
            More::Allow => true,
            More::Learn(_) if self.allowed.contains(&source) => true,
            More::Learn(count) => self.allowed.len() < count && self.allowed.insert(source),
        }
    }
}

impl Default for SourceFilter {
    /// [`SourceFilter::any`].
    fn default() -> Self {
        Self::any()
    }
}
