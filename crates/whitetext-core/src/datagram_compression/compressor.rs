//! Compressing the packets of a tunnel without setting contexts up by hand.

use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use super::headers::Headers;
use super::learner::Learner;
use super::{
    Capabilities, ContextError, Contexts, Definition, DerivedFields, Layout, Received,
    StaticSegment, Template, Undeliverable,
};
use crate::capsule::{Capsule, varint};

/// The packet of a flow for which it gets a template.
const PACKETS_BEFORE: u32 = 3;
/// How many flows without a template are watched, and how many get one at
/// the most.
const WATCHED: usize = 32;
const MAX_TEMPLATES: usize = 256;
/// How long a template has to be unused before another flow takes its place,
/// so that they do not take turns.
const IDLE: Duration = Duration::from_secs(5);
/// How many contexts may wait for their acknowledgements.
const IN_FLIGHT: usize = 8;
/// How many contexts the peer may close before it gets no more.
const MAX_CLOSED_BY_PEER: u32 = 8;

/// Compresses the packets of a tunnel by itself, on top of [`Contexts`].
///
/// [`pack`](Self::pack) makes the HTTP Datagram of a packet, and the
/// capsules that set up contexts for it. With IP packets and Ethernet
/// frames ([`Layout`]) these are:
///
/// - one derived field context for each kind of packet, with all the lengths
///   and checksums that the peer derives;
/// - from the third packet of a flow on, a template with its addresses,
///   ports, protocol and hop limit. Fields that change in most flows, or
///   on the way, stay in the packet (§5.1.6). When the peer takes no more
///   templates, one that was idle for 5 seconds is closed.
///
/// For other payloads, bytes near the start that are the same in 8 payloads
/// in a row become a template, such as the connection ID of QUIC.
///
/// A context is used once the peer acknowledged it, so that no packet is
/// lost, and only for packets that the peer gets back unchanged. All others
/// go out whole, with Context ID 0. The application must then send the
/// capsules and datagrams in order:
///
/// ```
/// use core::time::Duration;
/// use whitetext_core::datagram_compression::{
///     Capabilities, Compressor, Contexts, Layout, Received,
/// };
///
/// // Both ends said this in `HTTP-Datagram-Contexts`.
/// let takes = Capabilities::recommended(Layout::Ip);
/// let mut client = Compressor::new(Contexts::client(Layout::Ip, takes, takes));
/// let mut proxy = Compressor::new(Contexts::proxy(Layout::Ip, takes, takes));
///
/// // UDP over IPv4, with 4 bytes of data.
/// let packet = b"\x45\x00\x00\x20\x00\x00\x40\x00\x40\x11\xb6\xc9\xc0\x00\x02\x01\
///                \xc0\x00\x02\x02\xc1\x99\x11\x51\x00\x0c\xd0\x24data";
/// let now = Duration::ZERO;
/// let mut lengths = Vec::new();
/// for _ in 0..5 {
///     let packed = client.pack(packet, now)?;
///     for capsule in &packed.capsules {
///         if let Some(Received::Assigned { acknowledgement, .. }) = proxy.receive(capsule, now)? {
///             client.receive(&acknowledgement, now)?;
///         }
///     }
///     lengths.push(packed.datagram.len());
///     let (context_id, received) = proxy.unpack(&packed.datagram, now)?;
///     assert_eq!((context_id, &*received), (0, &packet[..]));
/// }
/// // Whole, without lengths and checksums, and without the addresses.
/// assert_eq!(lengths, [33, 25, 25, 10, 10]);
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct Compressor {
    contexts: Contexts,
    /// The derived field context of each set of fields.
    derived: BTreeMap<DerivedFields, u64>,
    /// The templates of flows.
    templates: BTreeMap<Flow, Used>,
    /// Flows without a template, and how many packets they had.
    watched: VecDeque<(Flow, u32)>,
    learner: Learner,
    closed_by_peer: u32,
}

/// The packets that a template fits: the fields that are taken out before,
/// and the static segments.
type Flow = (DerivedFields, Vec<StaticSegment>);

#[derive(Clone, Copy, Debug)]
struct Used {
    context_id: u64,
    last: Duration,
}

/// What [`Compressor::pack`] made of a packet.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Packed {
    /// Capsules to send first: contexts that change.
    pub capsules: Vec<Capsule>,
    /// The HTTP Datagram: a Context ID and a payload.
    pub datagram: Vec<u8>,
}

/// A packet is longer than the peer takes, however it is sent (§3.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketTooLong {
    /// The longest packet that the peer takes.
    pub mtu: u64,
}

impl fmt::Display for PacketTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "packet longer than the {} bytes of the peer", self.mtu)
    }
}

impl core::error::Error for PacketTooLong {}

impl Capabilities {
    /// What a tunnel of `layout` can well offer: 64 templates of up to 16
    /// segments, and for IP packets and Ethernet frames every derived field
    /// and checksum offload. There is no [`mtu`](Self::mtu).
    pub fn recommended(layout: Layout) -> Self {
        Self {
            max_templates: 64,
            max_template_segments: 16,
            derived: match layout {
                Layout::Opaque => DerivedFields::NONE,
                Layout::Ip => DerivedFields::IP,
                Layout::Ethernet => DerivedFields::ETHERNET,
            },
            checksum: layout != Layout::Opaque,
            mtu: None,
        }
    }
}

impl Compressor {
    /// A compressor that uses `contexts`.
    pub fn new(contexts: Contexts) -> Self {
        Self {
            contexts,
            derived: BTreeMap::new(),
            templates: BTreeMap::new(),
            watched: VecDeque::new(),
            learner: Learner::new(),
            closed_by_peer: 0,
        }
    }

    /// The contexts of both ends.
    pub fn contexts(&self) -> &Contexts {
        &self.contexts
    }

    /// The contexts of both ends, to define more of them by hand. A context
    /// that is closed here is no longer used.
    pub fn contexts_mut(&mut self) -> &mut Contexts {
        &mut self.contexts
    }

    /// Makes the datagram of `packet`, which belongs to Context ID 0.
    ///
    /// Fails if the packet is longer than the peer's
    /// [`mtu`](Capabilities::mtu): it must not be sent at all.
    pub fn pack(&mut self, packet: &[u8], now: Duration) -> Result<Packed, PacketTooLong> {
        let peer = self.contexts.peer();
        if let Some(mtu) = peer.mtu
            && !peer.fits(packet.len())
        {
            return Err(PacketTooLong { mtu });
        }
        let mut capsules = Vec::new();
        let packed = match self.contexts.layout() {
            Layout::Opaque => self.pack_payload(packet, now, &mut capsules),
            _ => self.pack_headers(packet, now, &mut capsules),
        };
        let datagram = packed.unwrap_or_else(|| {
            let mut whole = Vec::with_capacity(1 + packet.len());
            whole.push(0);
            whole.extend_from_slice(packet);
            whole
        });
        Ok(Packed { capsules, datagram })
    }

    /// Reads a capsule of the peer, as [`Contexts::receive`] does.
    pub fn receive(
        &mut self,
        capsule: &Capsule,
        now: Duration,
    ) -> Result<Option<Received>, ContextError> {
        let received = self.contexts.receive(capsule, now)?;
        if let Some(Received::Closed { context_ids }) = &received {
            let mut ours = self.derived.values();
            let templates = self.templates.values().map(|used| &used.context_id);
            if ours.any(|id| context_ids.contains(id))
                || templates.into_iter().any(|id| context_ids.contains(id))
            {
                self.closed_by_peer += 1;
            }
            self.forget_closed();
        }
        Ok(received)
    }

    /// Reads a datagram of the peer: the context that its payload belongs
    /// to, 0 for a packet, and the payload, as [`Contexts::decompress`]
    /// does. A datagram without a Context ID is unknown too.
    pub fn unpack<'a>(
        &mut self,
        datagram: &'a [u8],
        now: Duration,
    ) -> Result<(u64, Cow<'a, [u8]>), Undeliverable> {
        let (context_id, len) = varint::decode(datagram).ok_or(Undeliverable::UnknownContext)?;
        self.contexts.decompress(context_id, &datagram[len..], now)
    }

    fn pack_headers(
        &mut self,
        packet: &[u8],
        now: Duration,
        capsules: &mut Vec<Capsule>,
    ) -> Option<Vec<u8>> {
        let layout = self.contexts.layout();
        let peer = *self.contexts.peer();
        let headers = Headers::read(layout, packet);
        // The most fields that the receiver would compute as they are.
        let mut fields = DerivedFields::NONE;
        let mut removed = Vec::new();
        let mut image = Cow::Borrowed(packet);
        for wanted in [headers.all_fields, headers.ip_fields] {
            let wanted = wanted.intersection(peer.derived);
            if wanted.is_empty() {
                break;
            }
            if let Ok((without, places)) = wanted.remove_with_places(layout, packet) {
                (fields, removed, image) = (wanted, places, Cow::Owned(without));
                break;
            }
        }
        let next = self.derived_context(fields, capsules);
        let mut chosen = next.filter(|id| *id != 0);
        if let Some(next) = next
            && peer.max_templates > 0
        {
            let max = max_segments(&peer);
            let segments = headers.segments(packet, &removed, max);
            if !segments.is_empty() {
                let flow = (fields, segments);
                let template = self.template_context(flow, next, now, capsules);
                chosen = template.or(chosen);
            }
        }
        let chosen = chosen.filter(|id| self.contexts.is_acknowledged(*id))?;
        self.contexts.compress_image(chosen, &image).ok()
    }

    /// The context that derives `fields`, made if need be; 0 without
    /// fields.
    fn derived_context(
        &mut self,
        fields: DerivedFields,
        capsules: &mut Vec<Capsule>,
    ) -> Option<u64> {
        if fields.is_empty() {
            return Some(0);
        }
        if let Some(id) = self.derived.get(&fields)
            && self.contexts.is_open(*id)
        {
            return Some(*id);
        }
        let id = self.assign(0, Definition::Derived(fields), capsules)?;
        self.derived.insert(fields, id);
        Some(id)
    }

    /// The template context of `flow`, if the peer acknowledged it. Makes
    /// one if the flow had enough packets.
    fn template_context(
        &mut self,
        flow: Flow,
        next: u64,
        now: Duration,
        capsules: &mut Vec<Capsule>,
    ) -> Option<u64> {
        if let Some(used) = self.templates.get_mut(&flow) {
            if self.contexts.is_open(used.context_id) {
                used.last = now;
                let id = used.context_id;
                return self.contexts.is_acknowledged(id).then_some(id);
            }
            self.templates.remove(&flow);
        }
        let watched = self
            .watched
            .iter()
            .position(|(watched, _)| *watched == flow);
        let packets = match watched.and_then(|at| self.watched.remove(at)) {
            Some((_, packets)) => packets + 1,
            None => 1,
        };
        if packets < PACKETS_BEFORE || !self.assign_template(&flow, next, now, capsules) {
            if self.watched.len() >= WATCHED {
                self.watched.pop_front();
            }
            self.watched.push_back((flow, packets));
        }
        None
    }

    /// Makes a template context for `flow`, in place of an idle one if the
    /// peer takes no more.
    fn assign_template(
        &mut self,
        flow: &Flow,
        next: u64,
        now: Duration,
        capsules: &mut Vec<Capsule>,
    ) -> bool {
        let Ok(template) = Template::new(flow.1.clone()) else {
            return false;
        };
        if !self.may_assign() {
            return false;
        }
        let max = usize::try_from(self.contexts.peer().max_templates).unwrap_or(usize::MAX);
        if self.templates.len() >= max.min(MAX_TEMPLATES) {
            let oldest = self.templates.iter().min_by_key(|(_, used)| used.last);
            let idle = oldest.filter(|(_, used)| used.last.saturating_add(IDLE) <= now);
            let Some((oldest, used)) = idle.map(|(flow, used)| (flow.clone(), *used)) else {
                return false;
            };
            self.templates.remove(&oldest);
            capsules.extend(self.contexts.close(used.context_id));
        }
        let Some(context_id) = self.assign(next, Definition::Template(template), capsules) else {
            return false;
        };
        let last = now;
        self.templates
            .insert(flow.clone(), Used { context_id, last });
        true
    }

    fn may_assign(&self) -> bool {
        self.closed_by_peer < MAX_CLOSED_BY_PEER && self.contexts.unacknowledged() < IN_FLIGHT
    }

    fn assign(
        &mut self,
        next: u64,
        definition: Definition,
        capsules: &mut Vec<Capsule>,
    ) -> Option<u64> {
        if !self.may_assign() {
            return None;
        }
        let (id, capsule) = self.contexts.assign(next, definition).ok()?;
        capsules.push(capsule);
        Some(id)
    }

    fn pack_payload(
        &mut self,
        payload: &[u8],
        now: Duration,
        capsules: &mut Vec<Capsule>,
    ) -> Option<Vec<u8>> {
        self.forget_closed();
        let mut waiting = false;
        for ((_, segments), used) in &mut self.templates {
            let has = |segment: &StaticSegment| {
                let at = usize::try_from(segment.offset).ok();
                let rest = at.and_then(|at| payload.get(at..));
                rest.is_some_and(|rest| rest.starts_with(&segment.bytes))
            };
            if !segments.iter().all(has) {
                continue;
            }
            used.last = now;
            if self.contexts.is_acknowledged(used.context_id) {
                return self.contexts.compress_image(used.context_id, payload).ok();
            }
            waiting = true;
        }
        let peer = self.contexts.peer();
        if !waiting
            && peer.max_templates > 0
            && let Some(segments) = self.learner.observe(payload, max_segments(peer))
        {
            let flow = (DerivedFields::NONE, segments);
            self.assign_template(&flow, 0, now, capsules);
        }
        None
    }

    /// Forgets the contexts that are closed.
    fn forget_closed(&mut self) {
        let contexts = &self.contexts;
        self.derived.retain(|_, id| contexts.is_open(*id));
        self.templates
            .retain(|_, used| contexts.is_open(used.context_id));
    }
}

/// The most segments of a template for `peer`.
fn max_segments(peer: &Capabilities) -> usize {
    match peer.max_template_segments {
        0 => usize::MAX,
        max => usize::try_from(max).unwrap_or(usize::MAX),
    }
}
