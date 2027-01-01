//! The processing contexts of both ends of a tunnel (§4, §5).

use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use super::bounds::{Expansion, UsedIds};
use super::{
    Capabilities, ChecksumOffload, ContextCapsule, ContextError, ContextKind, Definition,
    DerivedFields, Layout, Template, Unprocessable,
};
use crate::capsule::{Capsule, varint};

/// The longest packet: an Ethernet frame with an IPv6 packet of the longest
/// payload.
const MAX_PACKET: usize = 65_535 + 40 + 22;
/// How many contexts without a template an end may have besides one or more
/// for each template. The field has no member for it, but §8.1 asks for a
/// bound.
const MORE_CONTEXTS: u64 = 64;
/// How long and how many closed contexts of the peer are kept, for
/// datagrams that an intermediary delays (§4.1.3).
const KEEP_CLOSED: Duration = Duration::from_secs(5);
const MAX_CLOSED: usize = 64;
/// How large the templates of an end may be together: this much for each
/// that the other end takes, or the least. The field has no member for it
/// either.
const TEMPLATE_BYTES: u64 = 2048;
const MIN_TEMPLATE_BYTES: u64 = 256 * 1024;
/// What a segment counts besides its bytes.
const SEGMENT_BYTES: usize = 32;
/// How many acknowledgements may be missing.
const MAX_UNACKNOWLEDGED: usize = 256;

/// The processing contexts of one end of a tunnel: the ones that it
/// defined for the datagrams it sends, and those of its peer for the
/// datagrams it receives (§4.1).
///
/// The application moves the capsules and datagrams:
///
/// - [`assign`](Self::assign) and [`close`](Self::close) make the capsules
///   that change this end's contexts, and [`receive`](Self::receive) reads
///   the peer's and makes the acknowledgements.
/// - [`compress`](Self::compress) makes a datagram with one of this end's
///   contexts, and [`decompress`](Self::decompress) reads one of the peer.
///
/// All bounds are kept: what the peer may do comes from the
/// [`Capabilities`] that this end sent, and what this end does from the
/// peer's. The field does not say how large all templates together may be:
/// an end takes 256 KiB, or 2 KiB for each template that it takes if that is
/// more, counting 32 bytes for each segment besides its own. Beyond that,
/// the tunnel fails.
///
/// Used Context IDs and closed contexts are not remembered without end
/// either. When a peer leaves many gaps, the lowest ones count as used, and
/// a late capsule that closes a context a second time may be taken although
/// its type is wrong.
///
/// The methods that take `now` need the time since any fixed
/// moment, such as the start of the tunnel.
///
/// ```
/// use core::time::Duration;
/// use whitetext_core::datagram_compression::{
///     Capabilities, Contexts, Definition, Layout, Received, StaticSegment, Template,
/// };
///
/// let takes = Capabilities {
///     max_templates: 1,
///     ..Capabilities::default()
/// };
/// let none = Capabilities::default();
/// let mut client = Contexts::client(Layout::Opaque, none, takes);
/// let mut proxy = Contexts::proxy(Layout::Opaque, takes, none);
///
/// let head = StaticSegment::new(0, b"the same start".to_vec());
/// let template = Definition::Template(Template::new(vec![head])?);
/// let (context_id, assign) = client.assign(0, template)?;
/// let now = Duration::ZERO;
/// let Some(Received::Assigned { acknowledgement, .. }) = proxy.receive(&assign, now)? else {
///     panic!();
/// };
/// client.receive(&acknowledgement, now)?;
/// assert!(client.is_acknowledged(context_id));
///
/// let datagram = client.compress(context_id, b"the same start, another end")?;
/// assert_eq!(datagram, b"\x02, another end");
/// let (context, payload) = proxy.decompress(2, &datagram[1..], now)?;
/// assert_eq!((context, &*payload), (0, &b"the same start, another end"[..]));
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
///
/// Other extensions may define contexts of the same tunnel, where a chain
/// can end: see [`allocate_external`](Self::allocate_external).
#[derive(Clone, Debug)]
pub struct Contexts {
    layout: Layout,
    /// What this end takes of the peer.
    local: Capabilities,
    /// What the peer takes of this end.
    peer: Capabilities,
    /// The next Context ID of this end. Its lowest bit tells the ends
    /// apart.
    next_id: u64,
    /// This end's contexts.
    own: Table,
    /// The contexts of this end whose acknowledgement is missing, closed
    /// ones too.
    unacknowledged: BTreeMap<u64, ContextKind>,
    /// The peer's contexts.
    theirs: Table,
    /// Those that the peer closed, until when they are kept.
    closed: BTreeMap<u64, (Duration, Context)>,
    /// All Context IDs that the peer used.
    used: UsedIds,
    /// The contexts of other extensions, and until when the closed ones are
    /// kept.
    external: BTreeMap<u64, Option<Duration>>,
    expansion: Expansion,
}

/// What [`Contexts::receive`] read.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Received {
    /// The peer defined a context for its datagrams. The acknowledgement
    /// has to be sent (§4.1.2).
    Assigned {
        /// The Context ID.
        context_id: u64,
        /// The capsule to send.
        acknowledgement: Capsule,
    },
    /// The peer installed a context of this end.
    Acknowledged {
        /// The Context ID.
        context_id: u64,
    },
    /// The peer closed a context: one of its own, or one of this end's,
    /// which is not to be used from now on.
    Closed {
        /// The Context IDs that were closed with it, itself among them; none
        /// if it was closed before.
        context_ids: Vec<u64>,
    },
}

impl Contexts {
    /// The contexts of the client of a tunnel whose payloads are `layout`,
    /// with the capabilities that this end sent (`local`) and that it
    /// received (`peer`).
    pub fn client(layout: Layout, local: Capabilities, peer: Capabilities) -> Self {
        // Context ID 0 is the tunnel's own.
        Self::new(layout, local, peer, 2)
    }

    /// Like [`client`](Self::client), for the proxy.
    pub fn proxy(layout: Layout, local: Capabilities, peer: Capabilities) -> Self {
        Self::new(layout, local, peer, 1)
    }

    fn new(layout: Layout, local: Capabilities, peer: Capabilities, next_id: u64) -> Self {
        Self {
            layout,
            local,
            peer,
            next_id,
            own: Table::default(),
            unacknowledged: BTreeMap::new(),
            theirs: Table::default(),
            closed: BTreeMap::new(),
            used: UsedIds::default(),
            external: BTreeMap::new(),
            expansion: Expansion::new(),
        }
    }

    /// What the payloads are.
    pub fn layout(&self) -> Layout {
        self.layout
    }

    /// What this end takes.
    pub fn local(&self) -> &Capabilities {
        &self.local
    }

    /// What the peer takes.
    pub fn peer(&self) -> &Capabilities {
        &self.peer
    }

    /// Defines a context for the datagrams of this end: its Context ID and
    /// the `*_ASSIGN` capsule, which must be sent before any datagram that
    /// uses it (§5.1).
    ///
    /// `next_context_id` is 0, a context that this end defined before, or
    /// one of another extension. Fails, without a change, if the peer's
    /// [`Capabilities`] or the rules of §4.1.1 do not allow the context.
    pub fn assign(
        &mut self,
        next_context_id: u64,
        definition: Definition,
    ) -> Result<(u64, Capsule), AssignError> {
        self.check_peer(&definition)?;
        let chain = self.chain(&self.own, next_context_id);
        let chain = chain.ok_or(AssignError::UnknownContext)?;
        let context_id = self.next_id;
        let chain = chain
            .with(context_id, &definition)
            .map_err(AssignError::Invalid)?;
        let has_room = self.own.has_room(&definition, &self.peer);
        if !has_room || self.unacknowledged.len() >= MAX_UNACKNOWLEDGED {
            return Err(AssignError::LimitReached);
        }
        let capsule = ContextCapsule::Assign {
            context_id,
            next_context_id,
            definition: definition.clone(),
        };
        let capsule = capsule.to_capsule().map_err(AssignError::Invalid)?;
        self.next_id += 2;
        self.unacknowledged.insert(context_id, definition.kind());
        let context = Context {
            next: next_context_id,
            definition,
            chain,
        };
        self.own.insert(context_id, context);
        Ok((context_id, capsule))
    }

    /// Whether the peer takes a context like this (§3.2).
    fn check_peer(&self, definition: &Definition) -> Result<(), AssignError> {
        let supported = match definition {
            Definition::Template(template) => {
                if self.peer.max_templates > 0 && !allows_template(&self.peer, template) {
                    return Err(AssignError::TemplateTooLarge);
                }
                self.peer.max_templates > 0
            }
            Definition::Derived(fields) => self.peer.derived.contains_all(*fields),
            Definition::Checksum(_) => self.peer.checksum,
        };
        supported.then_some(()).ok_or(AssignError::Unsupported)
    }

    /// Closes a context of this end (those of the peer are its to close),
    /// and with it those that lead to it: the
    /// `*_CLOSE` capsule to send, or `None` if there is no such context.
    pub fn close(&mut self, context_id: u64) -> Option<Capsule> {
        let kind = self.own.contexts.get(&context_id)?.definition.kind();
        self.own.remove_tree(context_id);
        let close = ContextCapsule::Close { kind, context_id };
        close.to_capsule().ok()
    }

    /// Whether `context_id` is a context of this end that is not closed.
    pub fn is_open(&self, context_id: u64) -> bool {
        self.own.contexts.contains_key(&context_id)
    }

    /// Whether the peer acknowledged the context `context_id` of this end,
    /// and every one that it leads to, and none is closed. Datagrams may use
    /// a context earlier (§4.1.2), but where an intermediary puts them into
    /// QUIC packets, they may then arrive before it.
    pub fn is_acknowledged(&self, context_id: u64) -> bool {
        let mut id = context_id;
        while let Some(context) = self.own.contexts.get(&id) {
            if self.unacknowledged.contains_key(&id) {
                return false;
            }
            id = context.next;
        }
        self.is_open(context_id)
    }

    /// How many acknowledgements of the peer are missing.
    pub fn unacknowledged(&self) -> usize {
        self.unacknowledged.len()
    }

    /// Reads a capsule of the peer; `Ok(None)` if it is of another type. An
    /// error means that the request stream must be aborted (RFC 9297 §3.3).
    pub fn receive(
        &mut self,
        capsule: &Capsule,
        now: Duration,
    ) -> Result<Option<Received>, ContextError> {
        let Some(capsule) = ContextCapsule::decode(capsule)? else {
            return Ok(None);
        };
        self.expire(now);
        match capsule {
            ContextCapsule::Assign {
                context_id,
                next_context_id,
                definition,
            } => self.receive_assign(context_id, next_context_id, definition, now),
            ContextCapsule::Ack { kind, context_id } => self.receive_ack(kind, context_id),
            ContextCapsule::Close { kind, context_id } => self.receive_close(kind, context_id, now),
        }
        .map(Some)
    }

    fn receive_assign(
        &mut self,
        context_id: u64,
        next: u64,
        definition: Definition,
        now: Duration,
    ) -> Result<Received, ContextError> {
        let kind = definition.kind();
        let allowed = match &definition {
            Definition::Template(template) => allows_template(&self.local, template),
            Definition::Derived(fields) => self.local.derived.contains_all(*fields),
            Definition::Checksum(_) => self.local.checksum,
        };
        if !allowed {
            return Err(ContextError("context that this end does not take"));
        }
        if !self.theirs.has_room(&definition, &self.local) {
            return Err(ContextError("too many contexts"));
        }
        // This end may have closed the terminal context while the capsule was
        // on its way.
        let is_closed = |id| self.external.get(&id).copied().flatten().is_some();
        let chain = if is_closed(next) {
            Some(Chain::end(next))
        } else {
            let closed = self.closed.get(&next).map(|(_, context)| context.chain);
            closed.filter(|chain| is_closed(chain.terminal))
        };
        let closed = chain.is_some();
        let chain = chain.or_else(|| self.chain(&self.theirs, next));
        let chain = chain.ok_or(ContextError("unknown next context"))?;
        let chain = chain.with(context_id, &definition)?;
        self.use_id(context_id)?;
        let context = Context {
            next,
            definition,
            chain,
        };
        if closed {
            self.keep_closed(Vec::from([(context_id, context)]), now);
        } else {
            self.trim_closed(context.definition.bytes());
            self.theirs.insert(context_id, context);
        }
        let ack = ContextCapsule::Ack { kind, context_id };
        Ok(Received::Assigned {
            context_id,
            acknowledgement: ack.to_capsule()?,
        })
    }

    /// Takes a new Context ID of the peer (§4.1.1).
    fn use_id(&mut self, id: u64) -> Result<(), ContextError> {
        if id == 0 || self.is_own_id(id) || !self.used.insert(id) {
            return Err(ContextError("invalid or reused Context ID"));
        }
        Ok(())
    }

    /// Whether `id` is one that this end allocates.
    fn is_own_id(&self, id: u64) -> bool {
        id % 2 == self.next_id % 2
    }

    /// Whether `id` was a processing context once, as far as is known.
    fn was_assigned(&self, id: u64) -> bool {
        let used = if self.is_own_id(id) {
            id != 0 && id < self.next_id
        } else {
            self.used.contains(id)
        };
        used && !self.external.contains_key(&id)
    }

    fn receive_ack(&mut self, kind: ContextKind, id: u64) -> Result<Received, ContextError> {
        let expected = self.unacknowledged.get(&id).copied();
        let current = self.own.contexts.get(&id).map(|c| c.definition.kind());
        let known = expected.or(current);
        if !self.is_own_id(id) || !self.was_assigned(id) || known.is_some_and(|k| k != kind) {
            return Err(ContextError("acknowledgement of no such context"));
        }
        self.unacknowledged.remove(&id);
        Ok(Received::Acknowledged { context_id: id })
    }

    fn receive_close(
        &mut self,
        kind: ContextKind,
        id: u64,
        now: Duration,
    ) -> Result<Received, ContextError> {
        let own = self.is_own_id(id);
        let table = if own { &self.own } else { &self.theirs };
        let context = table.contexts.get(&id);
        let context = context.or_else(|| self.closed.get(&id).map(|(_, c)| c));
        let known = context.map(|c| c.definition.kind());
        let known = known.or_else(|| self.unacknowledged.get(&id).copied());
        if !self.was_assigned(id) || known.is_some_and(|k| k != kind) {
            return Err(ContextError("closure of no such context"));
        }
        // Nothing if it was closed before, or with one that it led to.
        let table = if own { &mut self.own } else { &mut self.theirs };
        let removed = table.remove_tree(id);
        let context_ids = removed.iter().map(|(id, _)| *id).collect();
        if own {
            // It need not acknowledge what it does not want.
            self.unacknowledged.remove(&id);
        } else {
            self.keep_closed(removed, now);
        }
        Ok(Received::Closed { context_ids })
    }

    /// Keeps contexts that the peer closed for a while.
    fn keep_closed(&mut self, contexts: Vec<(u64, Context)>, now: Duration) {
        let until = now.saturating_add(KEEP_CLOSED);
        // Not more than fit, so that few have to go below.
        let skipped = contexts.len().saturating_sub(MAX_CLOSED);
        let contexts = contexts.into_iter().skip(skipped);
        self.closed
            .extend(contexts.map(|(id, context)| (id, (until, context))));
        self.trim_closed(0);
    }

    /// Forgets the oldest closed contexts until there are few enough, and
    /// their templates and `more` bytes fit beside the open ones.
    fn trim_closed(&mut self, more: u64) {
        let max = max_template_bytes(&self.local).saturating_sub(self.theirs.template_bytes + more);
        let sizes = self.closed.values().map(|(_, c)| c.definition.bytes());
        let mut bytes: u64 = sizes.sum();
        while self.closed.len() > MAX_CLOSED || bytes > max {
            let mut ids = self.closed.iter().map(|(id, (until, _))| (*until, *id));
            let Some(first) = ids.next() else { break };
            let (_, oldest) = ids.fold(first, Ord::min);
            if let Some((_, context)) = self.closed.remove(&oldest) {
                bytes -= context.definition.bytes();
            }
        }
    }

    /// Forgets the closed contexts whose time is over.
    fn expire(&mut self, now: Duration) {
        if !self.closed.is_empty() {
            self.closed.retain(|_, (until, _)| *until > now);
        }
        // The closed contexts of other extensions are few.
        for until in self.external.values_mut() {
            // Their IDs stay, so that no capsule of this one names them.
            if until.is_some_and(|until| until <= now) {
                *until = Some(Duration::ZERO);
            }
        }
    }

    /// The chain that goes on at `next` for contexts of `table`.
    fn chain(&self, table: &Table, next: u64) -> Option<Chain> {
        if next == 0 || self.external.get(&next) == Some(&None) {
            return Some(Chain::end(next));
        }
        table.contexts.get(&next).map(|context| context.chain)
    }

    /// The HTTP Datagram that carries `packet` with the context `context_id`
    /// of this end: the Context ID, and what the peer cannot fill in
    /// (§5.1).
    ///
    /// Fails with [`Unprocessable`] if there is no such context, if the
    /// packet does not fit it, or if the packet is longer than the peer's
    /// [`mtu`](Capabilities::mtu), which it must not get in any other way
    /// either. The packet otherwise has to be sent as the terminal context
    /// wants it (§5.1.4).
    pub fn compress(&self, context_id: u64, packet: &[u8]) -> Result<Vec<u8>, Unprocessable> {
        self.compress_with(context_id, packet, false)
    }

    /// Like [`compress`](Self::compress), for a packet whose checksum is
    /// already a partial one, as a network interface with checksum offload
    /// gives it. If the chain has no checksum context, this fails.
    pub fn compress_partial(
        &self,
        context_id: u64,
        packet: &[u8],
    ) -> Result<Vec<u8>, Unprocessable> {
        self.compress_with(context_id, packet, true)
    }

    fn compress_with(
        &self,
        context_id: u64,
        packet: &[u8],
        partial: bool,
    ) -> Result<Vec<u8>, Unprocessable> {
        let context = self.own.contexts.get(&context_id).ok_or(Unprocessable)?;
        if !self.peer.fits(packet.len()) || partial && context.chain.checksum.is_none() {
            return Err(Unprocessable);
        }
        let mut packet = Cow::Borrowed(packet);
        if let Some(offload) = context.chain.checksum
            && !partial
        {
            offload.begin(self.layout, packet.to_mut())?;
        }
        if let Some(fields) = context.chain.derived {
            packet = Cow::Owned(fields.remove(self.layout, &packet)?);
        }
        self.compress_image(context_id, &packet)
    }

    /// The datagram of a packet without its derived fields.
    pub(super) fn compress_image(
        &self,
        context_id: u64,
        packet: &[u8],
    ) -> Result<Vec<u8>, Unprocessable> {
        let context = self.own.contexts.get(&context_id).ok_or(Unprocessable)?;
        let mut datagram = Vec::with_capacity(8 + packet.len());
        varint::encode(context_id, &mut datagram);
        match context.chain.template {
            None => datagram.extend_from_slice(packet),
            Some(id) => {
                let template = self.own.template(id).ok_or(Unprocessable)?;
                template.remove_into(packet, &mut datagram)?;
            }
        }
        Ok(datagram)
    }

    /// Reads the `payload` of a datagram of the peer with `context_id`: the
    /// terminal context, and the packet as that wants it (§5.2). Datagrams
    /// of Context ID 0 and of other extensions come back as they are.
    ///
    /// A datagram that fails is dropped, and the tunnel goes on.
    pub fn decompress<'a>(
        &mut self,
        context_id: u64,
        payload: &'a [u8],
        now: Duration,
    ) -> Result<(u64, Cow<'a, [u8]>), Undeliverable> {
        let (terminal, mut packet, offload) = self.decompress_partial(context_id, payload, now)?;
        if let Some(offload) = offload {
            offload.complete(self.layout, packet.to_mut())?;
        }
        Ok((terminal, packet))
    }

    /// Like [`decompress`](Self::decompress), but leaves a partial checksum
    /// as it is and says where it is, for a network interface to complete.
    #[allow(clippy::type_complexity)]
    pub fn decompress_partial<'a>(
        &mut self,
        context_id: u64,
        payload: &'a [u8],
        now: Duration,
    ) -> Result<(u64, Cow<'a, [u8]>, Option<ChecksumOffload>), Undeliverable> {
        self.expire(now);
        let max_len = self.local.mtu.and_then(|mtu| usize::try_from(mtu).ok());
        let max_len = max_len.unwrap_or(MAX_PACKET).min(MAX_PACKET);
        let of_ours = |until: Option<Duration>| until.is_none_or(|until| until > now);
        if context_id == 0 || self.external.get(&context_id).copied().is_some_and(of_ours) {
            if payload.len() > max_len {
                return Err(Undeliverable::TooLong);
            }
            return Ok((context_id, Cow::Borrowed(payload), None));
        }
        let theirs = |id| {
            let closed = || self.closed.get(&id).map(|(_, context)| context);
            self.theirs.contexts.get(&id).or_else(closed)
        };
        let context = theirs(context_id).ok_or(Undeliverable::UnknownContext)?;
        let chain = context.chain;
        let mut template = None;
        if let Some(id) = chain.template {
            match theirs(id).map(|context| &context.definition) {
                Some(Definition::Template(found)) => template = Some(found),
                _ => return Err(Undeliverable::UnknownContext),
            }
        }
        let gained = template.map_or(0, Template::static_len);
        if payload.len() + gained > max_len {
            return Err(Undeliverable::TooLong);
        }
        if !self.expansion.allow(payload.len(), gained, now) {
            return Err(Undeliverable::RateLimited);
        }
        let mut packet = Cow::Borrowed(payload);
        if let Some(template) = template {
            packet = Cow::Owned(template.restore(&packet, max_len)?);
        }
        if let Some(fields) = chain.derived {
            packet = Cow::Owned(fields.restore(self.layout, &packet)?);
        }
        if packet.len() > max_len {
            return Err(Undeliverable::TooLong);
        }
        Ok((chain.terminal, packet, chain.checksum))
    }

    /// A new Context ID of this end for another extension, where the
    /// chains of both ends may end from now on (§4.1.1); `None` when they
    /// are used up.
    pub fn allocate_external(&mut self) -> Option<u64> {
        let id = self.next_id;
        if id > varint::MAX {
            return None;
        }
        self.next_id += 2;
        self.external.insert(id, None);
        Some(id)
    }

    /// Takes a Context ID that the peer allocated for another extension,
    /// like [`allocate_external`](Self::allocate_external). Fails if it is
    /// this end's to allocate or was used before.
    pub fn open_external(&mut self, context_id: u64) -> Result<(), ContextError> {
        self.use_id(context_id)?;
        self.external.insert(context_id, None);
        Ok(())
    }

    /// Closes a context of another extension, and with it the processing
    /// contexts of both ends that lead to it (§4.1.3), without a capsule.
    /// Returns the ones of this end.
    pub fn close_external(&mut self, context_id: u64, now: Duration) -> Vec<u64> {
        match self.external.get_mut(&context_id) {
            Some(until @ None) => *until = Some(now.saturating_add(KEEP_CLOSED)),
            _ => return Vec::new(),
        }
        let theirs = self.theirs.remove_tree(context_id);
        self.keep_closed(theirs, now);
        let own = self.own.remove_tree(context_id);
        own.into_iter().map(|(id, _)| id).collect()
    }
}

/// Whether an end with `capabilities` takes `template` (§4.2.1.1).
fn allows_template(capabilities: &Capabilities, template: &Template) -> bool {
    let segments = template.segments().len() as u64;
    let max = capabilities.max_template_segments;
    capabilities.max_templates > 0
        && (max == 0 || segments <= max)
        && capabilities.mtu.is_none_or(|mtu| template.min_len() <= mtu)
}

/// How large the templates for an end with `capabilities` may be together.
fn max_template_bytes(capabilities: &Capabilities) -> u64 {
    let bytes = capabilities.max_templates.saturating_mul(TEMPLATE_BYTES);
    bytes.max(MIN_TEMPLATE_BYTES)
}

impl Definition {
    /// How much memory a template takes, about; 0 for other contexts.
    fn bytes(&self) -> u64 {
        match self {
            Self::Template(template) => {
                (template.static_len() + template.segments().len() * SEGMENT_BYTES) as u64
            }
            _ => 0,
        }
    }
}

/// A processing context.
#[derive(Clone, Debug)]
struct Context {
    next: u64,
    definition: Definition,
    chain: Chain,
}

/// All that the contexts from one on do, which never changes, as contexts
/// do not (§2).
#[derive(Clone, Copy, Debug)]
struct Chain {
    /// The template context.
    template: Option<u64>,
    derived: Option<DerivedFields>,
    checksum: Option<ChecksumOffload>,
    /// Where the chain ends.
    terminal: u64,
}

impl Chain {
    const fn end(terminal: u64) -> Self {
        Self {
            template: None,
            derived: None,
            checksum: None,
            terminal,
        }
    }

    /// The chain with one more context in front (§4.1.1, §4.4.1.1).
    fn with(mut self, id: u64, definition: &Definition) -> Result<Self, ContextError> {
        let taken = match definition {
            Definition::Template(_) => self.template.replace(id).is_some(),
            Definition::Derived(fields) => self.derived.replace(*fields).is_some(),
            Definition::Checksum(offload) => self.checksum.replace(*offload).is_some(),
        };
        if taken {
            return Err(ContextError("two contexts of a kind in a chain"));
        }
        let derives_checksum = self.derived.is_some_and(|f| f.has_transport_checksum());
        if self.checksum.is_some() && derives_checksum {
            return Err(ContextError("checksum both derived and offloaded"));
        }
        Ok(self)
    }
}

/// The open contexts of one end.
#[derive(Clone, Debug, Default)]
struct Table {
    contexts: BTreeMap<u64, Context>,
    templates: u64,
    /// What the templates take, by [`Definition::bytes`].
    template_bytes: u64,
}

impl Table {
    /// Whether one more context like `definition` keeps to the bounds of
    /// the end with `capabilities`.
    fn has_room(&self, definition: &Definition, capabilities: &Capabilities) -> bool {
        match definition {
            Definition::Template(_) => {
                let bytes = self.template_bytes.saturating_add(definition.bytes());
                self.templates < capabilities.max_templates
                    && bytes <= max_template_bytes(capabilities)
            }
            _ => {
                let others = self.contexts.len() as u64 - self.templates;
                let max = capabilities.max_templates.saturating_mul(2);
                others < max.saturating_add(MORE_CONTEXTS)
            }
        }
    }

    fn insert(&mut self, id: u64, context: Context) {
        self.templates += u64::from(context.is_template());
        self.template_bytes += context.definition.bytes();
        self.contexts.insert(id, context);
    }

    fn template(&self, id: u64) -> Option<&Template> {
        match &self.contexts.get(&id)?.definition {
            Definition::Template(template) => Some(template),
            _ => None,
        }
    }

    /// Removes the context `id`, if it is here, and all that lead to it.
    fn remove_tree(&mut self, id: u64) -> Vec<(u64, Context)> {
        let mut ids = BTreeSet::from([id]);
        // At most three contexts lead to one another.
        loop {
            let found = ids.len();
            for (id, context) in &self.contexts {
                if ids.contains(&context.next) {
                    ids.insert(*id);
                }
            }
            if ids.len() == found {
                break;
            }
        }
        let mut removed = Vec::new();
        for id in ids {
            if let Some(context) = self.contexts.remove(&id) {
                self.templates -= u64::from(context.is_template());
                self.template_bytes -= context.definition.bytes();
                removed.push((id, context));
            }
        }
        removed
    }
}

impl Context {
    fn is_template(&self) -> bool {
        matches!(self.definition, Definition::Template(_))
    }
}

/// Why this end cannot define a context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AssignError {
    /// The peer does not take contexts of this kind, or not all of the
    /// derived fields.
    Unsupported,
    /// The template has more segments than the peer takes, or is longer
    /// than its packets may be.
    TemplateTooLarge,
    /// The peer takes no more contexts, or no more bytes of templates, until
    /// one is closed, or left too many without an acknowledgement.
    LimitReached,
    /// The next context is not open.
    UnknownContext,
    /// The definition or the chain breaks a rule of §4.
    Invalid(ContextError),
}

impl fmt::Display for AssignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "the peer does not support the datagram context",
            Self::TemplateTooLarge => "template too large for the peer",
            Self::LimitReached => "too many datagram contexts",
            Self::UnknownContext => "unknown next datagram context",
            Self::Invalid(error) => return error.fmt(f),
        })
    }
}

impl core::error::Error for AssignError {}

/// Why a datagram of the peer is dropped (§5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Undeliverable {
    /// Its context, or one that this leads to, is not known: it is closed,
    /// or its capsule did not arrive yet.
    UnknownContext,
    /// The payload does not fit the context.
    Unprocessable,
    /// The packet is longer than this end takes.
    TooLong,
    /// The packets of the peer are so much longer than their datagrams that
    /// it might want to amplify an attack (§8.2).
    RateLimited,
}

impl From<Unprocessable> for Undeliverable {
    fn from(_: Unprocessable) -> Self {
        Self::Unprocessable
    }
}

impl fmt::Display for Undeliverable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownContext => "unknown datagram context",
            Self::Unprocessable => return Unprocessable.fmt(f),
            Self::TooLong => "packet longer than the limit",
            Self::RateLimited => "datagrams expand too much",
        })
    }
}

impl core::error::Error for Undeliverable {}
