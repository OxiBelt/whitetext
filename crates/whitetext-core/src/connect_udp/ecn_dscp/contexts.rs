//! The Context IDs of one end of a tunnel.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::{
    CapsuleTypes, ContextAssignment, Dscp, Ecn, EcnDscpCapsule, InvalidEcnDscp, MAX_ASSIGNMENTS,
    Marking, check_distinct, field_value, parse_field,
};
use crate::capsule::{Capsule, varint};
use crate::connect_udp::{DatagramError, MAX_UDP_PAYLOAD};
use crate::{HeaderMap, HeaderValue};

/// How many Context IDs a peer may assign during a tunnel, closed ones
/// included: those are kept, since they must not come back (§4.5).
pub(super) const MAX_PEER_CONTEXTS: usize = 4096;

/// The Context IDs of one end of a UDP tunnel, with what they stand for.
///
/// A client makes it with [`client`](Self::client), sends its
/// [`field_value`](Self::field_value) in the request and gives the response
/// to [`accept`](Self::accept). A proxy makes it of the request with
/// [`proxy`](Self::proxy) and sends the value in the response. Then both
/// hand every capsule that arrives to [`receive`](Self::receive), and ask
/// for the Context ID of each UDP payload that they send
/// ([`outgoing`](Self::outgoing)) and receive
/// ([`incoming`](Self::incoming)).
///
/// The Context IDs of a client are even and those of a proxy odd (RFC 9298
/// §4). An end sends with its own, or with those that the peer assigned for
/// either direction, which are all but the ones in the client's request
/// (§4.2).
#[derive(Clone, Debug)]
pub struct Contexts {
    types: CapsuleTypes,
    /// 0 for a client, 1 for a proxy: the parity of its Context IDs.
    parity: u64,
    /// The next Context ID of this end.
    next_id: u64,
    /// Whether the peer supports the extension.
    enabled: bool,
    /// Every assignment that this end made: at most one for each DSCP.
    own: Vec<ContextAssignment>,
    /// Every Context ID ever assigned, but for 0.
    contexts: BTreeMap<u64, Context>,
    /// How many of them the peer assigned, and how many of those are open.
    peer_total: usize,
    peer_open: usize,
    /// The Context ID that this end sends each marking with.
    sending: BTreeMap<Marking, u64>,
    /// The DSCPs, as bits, that this end does not assign Context IDs to
    /// (again), since one end closed some of them.
    closed: u64,
    /// The DSCPs, as bits, that this end closed as a whole: it refuses
    /// what the peer assigns for them.
    refused: u64,
}

/// What a Context ID stands for.
#[derive(Clone, Copy, Debug)]
struct Context {
    marking: Marking,
    /// Whether this end may send with it.
    sendable: bool,
    /// Whether either end closed it.
    closed: bool,
}

/// How to send a UDP payload with a [`Marking`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Outgoing {
    /// A new assignment, to be sent before the payload.
    pub assign: Option<Capsule>,
    /// The Context ID to send it with, 0 for a payload without a marking.
    /// `None` if it must be dropped: it is marked CE and the peer would not
    /// learn that.
    pub context_id: Option<u64>,
}

impl Outgoing {
    /// Appends the HTTP Datagram of `payload` to `out` (RFC 9298 §5): the
    /// Context ID and the payload. `false`, appending nothing, if it must
    /// be dropped. A payload longer than [`MAX_UDP_PAYLOAD`] fails.
    pub fn encode_datagram(
        &self,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<bool, DatagramError> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(DatagramError::TooLong);
        }
        let Some(context_id) = self.context_id else {
            return Ok(false);
        };
        if !varint::encode(context_id, out) {
            return Ok(false);
        }
        out.extend_from_slice(payload);
        Ok(true)
    }
}

impl Contexts {
    /// The contexts of a client that offers the extension, with assignments
    /// for `dscps` and always for DSCP 0. Other DSCPs get theirs when they
    /// are first used.
    pub fn client(dscps: &[Dscp]) -> Self {
        Self::new(0, dscps)
    }

    /// The contexts of a proxy that takes up what the client offers in the
    /// fields of its `request`, with assignments of its own as in
    /// [`client`](Self::client). `None` if the client does not offer the
    /// extension, or if its field is invalid and so ignored (RFC 9651
    /// §4.2): then the response must not have the field.
    ///
    /// A proxy that cannot read and set the ECN field of its packets must
    /// not use the extension (§5.1).
    pub fn proxy(request: &HeaderMap, dscps: &[Dscp]) -> Option<Self> {
        let offered = parse_field(request).ok()??;
        let mut contexts = Self::new(1, dscps);
        contexts.check_new(&offered).ok()?;
        // They are for the direction to the proxy (§4.2).
        for assignment in &offered {
            contexts.add_peer(assignment, false);
        }
        contexts.enable();
        Some(contexts)
    }

    fn new(parity: u64, dscps: &[Dscp]) -> Self {
        let mut contexts = Self {
            types: CapsuleTypes::default(),
            parity,
            next_id: 2 - parity,
            enabled: false,
            own: Vec::new(),
            contexts: BTreeMap::new(),
            peer_total: 0,
            peer_open: 0,
            sending: BTreeMap::from([(Marking::default(), 0)]),
            closed: 0,
            refused: 0,
        };
        contexts.assign(Dscp::DEFAULT);
        for &dscp in dscps {
            contexts.assign(dscp);
        }
        contexts
    }

    /// Uses `types` for the capsules of the extension.
    pub fn with_capsule_types(mut self, types: CapsuleTypes) -> Self {
        self.types = types;
        self
    }

    /// The types of the capsules of the extension.
    pub fn capsule_types(&self) -> &CapsuleTypes {
        &self.types
    }

    /// The value of the `ECN-DSCP-Context-ID` field with every assignment
    /// of this end.
    pub fn field_value(&self) -> HeaderValue {
        // The assignments of this end are valid.
        field_value(&self.own).unwrap_or_else(|_| HeaderValue::from_static(""))
    }

    /// Takes the fields of the proxy's `response` to the offer of a client.
    /// Without the field, the proxy does not support the extension, and
    /// this end sends payloads without markings and ignores the capsules of
    /// the extension, which come only after the negotiation (§4.3).
    ///
    /// An invalid field fails, after which the client must abort the
    /// request: the proxy would send with Context IDs that mean nothing to
    /// it.
    pub fn accept(&mut self, response: &HeaderMap) -> Result<(), InvalidEcnDscp> {
        let Some(assignments) = parse_field(response)? else {
            return Ok(());
        };
        self.check_new(&assignments)?;
        self.enable();
        for assignment in &assignments {
            self.add_peer(assignment, true);
        }
        Ok(())
    }

    /// Whether the peer supports the extension, as far as this end knows.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// How to send a UDP payload with `marking`.
    ///
    /// A DSCP without Context IDs gets some, which the peer learns of by the
    /// capsule in [`Outgoing::assign`] and which this end uses at once (§5.1).
    /// It does not wait for the confirmation: a peer that reads other
    /// [`CapsuleTypes`] drops such payloads. If the peer does not support the
    /// extension or closed the Context IDs of the DSCP, the payload is sent
    /// with DSCP 0 and the same ECN value, or else without a marking. One that
    /// is marked CE is then dropped, which its transport takes for congestion
    /// too.
    pub fn outgoing(&mut self, marking: Marking) -> Outgoing {
        for marking in [marking, Marking::new(Dscp::DEFAULT, marking.ecn)] {
            if let Some(&id) = self.sending.get(&marking) {
                return Outgoing {
                    assign: None,
                    context_id: Some(id),
                };
            }
            if self.enabled
                && let Some(assignment) = self.assign(marking.dscp)
            {
                let capsule = EcnDscpCapsule::Assign(Vec::from([assignment]));
                return Outgoing {
                    assign: capsule.to_capsule(&self.types).ok(),
                    context_id: Some(assignment.context_id(marking.ecn)),
                };
            }
        }
        Outgoing {
            assign: None,
            context_id: (marking.ecn != Ecn::Ce).then_some(0),
        }
    }

    /// The marking of a UDP payload that arrived with `context_id`, or
    /// `None` if no end assigned it or one closed it: such payloads are
    /// dropped.
    pub fn incoming(&self, context_id: u64) -> Option<Marking> {
        if context_id == 0 {
            return Some(Marking::default());
        }
        let context = self.contexts.get(&context_id)?;
        (!context.closed).then_some(context.marking)
    }

    /// Reads an HTTP Datagram that arrived (RFC 9298 §5): its UDP payload
    /// and marking, or `None` if it has no Context ID or one that
    /// [`incoming`](Self::incoming) does not know, and is to be dropped. A
    /// UDP payload longer than [`MAX_UDP_PAYLOAD`] fails with
    /// [`DatagramError::TooLong`], after which the stream must be aborted.
    pub fn decode_datagram<'a>(
        &self,
        datagram: &'a [u8],
    ) -> Result<Option<(&'a [u8], Marking)>, DatagramError> {
        let Some((context_id, len)) = varint::decode(datagram) else {
            return Ok(None);
        };
        let Some(marking) = self.incoming(context_id) else {
            return Ok(None);
        };
        let payload = &datagram[len..];
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(DatagramError::TooLong);
        }
        Ok(Some((payload, marking)))
    }

    /// Takes a capsule that arrived, and returns the capsules to answer
    /// with; none for a capsule of another type, or if the peer does not
    /// support the extension.
    ///
    /// New assignments are confirmed, or closed if the peer would have more
    /// than [`MAX_ASSIGNMENTS`] or if this end [closed](Self::close) their
    /// DSCP. A malformed capsule, one that assigns a
    /// Context ID again or one of the other end's parity, that confirms
    /// what this end did not assign or closes what no end did fails, and
    /// so does a peer that keeps assigning and closing Context IDs. The
    /// stream must then be aborted (RFC 9297 §3.3).
    pub fn receive(&mut self, capsule: &Capsule) -> Result<Vec<Capsule>, InvalidEcnDscp> {
        if !self.enabled {
            return Ok(Vec::new());
        }
        match EcnDscpCapsule::decode(capsule, &self.types)? {
            None => Ok(Vec::new()),
            Some(EcnDscpCapsule::Assign(assignments)) => self.receive_assign(&assignments),
            Some(EcnDscpCapsule::Ack(assignments)) => {
                if assignments.iter().any(|a| !self.own.contains(a)) {
                    return Err(InvalidEcnDscp("confirms an assignment that was not made"));
                }
                Ok(Vec::new())
            }
            Some(EcnDscpCapsule::Close(id)) => {
                if !self.contexts.contains_key(&id) {
                    return Err(InvalidEcnDscp("closes a Context ID that was not assigned"));
                }
                self.close_context(id);
                Ok(Vec::new())
            }
        }
    }

    fn receive_assign(
        &mut self,
        assignments: &[ContextAssignment],
    ) -> Result<Vec<Capsule>, InvalidEcnDscp> {
        self.check_new(assignments)?;
        let mut confirmed = Vec::new();
        let mut refused = Vec::new();
        for assignment in assignments {
            let ids = assignment.contexts().map(|(id, _)| id);
            let full = self.peer_open + ids.clone().count() > MAX_ASSIGNMENTS * Ecn::ALL.len();
            let refuse = full || self.is_refused(assignment.dscp());
            self.add_peer(assignment, !refuse);
            if refuse {
                for id in ids {
                    self.close_context(id);
                    refused.push(EcnDscpCapsule::Close(id));
                }
            } else {
                confirmed.push(*assignment);
            }
        }
        let confirmed = (!confirmed.is_empty()).then_some(EcnDscpCapsule::Ack(confirmed));
        confirmed
            .into_iter()
            .chain(refused)
            .map(|capsule| capsule.to_capsule(&self.types))
            .collect()
    }

    /// Closes every Context ID of `dscp` with the capsules that it returns.
    /// Neither end sends with them again. For the rest of the tunnel, this
    /// end assigns no others for `dscp` and refuses those of the peer. Call
    /// it once the negotiation is done.
    pub fn close(&mut self, dscp: Dscp) -> Vec<Capsule> {
        self.closed |= 1 << dscp.value();
        self.refused |= 1 << dscp.value();
        let open = self.contexts.iter();
        let ids: Vec<u64> = open
            .filter(|(_, context)| context.marking.dscp == dscp && !context.closed)
            .map(|(&id, _)| id)
            .collect();
        let capsules = ids.into_iter().filter_map(|id| {
            self.close_context(id);
            // Without the extension the peer knows none of them.
            let capsule = self.enabled.then_some(EcnDscpCapsule::Close(id))?;
            capsule.to_capsule(&self.types).ok()
        });
        capsules.collect()
    }

    fn is_refused(&self, dscp: Dscp) -> bool {
        self.refused >> dscp.value() & 1 == 1
    }

    /// Assigns Context IDs of this end to `dscp`, unless it did before or
    /// may not.
    fn assign(&mut self, dscp: Dscp) -> Option<ContextAssignment> {
        if self.closed >> dscp.value() & 1 == 1 || self.own.iter().any(|a| a.dscp() == dscp) {
            return None;
        }
        let mut next_id = self.next_id;
        let context_ids = Ecn::ALL.map(|ecn| {
            if Marking::new(dscp, ecn) == Marking::default() {
                return 0;
            }
            let id = next_id;
            next_id += 2;
            id
        });
        let assignment = ContextAssignment::new(dscp, context_ids).ok()?;
        self.next_id = next_id;
        self.own.push(assignment);
        for (id, marking) in assignment.contexts() {
            self.add(id, marking, true);
        }
        Some(assignment)
    }

    /// Checks assignments of the peer before they count.
    fn check_new(&self, assignments: &[ContextAssignment]) -> Result<(), InvalidEcnDscp> {
        check_distinct(assignments)?;
        let ids = assignments.iter().flat_map(ContextAssignment::contexts);
        let mut total = self.peer_total;
        for (id, _) in ids {
            if id % 2 == self.parity {
                return Err(InvalidEcnDscp("Context ID of the other end"));
            }
            if self.contexts.contains_key(&id) {
                return Err(InvalidEcnDscp("Context ID assigned again"));
            }
            total += 1;
        }
        if total > MAX_PEER_CONTEXTS {
            return Err(InvalidEcnDscp::TOO_MANY);
        }
        Ok(())
    }

    fn add_peer(&mut self, assignment: &ContextAssignment, sendable: bool) {
        let sendable = sendable && !self.is_refused(assignment.dscp());
        for (id, marking) in assignment.contexts() {
            self.peer_total += 1;
            self.peer_open += 1;
            self.add(id, marking, sendable);
        }
    }

    fn add(&mut self, id: u64, marking: Marking, sendable: bool) {
        let context = Context {
            marking,
            sendable,
            closed: false,
        };
        self.contexts.insert(id, context);
        if sendable && self.enabled {
            self.sending.entry(marking).or_insert(id);
        }
    }

    /// Starts sending with the assignments so far.
    fn enable(&mut self) {
        if self.enabled {
            return;
        }
        self.enabled = true;
        for (&id, context) in &self.contexts {
            if context.sendable && !context.closed {
                self.sending.entry(context.marking).or_insert(id);
            }
        }
    }

    fn close_context(&mut self, id: u64) {
        let Some(context) = self.contexts.get_mut(&id) else {
            return;
        };
        if core::mem::replace(&mut context.closed, true) {
            return;
        }
        let marking = context.marking;
        if id % 2 == self.parity {
            self.closed |= 1 << marking.dscp.value();
        } else {
            self.peer_open -= 1;
        }
        if self.sending.get(&marking) == Some(&id) {
            self.sending.remove(&marking);
            let other = self
                .contexts
                .iter()
                .find(|(_, other)| other.marking == marking && other.sendable && !other.closed);
            if let Some((&other, _)) = other
                && self.enabled
            {
                self.sending.insert(marking, other);
            }
        }
    }
}
