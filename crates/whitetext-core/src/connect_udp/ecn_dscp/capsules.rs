//! The capsules that assign, confirm and close Context IDs (§4.3 to §4.5).

use alloc::vec::Vec;

use super::contexts::MAX_PEER_CONTEXTS;
use super::{ContextAssignment, Dscp, InvalidEcnDscp, check_distinct};
use crate::capsule::{Capsule, DATAGRAM, varint};

/// The types of the capsules of this extension.
///
/// The draft has no numbers for them yet (§7.2). The default is random
/// numbers, as RFC 9000 §22.1.2 asks of experiments, that no registry
/// knows: they work between whitetext ends only. Both ends of a tunnel need
/// the same types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CapsuleTypes {
    assign: u64,
    ack: u64,
    close: u64,
}

impl CapsuleTypes {
    /// The numbers that whitetext uses until the draft has some.
    pub const EXPERIMENTAL: Self = Self {
        assign: 0x37d1_1c10_44c1_ca4f,
        ack: 0x26b3_9d9e_1824_5685,
        close: 0x08e1_e412_a39e_bc5e,
    };

    /// The types of `ECN_DSCP_CONTEXT_ASSIGN`, `ECN_DSCP_CONTEXT_ACK` and
    /// `ECN_DSCP_CONTEXT_CLOSE`, or `None` if two are the same, one is that
    /// of the `DATAGRAM` capsule, or one is above [`varint::MAX`].
    pub const fn new(assign: u64, ack: u64, close: u64) -> Option<Self> {
        if assign == ack || assign == close || ack == close {
            return None;
        }
        if assign == DATAGRAM || ack == DATAGRAM || close == DATAGRAM {
            return None;
        }
        if assign > varint::MAX || ack > varint::MAX || close > varint::MAX {
            return None;
        }
        Some(Self { assign, ack, close })
    }

    /// The type of `ECN_DSCP_CONTEXT_ASSIGN`.
    pub const fn assign(&self) -> u64 {
        self.assign
    }

    /// The type of `ECN_DSCP_CONTEXT_ACK`.
    pub const fn ack(&self) -> u64 {
        self.ack
    }

    /// The type of `ECN_DSCP_CONTEXT_CLOSE`.
    pub const fn close(&self) -> u64 {
        self.close
    }

    /// Whether `capsule_type` is one of them.
    pub const fn contains(&self, capsule_type: u64) -> bool {
        capsule_type == self.assign || capsule_type == self.ack || capsule_type == self.close
    }
}

impl Default for CapsuleTypes {
    fn default() -> Self {
        Self::EXPERIMENTAL
    }
}

/// The most assignments of one capsule: each takes at least three of the
/// Context IDs that a peer may assign in a tunnel.
const MAX_CAPSULE_ASSIGNMENTS: usize = MAX_PEER_CONTEXTS / 3;

/// A capsule of this extension.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EcnDscpCapsule {
    /// `ECN_DSCP_CONTEXT_ASSIGN` (§4.3): new assignments, each of which the
    /// receiver confirms or closes.
    Assign(Vec<ContextAssignment>),
    /// `ECN_DSCP_CONTEXT_ACK` (§4.4): assignments of the receiver that the
    /// sender confirms.
    Ack(Vec<ContextAssignment>),
    /// `ECN_DSCP_CONTEXT_CLOSE` (§4.5): a Context ID that neither end sends
    /// with again. It is never 0.
    Close(u64),
}

impl EcnDscpCapsule {
    /// Reads `capsule`: `Ok(None)` if its type is none of `types`. A value
    /// that is cut short or too long, an invalid [`ContextAssignment`], more
    /// of them than an end may ever assign in a tunnel, a
    /// Context ID that is there twice and closing Context ID 0 fail: the
    /// receiver must then abort the stream (RFC 9297 §3.3). The reserved
    /// bits are ignored.
    pub fn decode(capsule: &Capsule, types: &CapsuleTypes) -> Result<Option<Self>, InvalidEcnDscp> {
        let mut input = capsule.value.as_slice();
        let capsule_type = capsule.capsule_type;
        if capsule_type == types.close {
            let id = read_varint(&mut input)?;
            if !input.is_empty() {
                return Err(InvalidEcnDscp("bytes after the Context ID"));
            }
            let capsule = Self::Close(id);
            capsule.check()?;
            return Ok(Some(capsule));
        }
        if capsule_type != types.assign && capsule_type != types.ack {
            return Ok(None);
        }
        let mut assignments = Vec::new();
        while let Some((&first, rest)) = input.split_first() {
            input = rest;
            if assignments.len() >= MAX_CAPSULE_ASSIGNMENTS {
                return Err(InvalidEcnDscp::TOO_MANY);
            }
            let mut context_ids = [0; 4];
            for id in &mut context_ids {
                *id = read_varint(&mut input)?;
            }
            assignments.push(ContextAssignment::new(Dscp(first >> 2), context_ids)?);
        }
        let capsule = if capsule_type == types.assign {
            Self::Assign(assignments)
        } else {
            Self::Ack(assignments)
        };
        capsule.check()?;
        Ok(Some(capsule))
    }

    /// The capsule, once the same checks as [`decode`](Self::decode) pass.
    pub fn to_capsule(&self, types: &CapsuleTypes) -> Result<Capsule, InvalidEcnDscp> {
        self.check()?;
        let mut value = Vec::new();
        let (capsule_type, assignments) = match self {
            Self::Assign(assignments) => (types.assign, assignments),
            Self::Ack(assignments) => (types.ack, assignments),
            Self::Close(id) => {
                write_varint(*id, &mut value)?;
                return Ok(Capsule::new(types.close, value));
            }
        };
        for assignment in assignments {
            value.push(assignment.dscp.value() << 2);
            for id in assignment.context_ids {
                write_varint(id, &mut value)?;
            }
        }
        Ok(Capsule::new(capsule_type, value))
    }

    fn check(&self) -> Result<(), InvalidEcnDscp> {
        match self {
            Self::Assign(assignments) | Self::Ack(assignments)
                if assignments.len() > MAX_CAPSULE_ASSIGNMENTS =>
            {
                Err(InvalidEcnDscp::TOO_MANY)
            }
            Self::Assign(assignments) | Self::Ack(assignments) => check_distinct(assignments),
            Self::Close(0) => Err(InvalidEcnDscp("Context ID 0 closed")),
            Self::Close(_) => Ok(()),
        }
    }
}

fn read_varint(input: &mut &[u8]) -> Result<u64, InvalidEcnDscp> {
    let (value, len) = varint::decode(input).ok_or(InvalidEcnDscp("truncated capsule"))?;
    *input = &input[len..];
    Ok(value)
}

fn write_varint(value: u64, out: &mut Vec<u8>) -> Result<(), InvalidEcnDscp> {
    if !varint::encode(value, out) {
        return Err(InvalidEcnDscp("Context ID too large"));
    }
    Ok(())
}
