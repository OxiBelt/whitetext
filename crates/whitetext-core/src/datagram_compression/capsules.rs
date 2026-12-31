//! The capsules of processing contexts (§4).

use alloc::vec::Vec;

use super::{ContextError, DerivedField, DerivedFields, Unprocessable};
use crate::capsule::{Capsule, varint};

/// The capsule type `TEMPLATE_ASSIGN` (§4.2.1).
pub const TEMPLATE_ASSIGN: u64 = 0x3ee3_143f;
/// The capsule type `TEMPLATE_ACK` (§4.2.2).
pub const TEMPLATE_ACK: u64 = 0x3ee3_1440;
/// The capsule type `TEMPLATE_CLOSE` (§4.2.3).
pub const TEMPLATE_CLOSE: u64 = 0x3ee3_1441;
/// The capsule type `DERIVED_ASSIGN` (§4.3.1).
pub const DERIVED_ASSIGN: u64 = 0x3ee3_1442;
/// The capsule type `DERIVED_ACK` (§4.3.2).
pub const DERIVED_ACK: u64 = 0x3ee3_1443;
/// The capsule type `DERIVED_CLOSE` (§4.3.3).
pub const DERIVED_CLOSE: u64 = 0x3ee3_1444;
/// The capsule type `CHECKSUM_ASSIGN` (§4.4.1).
pub const CHECKSUM_ASSIGN: u64 = 0x3ee3_1445;
/// The capsule type `CHECKSUM_ACK` (§4.4.2).
pub const CHECKSUM_ACK: u64 = 0x3ee3_1446;
/// The capsule type `CHECKSUM_CLOSE` (§4.4.3).
pub const CHECKSUM_CLOSE: u64 = 0x3ee3_1447;

/// Whether `capsule_type` is one of this extension.
pub const fn is_context_capsule(capsule_type: u64) -> bool {
    matches!(capsule_type, TEMPLATE_ASSIGN..=CHECKSUM_CLOSE)
}

/// Bytes at a fixed offset of every packet of a [`Template`] (§4.2.1).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StaticSegment {
    /// Where the bytes go in the packet. Where the chain also derives
    /// fields, the packet is counted without these (§7.1).
    pub offset: u64,
    /// The bytes.
    pub bytes: Vec<u8>,
}

impl StaticSegment {
    /// `bytes` at `offset`.
    pub fn new(offset: u64, bytes: Vec<u8>) -> Self {
        Self { offset, bytes }
    }

    /// The offset after the segment, if it fits a variable-length integer.
    fn end(&self) -> Option<u64> {
        let len = u64::try_from(self.bytes.len()).ok()?;
        let end = self.offset.checked_add(len)?;
        (end <= varint::MAX).then_some(end)
    }
}

/// The static bytes of packets (§4.2.1): one or more segments in the order
/// of their offsets, with at least one byte between them.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Template {
    segments: Vec<StaticSegment>,
    /// The offset after the last segment.
    end: u64,
}

impl Template {
    /// A template of `segments`, which must follow the rules of §4.2.1.1.
    pub fn new(segments: Vec<StaticSegment>) -> Result<Self, ContextError> {
        const TOO_FAR: ContextError = ContextError("segment beyond the largest offset");
        let mut end = None;
        for segment in &segments {
            if end.is_some_and(|end| segment.offset <= end) {
                return Err(ContextError("segments out of order or not apart"));
            }
            end = Some(segment.end().ok_or(TOO_FAR)?);
        }
        let end = end.ok_or(ContextError("template without segments"))?;
        Ok(Self { segments, end })
    }

    /// The segments.
    pub fn segments(&self) -> &[StaticSegment] {
        &self.segments
    }

    /// The length of the shortest packet that has every segment.
    pub fn min_len(&self) -> u64 {
        self.end
    }

    /// How many bytes the template takes out of a packet.
    pub fn static_len(&self) -> usize {
        self.segments.iter().map(|s| s.bytes.len()).sum()
    }

    /// Takes the static bytes out of `packet` (§5.1.1), which must have
    /// every one of them. Derived fields must be out already.
    pub fn remove(&self, packet: &[u8]) -> Result<Vec<u8>, Unprocessable> {
        let mut out = Vec::with_capacity(packet.len());
        self.remove_into(packet, &mut out)?;
        Ok(out)
    }

    /// Like [`remove`](Self::remove), appending to `out`.
    pub(super) fn remove_into(
        &self,
        packet: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Unprocessable> {
        let mut from = 0;
        for StaticSegment { offset, bytes } in &self.segments {
            let at = usize::try_from(*offset).map_err(|_| Unprocessable)?;
            let rest = packet.get(at..).ok_or(Unprocessable)?;
            if !rest.starts_with(bytes) {
                return Err(Unprocessable);
            }
            out.extend_from_slice(&packet[from..at]);
            from = at + bytes.len();
        }
        out.extend_from_slice(&packet[from..]);
        Ok(())
    }

    /// Puts the static bytes back into `payload` (§5.2.1). Fails if the
    /// payload does not fill the gaps between them, or the packet would be
    /// longer than `max_len`: the datagram must then be dropped.
    pub fn restore(&self, payload: &[u8], max_len: usize) -> Result<Vec<u8>, Unprocessable> {
        // Both are the lengths of slices, which are at most `isize::MAX`.
        let len = payload.len() + self.static_len();
        if len > max_len || u64::try_from(len).is_ok_and(|len| len < self.end) {
            return Err(Unprocessable);
        }
        let mut out = Vec::with_capacity(len);
        let mut rest = payload;
        for StaticSegment { offset, bytes } in &self.segments {
            let at = usize::try_from(*offset).map_err(|_| Unprocessable)?;
            let gap = at.checked_sub(out.len()).ok_or(Unprocessable)?;
            let (filling, after) = rest.split_at_checked(gap).ok_or(Unprocessable)?;
            out.extend_from_slice(filling);
            out.extend_from_slice(bytes);
            rest = after;
        }
        out.extend_from_slice(rest);
        Ok(out)
    }
}

/// Where the receiver completes an Internet checksum (§4.4.1), counted in
/// the packet with all its derived fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChecksumOffload {
    /// The offset of the 16-bit checksum.
    pub field_offset: u64,
    /// The offset from which on the checksum covers the packet: not 0.
    pub start_offset: u64,
}

/// The kinds of processing contexts, each with capsules of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContextKind {
    /// A template context (§4.2).
    Template,
    /// A derived field context (§4.3).
    Derived,
    /// A checksum offload context (§4.4).
    Checksum,
}

/// What a processing context does.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Definition {
    /// Inserts static bytes (§4.2).
    Template(Template),
    /// Computes and inserts header fields (§4.3): one or more.
    Derived(DerivedFields),
    /// Completes a checksum (§4.4).
    Checksum(ChecksumOffload),
}

impl Definition {
    /// The kind of the context.
    pub fn kind(&self) -> ContextKind {
        match self {
            Self::Template(_) => ContextKind::Template,
            Self::Derived(_) => ContextKind::Derived,
            Self::Checksum(_) => ContextKind::Checksum,
        }
    }
}

/// A capsule of this extension (§4).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ContextCapsule {
    /// `*_ASSIGN`: a new context for the datagrams of the sender.
    Assign {
        /// The Context ID: even ones are the client's, odd ones the
        /// proxy's (§4.1.1).
        context_id: u64,
        /// The context that goes on with what this one reconstructs.
        next_context_id: u64,
        /// What the context does.
        definition: Definition,
    },
    /// `*_ACK`: the receiver installed the context (§4.1.2).
    Ack {
        /// The kind that was assigned.
        kind: ContextKind,
        /// The Context ID.
        context_id: u64,
    },
    /// `*_CLOSE`: the context, and every one that leads to it, is no longer
    /// used (§4.1.3).
    Close {
        /// The kind that was assigned.
        kind: ContextKind,
        /// The Context ID.
        context_id: u64,
    },
}

impl ContextCapsule {
    /// Reads a capsule; `Ok(None)` if its type is not of this extension.
    ///
    /// This checks the capsule alone. Whether its Context IDs may be used
    /// and the receiver's [`Capabilities`](super::Capabilities) allow it
    /// depends on what came before.
    pub fn decode(capsule: &Capsule) -> Result<Option<Self>, ContextError> {
        use ContextKind::{Checksum, Derived, Template};
        let mut value = Value(&capsule.value);
        let context_id = |mut value: Value<'_>| {
            let id = value.integer()?;
            value.end()?;
            Ok(id)
        };
        let ack = |kind| {
            context_id(Value(&capsule.value)).map(|context_id| Self::Ack { kind, context_id })
        };
        let close = |kind| {
            context_id(Value(&capsule.value)).map(|context_id| Self::Close { kind, context_id })
        };
        let kind = match capsule.capsule_type {
            TEMPLATE_ASSIGN => Template,
            DERIVED_ASSIGN => Derived,
            CHECKSUM_ASSIGN => Checksum,
            TEMPLATE_ACK => return ack(Template).map(Some),
            DERIVED_ACK => return ack(Derived).map(Some),
            CHECKSUM_ACK => return ack(Checksum).map(Some),
            TEMPLATE_CLOSE => return close(Template).map(Some),
            DERIVED_CLOSE => return close(Derived).map(Some),
            CHECKSUM_CLOSE => return close(Checksum).map(Some),
            _ => return Ok(None),
        };
        let context_id = value.integer()?;
        let next_context_id = value.integer()?;
        let definition = match kind {
            Template => Definition::Template(value.template()?),
            Derived => Definition::Derived(value.derived()?),
            Checksum => {
                let offload = ChecksumOffload {
                    field_offset: value.integer()?,
                    start_offset: value.integer()?,
                };
                value.end()?;
                check_offload(&offload)?;
                Definition::Checksum(offload)
            }
        };
        Ok(Some(Self::Assign {
            context_id,
            next_context_id,
            definition,
        }))
    }

    /// The capsule. Fails for what [`decode`](Self::decode) refuses, and
    /// for numbers above [`varint::MAX`].
    pub fn to_capsule(&self) -> Result<Capsule, ContextError> {
        use ContextKind::{Checksum, Derived, Template};
        let mut value = Vec::new();
        let mut put = |n| {
            let encoded = varint::encode(n, &mut value);
            encoded
                .then_some(())
                .ok_or(ContextError("number too large"))
        };
        let capsule_type = match self {
            Self::Assign {
                context_id,
                next_context_id,
                definition,
            } => {
                put(*context_id)?;
                put(*next_context_id)?;
                match definition {
                    Definition::Template(template) => {
                        for StaticSegment { offset, bytes } in &template.segments {
                            // Checked by `Template::new`.
                            varint::encode(*offset, &mut value);
                            varint::encode(bytes.len() as u64, &mut value);
                            value.extend_from_slice(bytes);
                        }
                        TEMPLATE_ASSIGN
                    }
                    Definition::Derived(fields) => {
                        if fields.is_empty() {
                            return Err(NO_FIELDS);
                        }
                        for field in fields.iter() {
                            put(field.code())?;
                        }
                        DERIVED_ASSIGN
                    }
                    Definition::Checksum(offload) => {
                        check_offload(offload)?;
                        put(offload.field_offset)?;
                        put(offload.start_offset)?;
                        CHECKSUM_ASSIGN
                    }
                }
            }
            Self::Ack { kind, context_id } => {
                put(*context_id)?;
                match kind {
                    Template => TEMPLATE_ACK,
                    Derived => DERIVED_ACK,
                    Checksum => CHECKSUM_ACK,
                }
            }
            Self::Close { kind, context_id } => {
                put(*context_id)?;
                match kind {
                    Template => TEMPLATE_CLOSE,
                    Derived => DERIVED_CLOSE,
                    Checksum => CHECKSUM_CLOSE,
                }
            }
        };
        Ok(Capsule::new(capsule_type, value))
    }
}

const NO_FIELDS: ContextError = ContextError("no derived field");

fn check_offload(offload: &ChecksumOffload) -> Result<(), ContextError> {
    if offload.start_offset == 0 {
        return Err(ContextError("checksum over the whole packet"));
    }
    Ok(())
}

/// What is left of a capsule's value.
struct Value<'a>(&'a [u8]);

impl Value<'_> {
    fn integer(&mut self) -> Result<u64, ContextError> {
        let (n, len) = varint::decode(self.0).ok_or(ContextError("truncated capsule"))?;
        self.0 = &self.0[len..];
        Ok(n)
    }

    fn end(&self) -> Result<(), ContextError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(ContextError("bytes after the last field"))
        }
    }

    fn template(&mut self) -> Result<Template, ContextError> {
        let mut segments = Vec::new();
        while !self.0.is_empty() {
            let offset = self.integer()?;
            let len = self.integer()?;
            let split = usize::try_from(len).ok();
            let (bytes, rest) = split
                .and_then(|len| self.0.split_at_checked(len))
                .ok_or(ContextError("truncated segment"))?;
            segments.push(StaticSegment::new(offset, bytes.to_vec()));
            self.0 = rest;
        }
        Template::new(segments)
    }

    fn derived(&mut self) -> Result<DerivedFields, ContextError> {
        let mut fields = DerivedFields::NONE;
        while !self.0.is_empty() {
            // No receiver advertised an unknown one (§4.3.1.1).
            let field = DerivedField::from_code(self.integer()?);
            let field = field.ok_or(ContextError("unknown derived field"))?;
            if !fields.insert(field) {
                return Err(ContextError("derived field given twice"));
            }
        }
        if fields.is_empty() {
            return Err(NO_FIELDS);
        }
        Ok(fields)
    }
}
