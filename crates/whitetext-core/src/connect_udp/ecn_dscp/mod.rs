//! ECN and DSCP in UDP tunnels
//! (draft-ietf-masque-connect-udp-ecn-dscp-02), without I/O.
//!
//! RFC 9298 carries UDP payloads only, so the ECN and DSCP bits of the IP
//! packets between the proxy and the target never reach the client. This
//! extension gives each combination of the two, a [`Marking`], a Context ID
//! of its own, so that the marking costs no bytes. A [`ContextAssignment`]
//! holds the four Context IDs of a DSCP, one for each ECN value (§4.1).
//!
//! The ends negotiate the extension and their first assignments with the
//! `ECN-DSCP-Context-ID` field (§4.2, [`parse_field`]) and assign, confirm
//! and close Context IDs later with capsules (§4.3 to §4.5,
//! [`EcnDscpCapsule`]). [`Contexts`] is the state of one end: it makes and
//! reads both, and maps markings to Context IDs and back.
//!
//! ```
//! use whitetext_core::HeaderMap;
//! use whitetext_core::HeaderName;
//! use whitetext_core::connect_udp::ecn_dscp::{Contexts, Dscp, Ecn, Marking};
//!
//! // The client offers the extension in its request.
//! let mut client = Contexts::client(&[Dscp::DEFAULT]);
//! let mut request = HeaderMap::new();
//! request.append(HeaderName::ECN_DSCP_CONTEXT_ID, client.field_value());
//! assert_eq!(client.field_value(), "(0 0 2 4 6)");
//!
//! // The proxy takes it up in its response.
//! let proxy = Contexts::proxy(&request, &[Dscp::DEFAULT]).expect("offered");
//! let mut response = HeaderMap::new();
//! response.append(HeaderName::ECN_DSCP_CONTEXT_ID, proxy.field_value());
//! client.accept(&response)?;
//!
//! let ect1 = Marking::new(Dscp::DEFAULT, Ecn::Ect1);
//! let sent = client.outgoing(ect1);
//! assert_eq!(sent.context_id, Some(2));
//! assert_eq!(proxy.incoming(2), Some(ect1));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! The draft leaves three things open, which this module settles so:
//!
//! - It has no numbers for its capsule types yet. [`CapsuleTypes`] has
//!   random ones, which only whitetext knows, and takes others.
//! - Its example separates the members of an Inner List with commas. RFC
//!   9651 separates them with spaces, which this module writes and expects.
//! - Context ID 0 stays what RFC 9298 makes it, a payload without marking:
//!   an assignment may name it for Not-ECT with DSCP 0 only.

mod capsules;
mod contexts;
#[cfg(test)]
mod tests;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::capsule::varint;
use crate::sf::{BareItem, List, ListEntry, MAX_INTEGER};
use crate::{HeaderMap, HeaderName, HeaderValue};

pub use capsules::{CapsuleTypes, EcnDscpCapsule};
pub use contexts::{Contexts, Outgoing};

/// The most assignments that one end may have at a time: one for each DSCP,
/// which is 256 markings (§6.2).
pub const MAX_ASSIGNMENTS: usize = 64;

/// The Explicit Congestion Notification field of an IP header (RFC 3168
/// §5), the lower two bits of the former TOS byte.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Ecn {
    /// Not-ECT (0b00): the transport does not support ECN.
    #[default]
    NotEct,
    /// ECT(1) (0b01): it does, and wants L4S treatment (RFC 9331).
    Ect1,
    /// ECT(0) (0b10): it does.
    Ect0,
    /// CE (0b11): the packet met congestion.
    Ce,
}

impl Ecn {
    /// Every value, in the order of the Context IDs of an assignment
    /// (§4.1), which is that of the bits.
    pub const ALL: [Self; 4] = [Self::NotEct, Self::Ect1, Self::Ect0, Self::Ce];

    /// The value of the lower two bits of `bits`.
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b00 => Self::NotEct,
            0b01 => Self::Ect1,
            0b10 => Self::Ect0,
            _ => Self::Ce,
        }
    }

    /// The two bits.
    pub const fn bits(self) -> u8 {
        self as u8
    }
}

/// A Differentiated Services Code Point (RFC 2474 §3), the upper six bits
/// of the former TOS byte.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Dscp(u8);

impl Dscp {
    /// The default forwarding behavior, 0.
    pub const DEFAULT: Self = Self(0);
    /// Expedited Forwarding, 46 (RFC 3246).
    pub const EF: Self = Self(46);

    /// The code point `value`, or `None` above 63.
    pub const fn new(value: u8) -> Option<Self> {
        if value < 64 { Some(Self(value)) } else { None }
    }

    /// The code point.
    pub const fn value(self) -> u8 {
        self.0
    }
}

impl fmt::Display for Dscp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// How an IP packet is marked: its DSCP and its ECN field. The default is
/// what a UDP payload without this extension has, DSCP 0 and Not-ECT.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Marking {
    /// The DSCP.
    pub dscp: Dscp,
    /// The ECN field.
    pub ecn: Ecn,
}

impl Marking {
    /// The marking with `dscp` and `ecn`.
    pub const fn new(dscp: Dscp, ecn: Ecn) -> Self {
        Self { dscp, ecn }
    }

    /// The marking in the former TOS byte of an IPv4 header or the Traffic
    /// Class of an IPv6 header.
    pub const fn from_tos(tos: u8) -> Self {
        Self::new(Dscp(tos >> 2), Ecn::from_bits(tos))
    }

    /// The byte of [`from_tos`](Self::from_tos).
    pub const fn tos(self) -> u8 {
        self.dscp.0 << 2 | self.ecn.bits()
    }
}

/// The Context IDs of a DSCP, one for each ECN value (§4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContextAssignment {
    dscp: Dscp,
    context_ids: [u64; 4],
}

impl ContextAssignment {
    /// The assignment of `context_ids` to `dscp`, in the order of
    /// [`Ecn::ALL`]. Fails if one is there twice or above
    /// [`varint::MAX`], or if Context ID 0 stands for anything but Not-ECT
    /// with DSCP 0.
    pub fn new(dscp: Dscp, context_ids: [u64; 4]) -> Result<Self, InvalidEcnDscp> {
        let [not_ect, marked @ ..] = context_ids;
        if marked.contains(&0) || not_ect == 0 && dscp != Dscp::DEFAULT {
            return Err(InvalidEcnDscp("Context ID 0 for a marking"));
        }
        if context_ids.iter().any(|&id| id > varint::MAX) {
            return Err(InvalidEcnDscp("Context ID too large"));
        }
        let assignment = Self { dscp, context_ids };
        check_distinct(&[assignment])?;
        Ok(assignment)
    }

    /// The DSCP.
    pub fn dscp(&self) -> Dscp {
        self.dscp
    }

    /// The Context IDs, in the order of [`Ecn::ALL`].
    pub fn context_ids(&self) -> [u64; 4] {
        self.context_ids
    }

    /// The Context ID of `ecn`.
    pub fn context_id(&self, ecn: Ecn) -> u64 {
        self.context_ids[usize::from(ecn.bits())]
    }

    /// The markings with their Context IDs, without Context ID 0, whose
    /// meaning no assignment changes.
    fn contexts(&self) -> impl Iterator<Item = (u64, Marking)> + Clone + use<> {
        let dscp = self.dscp;
        let marked = self.context_ids.into_iter().zip(Ecn::ALL);
        marked
            .filter(|&(id, _)| id != 0)
            .map(move |(id, ecn)| (id, Marking::new(dscp, ecn)))
    }
}

/// Checks that `assignments` name no Context ID twice (§4.2).
fn check_distinct(assignments: &[ContextAssignment]) -> Result<(), InvalidEcnDscp> {
    let mut ids: Vec<u64> = assignments.iter().flat_map(|a| a.context_ids).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(InvalidEcnDscp("Context ID used twice"));
    }
    Ok(())
}

/// Reads the `ECN-DSCP-Context-ID` field of `headers` (§4.2): `Ok(None)`
/// without it, and no assignments when it only says that the sender
/// supports the extension.
///
/// Fails if the field is not a List of Inner Lists of five Integers, each a
/// DSCP and valid Context IDs, if it names a Context ID twice, or if it has
/// more than [`MAX_ASSIGNMENTS`]. Parameters are ignored.
pub fn parse_field(headers: &HeaderMap) -> Result<Option<Vec<ContextAssignment>>, InvalidEcnDscp> {
    let mut lines = headers.get_all(HeaderName::ECN_DSCP_CONTEXT_ID).peekable();
    if lines.peek().is_none() {
        return Ok(None);
    }
    let list = List::parse_lines(lines).map_err(|_| InvalidEcnDscp("not a List"))?;
    if list.len() > MAX_ASSIGNMENTS {
        return Err(InvalidEcnDscp::TOO_MANY);
    }
    let assignments = list
        .iter()
        .map(read_member)
        .collect::<Result<Vec<_>, _>>()?;
    check_distinct(&assignments)?;
    Ok(Some(assignments))
}

fn read_member(member: &ListEntry) -> Result<ContextAssignment, InvalidEcnDscp> {
    const SHAPE: InvalidEcnDscp = InvalidEcnDscp("not an Inner List of five Integers");
    let ListEntry::InnerList(inner) = member else {
        return Err(SHAPE);
    };
    let mut integers = [0; 5];
    if inner.items.len() != integers.len() {
        return Err(SHAPE);
    }
    for (integer, item) in integers.iter_mut().zip(&inner.items) {
        let BareItem::Integer(value) = item.bare_item else {
            return Err(SHAPE);
        };
        *integer = u64::try_from(value).map_err(|_| InvalidEcnDscp("negative Integer"))?;
    }
    let [dscp, context_ids @ ..] = integers;
    let dscp = u8::try_from(dscp).ok().and_then(Dscp::new);
    ContextAssignment::new(dscp.ok_or(InvalidEcnDscp("DSCP above 63"))?, context_ids)
}

/// The value of the `ECN-DSCP-Context-ID` field with `assignments` (§4.2):
/// empty without any, which only says that the sender supports the
/// extension. Fails as [`parse_field`] does, and for Context IDs above
/// [`MAX_INTEGER`], which the field cannot hold.
pub fn field_value(assignments: &[ContextAssignment]) -> Result<HeaderValue, InvalidEcnDscp> {
    if assignments.len() > MAX_ASSIGNMENTS {
        return Err(InvalidEcnDscp::TOO_MANY);
    }
    check_distinct(assignments)?;
    let mut value = String::new();
    for assignment in assignments {
        if !value.is_empty() {
            value.push_str(", ");
        }
        let [a, b, c, d] = assignment.context_ids;
        if [a, b, c, d].iter().any(|&id| id > MAX_INTEGER as u64) {
            return Err(InvalidEcnDscp("Context ID too large for the field"));
        }
        let member = alloc::format!("({} {a} {b} {c} {d})", assignment.dscp);
        value.push_str(&member);
    }
    HeaderValue::from_bytes(value.as_bytes()).map_err(|_| InvalidEcnDscp("invalid field value"))
}

/// Why an `ECN-DSCP-Context-ID` field, an assignment or a capsule of this
/// extension is invalid. After such a capsule the stream must be aborted
/// (RFC 9297 §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidEcnDscp(&'static str);

impl InvalidEcnDscp {
    /// A capsule longer than its receiver takes, which it must not ignore:
    /// the peer would count on what it said.
    pub const TOO_LONG: Self = Self("capsule too long");
    /// More assignments than an end takes (§6.2).
    pub const TOO_MANY: Self = Self("too many assignments");

    /// What is wrong.
    pub fn reason(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for InvalidEcnDscp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid ECN and DSCP contexts: {}", self.0)
    }
}

impl core::error::Error for InvalidEcnDscp {}
