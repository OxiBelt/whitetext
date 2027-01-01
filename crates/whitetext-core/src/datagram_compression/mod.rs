//! Compressing HTTP Datagrams
//! (draft-ietf-masque-http-datagram-compression-02), without I/O.
//!
//! The datagrams of an IP, Ethernet or UDP tunnel repeat most of their
//! headers. With this extension an endpoint installs *processing contexts*
//! at its peer, in capsules ([`crate::capsule`]), and then sends datagrams
//! whose Context ID names one, without what the peer can fill in itself:
//!
//! - a [`Template`] holds bytes at fixed offsets that do not change from
//!   packet to packet (§4.2);
//! - [`DerivedFields`] are lengths and checksums that the receiver computes
//!   (§4.3, §6);
//! - a [`ChecksumOffload`] has the receiver complete an Internet checksum
//!   that the sender began (§4.4).
//!
//! Each context names the next one, and the chain ends at Context ID 0 or
//! at a context of another extension, which says what the reconstructed
//! payload is (§4.1.1).
//!
//! Each end says in the `HTTP-Datagram-Contexts` field of the request or
//! response what it takes of its peer ([`Capabilities`], §3). The capsules
//! are [`ContextCapsule`]s:
//!
//! ```
//! use whitetext_core::datagram_compression::{
//!     Capabilities, ContextCapsule, Definition, StaticSegment, Template,
//! };
//!
//! let peer = Capabilities::parse(b"max-templates=8, derived=(0 4), mtu=1500")?;
//! assert_eq!(peer.max_templates, 8);
//!
//! // Bytes 0 to 3 and 8 to 9 of every packet.
//! let template = Template::new(vec![
//!     StaticSegment::new(0, b"head".to_vec()),
//!     StaticSegment::new(8, b"er".to_vec()),
//! ])?;
//! let assign = ContextCapsule::Assign {
//!     context_id: 2,
//!     next_context_id: 0,
//!     definition: Definition::Template(template),
//! };
//! let capsule = assign.to_capsule()?;
//! assert_eq!(ContextCapsule::decode(&capsule)?, Some(assign));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! [`Template`], [`DerivedFields`] and [`ChecksumOffload`] also do the work
//! on a packet: `remove` or `begin` at the sender, `restore` or `complete`
//! at the receiver. A sender takes out only what the receiver puts back
//! unchanged. [`Contexts`] keeps the contexts of both ends of a tunnel and
//! takes datagrams through their chains, and a [`Compressor`] on top of them
//! decides by itself which contexts the packets need.
//!
//! This is an Internet-Draft: its capsule types are provisional and may
//! change before it becomes an RFC.

mod bounds;
mod capabilities;
mod capsules;
mod checksum;
mod compressor;
#[cfg(test)]
mod compressor_tests;
mod contexts;
#[cfg(test)]
mod contexts_tests;
mod fields;
mod headers;
mod learner;
mod negotiation;
mod packet;
#[cfg(test)]
mod packet_tests;
#[cfg(test)]
mod tests;

use core::fmt;

pub use capabilities::{Capabilities, InvalidCapabilities};
pub use capsules::{
    CHECKSUM_ACK, CHECKSUM_ASSIGN, CHECKSUM_CLOSE, ChecksumOffload, ContextCapsule, ContextKind,
    DERIVED_ACK, DERIVED_ASSIGN, DERIVED_CLOSE, Definition, StaticSegment, TEMPLATE_ACK,
    TEMPLATE_ASSIGN, TEMPLATE_CLOSE, Template, is_context_capsule,
};
pub use compressor::{Compressor, Packed, PacketTooLong};
pub use contexts::{AssignError, Contexts, Received, Undeliverable};
pub use fields::{DerivedField, DerivedFields};
pub use negotiation::DatagramCompression;
pub use packet::Layout;

/// A capsule that defines, acknowledges or closes a processing context is
/// malformed or breaks a rule of §4: the request stream must be aborted
/// (RFC 9297 §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextError(&'static str);

impl ContextError {
    /// A capsule that was too long to be read.
    pub const TOO_LONG: Self = Self("capsule too long");

    /// So many contexts in a row that their acknowledgements cannot be sent
    /// in time.
    pub const FLOOD: Self = Self("too many contexts to acknowledge");

    /// What is wrong.
    pub fn reason(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for ContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid datagram context: {}", self.0)
    }
}

impl core::error::Error for ContextError {}

/// A packet does not fit a processing context: a sender must send it in
/// another way (§5.1.4), and a receiver must drop it (§5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unprocessable;

impl fmt::Display for Unprocessable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("packet does not fit the datagram context")
    }
}

impl core::error::Error for Unprocessable {}
