//! The capsules that register and close Context IDs (§3), and the
//! datagrams of the uncompressed one (§4).

use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::capsule::{Capsule, varint};
use crate::connect_udp::{DatagramError, MAX_UDP_PAYLOAD, UDP_CONTEXT_ID};

/// The `COMPRESSION_ASSIGN` capsule type (§3.1).
pub const COMPRESSION_ASSIGN: u64 = 0x11;
/// The `COMPRESSION_ACK` capsule type (§3.2).
pub const COMPRESSION_ACK: u64 = 0x12;
/// The `COMPRESSION_CLOSE` capsule type (§3.3).
pub const COMPRESSION_CLOSE: u64 = 0x13;

/// The longest HTTP Datagram of a bound tunnel: a Context ID, the address
/// of an IPv6 peer (§4) and the longest UDP payload.
pub const MAX_DATAGRAM: usize = 8 + 1 + 16 + 2 + MAX_UDP_PAYLOAD;

/// A registered Context ID and what it stands for (§3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Context {
    /// The Context ID, never 0: clients allocate even ones, proxies odd
    /// ones.
    pub id: u64,
    /// The peer of a compressed context, or `None` for the uncompressed
    /// one, whose datagrams have the peer's address in them.
    pub peer: Option<SocketAddr>,
}

/// A capsule of bound UDP proxying (§3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BindCapsule {
    /// `COMPRESSION_ASSIGN`: registers a Context ID.
    Assign(Context),
    /// `COMPRESSION_ACK`: accepts the registration of this Context ID.
    Ack(u64),
    /// `COMPRESSION_CLOSE`: refuses the registration of this Context ID, or
    /// closes it.
    Close(u64),
}

impl BindCapsule {
    /// Reads `capsule`: `Ok(None)` for another capsule type. A value that
    /// is cut short or too long, an IP version other than 0, 4 and 6 and
    /// Context ID 0 fail: the receiver must then abort the stream (§3.1,
    /// RFC 9297 §3.3).
    pub fn decode(capsule: &Capsule) -> Result<Option<Self>, BindViolation> {
        let kind = capsule.capsule_type;
        if !matches!(
            kind,
            COMPRESSION_ASSIGN | COMPRESSION_ACK | COMPRESSION_CLOSE
        ) {
            return Ok(None);
        }
        let (id, len) = varint::decode(&capsule.value).ok_or(TRUNCATED)?;
        if id == UDP_CONTEXT_ID {
            return Err(BindViolation("capsule for Context ID 0"));
        }
        let mut rest = &capsule.value[len..];
        let decoded = match kind {
            COMPRESSION_ASSIGN => {
                let (&version, after) = rest.split_first().ok_or(TRUNCATED)?;
                rest = after;
                let peer = match version {
                    0 => None,
                    4 | 6 => {
                        let (peer, after) = split_address(version, rest).ok_or(TRUNCATED)?;
                        rest = after;
                        Some(peer)
                    }
                    _ => return Err(BindViolation("IP version not 0, 4 or 6")),
                };
                Self::Assign(Context { id, peer })
            }
            COMPRESSION_ACK => Self::Ack(id),
            _ => Self::Close(id),
        };
        if !rest.is_empty() {
            return Err(BindViolation("capsule longer than its fields"));
        }
        Ok(Some(decoded))
    }

    /// The capsule. Fails for Context ID 0 or one over 2^62-1.
    pub fn to_capsule(&self) -> Result<Capsule, BindViolation> {
        let (capsule_type, id) = match self {
            Self::Assign(context) => (COMPRESSION_ASSIGN, context.id),
            Self::Ack(id) => (COMPRESSION_ACK, *id),
            Self::Close(id) => (COMPRESSION_CLOSE, *id),
        };
        let mut value = Vec::with_capacity(8 + 1 + 16 + 2);
        if id == UDP_CONTEXT_ID || !varint::encode(id, &mut value) {
            return Err(BindViolation("Context ID out of range"));
        }
        match self {
            Self::Assign(Context { peer: None, .. }) => value.push(0),
            Self::Assign(Context {
                peer: Some(peer), ..
            }) => put_address(*peer, &mut value),
            Self::Ack(_) | Self::Close(_) => {}
        }
        Ok(Capsule::new(capsule_type, value))
    }
}

/// Appends the HTTP Datagram payload that carries `payload` to or from
/// `peer` in the uncompressed context `id` (§4). Fails, appending nothing,
/// for a payload longer than [`MAX_UDP_PAYLOAD`] and for an `id` that no
/// variable-length integer holds.
pub fn encode_uncompressed(
    id: u64,
    peer: SocketAddr,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), DatagramError> {
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(DatagramError::TooLong);
    }
    if !varint::encode(id, out) {
        return Err(DatagramError::Truncated);
    }
    put_address(peer, out);
    out.extend_from_slice(payload);
    Ok(())
}

/// Reads what follows the Context ID in a datagram of the uncompressed
/// context (§4): the peer and the UDP payload, or `None` when it is cut
/// short, has an IP version other than 4 and 6, or a payload longer than
/// [`MAX_UDP_PAYLOAD`].
pub fn decode_uncompressed(payload: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (&version, rest) = payload.split_first()?;
    let (peer, payload) = split_address(version, rest)?;
    (payload.len() <= MAX_UDP_PAYLOAD).then_some((peer, payload))
}

/// Splits an address of `version`, 4 or 6, and a port off `input`.
fn split_address(version: u8, input: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (ip, input) = match version {
        4 => {
            let (octets, rest) = input.split_first_chunk::<4>()?;
            (IpAddr::V4(Ipv4Addr::from(*octets)), rest)
        }
        6 => {
            let (octets, rest) = input.split_first_chunk::<16>()?;
            (IpAddr::V6(Ipv6Addr::from(*octets)), rest)
        }
        _ => return None,
    };
    let (port, rest) = input.split_first_chunk::<2>()?;
    Some((SocketAddr::new(ip, u16::from_be_bytes(*port)), rest))
}

/// Appends the IP version, address and port of `peer`.
fn put_address(peer: SocketAddr, out: &mut Vec<u8>) {
    match peer.ip() {
        IpAddr::V4(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&peer.port().to_be_bytes());
}

const TRUNCATED: BindViolation = BindViolation("truncated capsule");

/// How the peer broke the rules of bound UDP proxying: the stream must be
/// aborted (§3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindViolation(pub(super) &'static str);

impl BindViolation {
    /// A capsule longer than its receiver takes, though none of this
    /// extension is that long.
    pub const TOO_LONG: Self = Self("capsule longer than its fields");

    /// More answers wait to be sent than an end holds back: the peer asks
    /// for contexts but does not read (§9).
    pub const BACKLOG: Self = Self("too many capsules left unread");

    /// What is wrong.
    pub fn reason(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for BindViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid bound UDP tunnel: {}", self.0)
    }
}

impl core::error::Error for BindViolation {}
