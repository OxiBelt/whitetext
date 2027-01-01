//! The header of an Ethernet frame (IEEE 802.3, IEEE 802.1Q).

use core::fmt;
use core::str::FromStr;

/// The length of an Ethernet header without VLAN tags: two addresses and
/// the type or length.
pub const HEADER_LEN: usize = 14;

/// The length of a VLAN tag.
pub const VLAN_TAG_LEN: usize = 4;

/// The EtherTypes that start a VLAN tag: a customer's (C-TAG), and a
/// provider's (S-TAG), which stands in front of it.
const CUSTOMER_TAG: u16 = 0x8100;
const SERVICE_TAG: u16 = 0x88a8;

/// A MAC address of 48 bits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddr([u8; 6]);

impl MacAddr {
    /// `ff:ff:ff:ff:ff:ff`: every host of the segment.
    pub const BROADCAST: Self = Self([0xff; 6]);

    /// The address of `octets`, in the order that they are sent.
    pub const fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    /// The octets, in the order that they are sent.
    pub const fn octets(self) -> [u8; 6] {
        self.0
    }

    /// Whether it is the address of a group of hosts, the broadcast address
    /// included, and not of one. No frame comes from one.
    pub const fn is_multicast(self) -> bool {
        self.0[0] & 1 != 0
    }

    /// Whether it is locally administered: chosen by software or an
    /// administrator, rather than given by a manufacturer.
    pub const fn is_local(self) -> bool {
        self.0[0] & 2 != 0
    }
}

impl From<[u8; 6]> for MacAddr {
    fn from(octets: [u8; 6]) -> Self {
        Self(octets)
    }
}

impl fmt::Display for MacAddr {
    /// Lowercase hexadecimal octets with colons, such as
    /// `02:00:5e:10:00:01`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for MacAddr {
    type Err = InvalidMacAddr;

    /// Reads six octets of two hexadecimal digits each, separated by colons
    /// or by hyphens.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = s.as_bytes();
        let separator = *bytes.get(2).ok_or(InvalidMacAddr)?;
        if bytes.len() != 17 || !matches!(separator, b':' | b'-') {
            return Err(InvalidMacAddr);
        }
        let mut octets = [0; 6];
        for (octet, text) in octets.iter_mut().zip(bytes.chunks(3)) {
            if text.get(2).is_some_and(|b| *b != separator) {
                return Err(InvalidMacAddr);
            }
            *octet = digit(text[0])? << 4 | digit(text[1])?;
        }
        Ok(Self(octets))
    }
}

/// The value of a hexadecimal digit.
fn digit(byte: u8) -> Result<u8, InvalidMacAddr> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
        .ok_or(InvalidMacAddr)
}

/// A text that is no MAC address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidMacAddr;

impl fmt::Display for InvalidMacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid MAC address")
    }
}

impl core::error::Error for InvalidMacAddr {}

/// A VLAN tag (IEEE 802.1Q).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VlanTag {
    /// Whether it is a provider's (S-TAG, 0x88a8) rather than a customer's
    /// (C-TAG, 0x8100).
    pub service: bool,
    /// The priority (PCP), from 0 to 7.
    pub priority: u8,
    /// Whether the frame may be dropped before others (DEI).
    pub drop_eligible: bool,
    /// The VLAN Identifier, from 0 (only a priority, no VLAN) to 4095
    /// (reserved).
    pub id: u16,
}

/// The header of an Ethernet frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameInfo {
    /// Where the frame goes.
    pub destination: MacAddr,
    /// Where it says that it comes from: whoever sent it wrote that.
    pub source: MacAddr,
    /// The outermost VLAN tag, if it has one.
    pub vlan: Option<VlanTag>,
    /// The EtherType after the VLAN tags, such as 0x0800 for IPv4; up to
    /// 1500 it is the length of the payload instead.
    pub ether_type: u16,
    /// The length of the header with its VLAN tags, of which up to two
    /// count; what follows them is payload.
    pub header_len: usize,
    /// The length of the payload, with its padding: what the MTU of an
    /// interface limits.
    pub payload_len: usize,
}

/// Reads the header of a frame that starts at its destination address and
/// has no Frame Check Sequence (§6).
///
/// Fails only when the frame ends inside its header. A frame shorter than
/// the 60 bytes that Ethernet pads to on a wire is fine, since virtual
/// interfaces do not pad.
pub fn parse_frame(frame: &[u8]) -> Result<FrameInfo, InvalidFrame> {
    let (destination, rest) = frame.split_first_chunk::<6>().ok_or(InvalidFrame)?;
    let (source, mut rest) = rest.split_first_chunk::<6>().ok_or(InvalidFrame)?;
    let mut vlan = None;
    let mut ether_type = take_u16(&mut rest)?;
    for _ in 0..2 {
        if !matches!(ether_type, CUSTOMER_TAG | SERVICE_TAG) {
            break;
        }
        let control = take_u16(&mut rest)?;
        vlan.get_or_insert(VlanTag {
            service: ether_type == SERVICE_TAG,
            // Three bits.
            priority: (control >> 13) as u8,
            drop_eligible: control & 0x1000 != 0,
            id: control & 0x0fff,
        });
        ether_type = take_u16(&mut rest)?;
    }
    Ok(FrameInfo {
        destination: MacAddr(*destination),
        source: MacAddr(*source),
        vlan,
        ether_type,
        header_len: frame.len() - rest.len(),
        payload_len: rest.len(),
    })
}

fn take_u16(rest: &mut &[u8]) -> Result<u16, InvalidFrame> {
    let (value, after) = rest.split_first_chunk::<2>().ok_or(InvalidFrame)?;
    *rest = after;
    Ok(u16::from_be_bytes(*value))
}

/// A frame that ends inside its header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidFrame;

impl fmt::Display for InvalidFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ethernet frame ends inside its header")
    }
}

impl core::error::Error for InvalidFrame {}
