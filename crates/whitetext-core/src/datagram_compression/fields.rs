//! The fields that a receiver derives (§6, §9.3).

use core::fmt;

/// A Derived Field Type (§9.3): a header field that the sender leaves out
/// and the receiver computes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum DerivedField {
    /// `ipv4-total-length` (§6.3).
    Ipv4TotalLength = 0,
    /// `ipv6-payload-length` (§6.4).
    Ipv6PayloadLength = 1,
    /// `ipv4-udp-length` (§6.5.1).
    Ipv4UdpLength = 2,
    /// `ipv6-udp-length` (§6.5.2).
    Ipv6UdpLength = 3,
    /// `ipv4-header-checksum` (§6.6).
    Ipv4HeaderChecksum = 4,
    /// `ipv4-tcp-checksum` (§6.7.1).
    Ipv4TcpChecksum = 5,
    /// `ipv6-tcp-checksum` (§6.7.2).
    Ipv6TcpChecksum = 6,
    /// `ipv4-udp-checksum` (§6.8.1).
    Ipv4UdpChecksum = 7,
    /// `ipv6-udp-checksum` (§6.8.2).
    Ipv6UdpChecksum = 8,
    /// `ethernet-fcs` (§6.9), for Ethernet frames only.
    EthernetFcs = 9,
}

impl DerivedField {
    /// Every registered type, in the order of their numbers.
    pub const ALL: [Self; 10] = [
        Self::Ipv4TotalLength,
        Self::Ipv6PayloadLength,
        Self::Ipv4UdpLength,
        Self::Ipv6UdpLength,
        Self::Ipv4HeaderChecksum,
        Self::Ipv4TcpChecksum,
        Self::Ipv6TcpChecksum,
        Self::Ipv4UdpChecksum,
        Self::Ipv6UdpChecksum,
        Self::EthernetFcs,
    ];

    /// The number of the type.
    pub const fn code(self) -> u64 {
        self as u64
    }

    /// The type with the number `code`, if it is a known one.
    pub fn from_code(code: u64) -> Option<Self> {
        Self::ALL.get(usize::try_from(code).ok()?).copied()
    }

    /// The registered name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ipv4TotalLength => "ipv4-total-length",
            Self::Ipv6PayloadLength => "ipv6-payload-length",
            Self::Ipv4UdpLength => "ipv4-udp-length",
            Self::Ipv6UdpLength => "ipv6-udp-length",
            Self::Ipv4HeaderChecksum => "ipv4-header-checksum",
            Self::Ipv4TcpChecksum => "ipv4-tcp-checksum",
            Self::Ipv6TcpChecksum => "ipv6-tcp-checksum",
            Self::Ipv4UdpChecksum => "ipv4-udp-checksum",
            Self::Ipv6UdpChecksum => "ipv6-udp-checksum",
            Self::EthernetFcs => "ethernet-fcs",
        }
    }
}

impl fmt::Display for DerivedField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A set of [`DerivedField`]s.
///
/// ```
/// use whitetext_core::datagram_compression::{DerivedField, DerivedFields};
///
/// let fields = DerivedFields::from([DerivedField::Ipv4TotalLength]);
/// assert!(DerivedFields::IP.contains_all(fields));
/// assert!(!fields.contains(DerivedField::EthernetFcs));
/// ```
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DerivedFields(u16);

impl DerivedFields {
    /// No field.
    pub const NONE: Self = Self(0);
    /// The fields of IPv4, IPv6, TCP and UDP headers: all that IP packets
    /// have.
    pub const IP: Self = Self(0x1ff);
    /// Those of [`IP`](Self::IP) and the frame check sequence, for Ethernet
    /// frames.
    pub const ETHERNET: Self = Self(0x3ff);

    /// The set of `fields`.
    pub const fn of(fields: &[DerivedField]) -> Self {
        let mut set = Self::NONE;
        let mut i = 0;
        while i < fields.len() {
            set.0 |= 1 << fields[i] as u8;
            i += 1;
        }
        set
    }

    /// Adds `field`; `false` if it was there.
    pub fn insert(&mut self, field: DerivedField) -> bool {
        let new = !self.contains(field);
        self.0 |= 1 << field as u8;
        new
    }

    /// Whether `field` is in the set.
    pub const fn contains(self, field: DerivedField) -> bool {
        self.0 & (1 << field as u8) != 0
    }

    /// Whether every field of `other` is in the set.
    pub const fn contains_all(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The fields in both sets.
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Whether the set has no field.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The fields in the order of their numbers.
    pub fn iter(self) -> impl Iterator<Item = DerivedField> {
        DerivedField::ALL
            .into_iter()
            .filter(move |field| self.contains(*field))
    }
}

impl fmt::Debug for DerivedFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl FromIterator<DerivedField> for DerivedFields {
    fn from_iter<I: IntoIterator<Item = DerivedField>>(fields: I) -> Self {
        let mut set = Self::NONE;
        for field in fields {
            set.insert(field);
        }
        set
    }
}

impl<const N: usize> From<[DerivedField; N]> for DerivedFields {
    fn from(fields: [DerivedField; N]) -> Self {
        Self::of(&fields)
    }
}
