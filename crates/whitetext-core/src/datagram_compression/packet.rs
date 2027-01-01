//! The headers of tunneled packets, and the fields that a receiver derives
//! of them (§6).

use alloc::vec::Vec;

use super::checksum::{add, fold, frame_check_sequence, sum};
use super::{DerivedField, DerivedFields, Unprocessable};

/// What the payloads of a tunnel are, which tells where their headers begin
/// (§6.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Layout {
    /// Anything, such as the UDP payloads of `connect-udp`: no field can be
    /// derived.
    Opaque,
    /// IP packets, as in `connect-ip`.
    Ip,
    /// Ethernet frames, as in `connect-ethernet`: Ethernet II, with one
    /// IEEE 802.1Q tag or none.
    Ethernet,
}

const TCP: u8 = 6;
const UDP: u8 = 17;

const IPV4_FIELDS: DerivedFields = DerivedFields::of(&[
    DerivedField::Ipv4TotalLength,
    DerivedField::Ipv4UdpLength,
    DerivedField::Ipv4HeaderChecksum,
    DerivedField::Ipv4TcpChecksum,
    DerivedField::Ipv4UdpChecksum,
]);
const IPV6_FIELDS: DerivedFields = DerivedFields::of(&[
    DerivedField::Ipv6PayloadLength,
    DerivedField::Ipv6UdpLength,
    DerivedField::Ipv6TcpChecksum,
    DerivedField::Ipv6UdpChecksum,
]);
const UDP_FIELDS: DerivedFields = DerivedFields::of(&[
    DerivedField::Ipv4UdpLength,
    DerivedField::Ipv6UdpLength,
    DerivedField::Ipv4UdpChecksum,
    DerivedField::Ipv6UdpChecksum,
]);
const TCP_FIELDS: DerivedFields =
    DerivedFields::of(&[DerivedField::Ipv4TcpChecksum, DerivedField::Ipv6TcpChecksum]);

impl DerivedFields {
    /// Whether one of the fields is a UDP or TCP checksum, which cannot go
    /// with a checksum offload (§4.4.1.1).
    pub const fn has_transport_checksum(self) -> bool {
        const CHECKSUMS: DerivedFields = DerivedFields::of(&[
            DerivedField::Ipv4TcpChecksum,
            DerivedField::Ipv6TcpChecksum,
            DerivedField::Ipv4UdpChecksum,
            DerivedField::Ipv6UdpChecksum,
        ]);
        !self.intersection(CHECKSUMS).is_empty()
    }

    /// Takes the fields out of `packet` (§5.1.2).
    ///
    /// This fails unless the packet has every field and the receiver would
    /// compute the very same values (§6.1.1): the packet then has to be
    /// sent in another way. That goes for bytes after the end that the IP
    /// header gives too, if a field counts up to that end: a receiver may
    /// count them (§6.5), or not.
    pub fn remove(self, layout: Layout, packet: &[u8]) -> Result<Vec<u8>, Unprocessable> {
        self.remove_with_places(layout, packet)
            .map(|(image, _)| image)
    }

    /// Like [`remove`](Self::remove), with where the fields were and how
    /// long they are.
    #[allow(clippy::type_complexity)]
    pub(super) fn remove_with_places(
        self,
        layout: Layout,
        packet: &[u8],
    ) -> Result<(Vec<u8>, Vec<(usize, usize)>), Unprocessable> {
        let mut walk = Walk::new(packet, Fields::Present);
        let places = walk.run(layout, self)?;
        let mut derived = walk.out;
        places.fill(&mut derived)?;
        if derived != packet || !places.agree_on_end(packet) {
            return Err(Unprocessable);
        }
        // Reuses the copy for what is left.
        derived.clear();
        let mut from = 0;
        for (at, len) in places.in_order() {
            derived.extend_from_slice(&packet[from..at]);
            from = at + len;
        }
        derived.extend_from_slice(&packet[from..]);
        Ok((derived, places.in_order().collect()))
    }

    /// Computes the fields and inserts them into `packet`, which lacks them
    /// (§5.2.2). Fails if a header is missing or not as §6 wants it, or a
    /// length is out of range: the packet must then be dropped.
    pub fn restore(self, layout: Layout, packet: &[u8]) -> Result<Vec<u8>, Unprocessable> {
        let mut walk = Walk::new(packet, Fields::Missing);
        let places = walk.run(layout, self)?;
        let mut packet = walk.out;
        places.fill(&mut packet)?;
        Ok(packet)
    }
}

/// Where the UDP checksum of `packet` is, if it has one.
pub(super) fn udp_checksum_offset(layout: Layout, packet: &[u8]) -> Option<usize> {
    // Any field of UDP leads to its header.
    let find = |field| {
        let mut walk = Walk::new(packet, Fields::Present);
        walk.run(layout, DerivedFields::from([field])).ok()
    };
    let places = find(DerivedField::Ipv4UdpChecksum);
    let places = places.or_else(|| find(DerivedField::Ipv6UdpChecksum))?;
    places.transport_checksum
}

/// Whether the packet that is walked has the derived fields.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fields {
    Present,
    Missing,
}

/// Copies a packet up to one header after the other, and makes room for the
/// derived fields where they are missing.
struct Walk<'a> {
    rest: &'a [u8],
    out: Vec<u8>,
    fields: Fields,
}

impl<'a> Walk<'a> {
    fn new(packet: &'a [u8], fields: Fields) -> Self {
        /// More than all derived fields together.
        const ROOM: usize = 16;
        Self {
            rest: packet,
            out: Vec::with_capacity(packet.len() + ROOM),
            fields,
        }
    }

    /// Copies until the output is `len` bytes long.
    fn copy_to(&mut self, len: usize) -> Result<(), Unprocessable> {
        let missing = len.checked_sub(self.out.len()).ok_or(Unprocessable)?;
        let (bytes, rest) = self.rest.split_at_checked(missing).ok_or(Unprocessable)?;
        self.out.extend_from_slice(bytes);
        self.rest = rest;
        Ok(())
    }

    /// Goes past a field of `len` bytes at `at`, and returns where it is.
    fn field(&mut self, at: usize, len: usize) -> Result<usize, Unprocessable> {
        self.copy_to(at)?;
        match self.fields {
            Fields::Present => self.copy_to(at + len)?,
            Fields::Missing => self.out.resize(at + len, 0),
        }
        Ok(at)
    }

    /// Like [`field`](Self::field) for a 16-bit field that is one of
    /// `wanted`.
    fn if_wanted(
        &mut self,
        wanted: DerivedFields,
        fields: [DerivedField; 2],
        at: usize,
    ) -> Result<Option<usize>, Unprocessable> {
        let wanted = !wanted.intersection(fields.into()).is_empty();
        wanted.then(|| self.field(at, 2)).transpose()
    }

    /// Finds the places of `wanted` and copies the whole packet.
    fn run(&mut self, layout: Layout, wanted: DerivedFields) -> Result<Places, Unprocessable> {
        let mut places = Places::default();
        let v4 = !wanted.intersection(IPV4_FIELDS).is_empty();
        let v6 = !wanted.intersection(IPV6_FIELDS).is_empty();
        let fcs = wanted.contains(DerivedField::EthernetFcs);
        match layout {
            Layout::Opaque => return Err(Unprocessable),
            Layout::Ip if fcs => return Err(Unprocessable),
            Layout::Ip => {}
            Layout::Ethernet => {
                self.copy_to(14)?;
                if v4 || v6 {
                    places.ip = self.ethernet(v4)?;
                }
            }
        }
        match (v4, v6) {
            (true, true) => return Err(Unprocessable),
            (true, false) => self.ipv4(wanted, &mut places)?,
            (false, true) => self.ipv6(wanted, &mut places)?,
            (false, false) => {}
        }
        if fcs && self.fields == Fields::Present {
            let end = (self.out.len() + self.rest.len()).checked_sub(4);
            self.copy_to(end.ok_or(Unprocessable)?)?;
        } else {
            self.copy_to(self.out.len() + self.rest.len())?;
        }
        places.end = self.out.len();
        if fcs {
            places.fcs = Some(self.field(places.end, 4)?);
        }
        Ok(places)
    }

    /// The offset of the IP header behind an Ethernet header that names its
    /// version (§6.2.1).
    fn ethernet(&mut self, v4: bool) -> Result<usize, Unprocessable> {
        const VLAN: [u8; 2] = [0x81, 0x00];
        let ether_type: [u8; 2] = if v4 { [0x08, 0x00] } else { [0x86, 0xdd] };
        let mut ip = 14;
        if self.out[12..14] == VLAN {
            ip = 18;
            self.copy_to(ip)?;
        }
        if self.out[ip - 2..ip] != ether_type {
            return Err(Unprocessable);
        }
        Ok(ip)
    }

    fn ipv4(&mut self, wanted: DerivedFields, places: &mut Places) -> Result<(), Unprocessable> {
        use DerivedField::{Ipv4HeaderChecksum, Ipv4TotalLength};
        let ip = places.ip;
        self.copy_to(ip + 1)?;
        let first = self.out[ip];
        let header_len = usize::from(first & 0x0f) * 4;
        if first >> 4 != 4 || header_len < 20 {
            return Err(Unprocessable);
        }
        places.version = Some(IpVersion::V4);
        places.ip_length = self.if_wanted(wanted, [Ipv4TotalLength; 2], ip + 2)?;
        places.header_checksum = self.if_wanted(wanted, [Ipv4HeaderChecksum; 2], ip + 10)?;
        places.transport = ip + header_len;
        self.copy_to(places.transport)?;
        if wanted.intersection(UDP_FIELDS).is_empty() && wanted.intersection(TCP_FIELDS).is_empty()
        {
            return Ok(());
        }
        // More Fragments, or a Fragment Offset (§6.2.2).
        if u16::from_be_bytes([self.out[ip + 6], self.out[ip + 7]]) & 0x3fff != 0 {
            return Err(Unprocessable);
        }
        self.transport(wanted, self.out[ip + 9], places)
    }

    fn ipv6(&mut self, wanted: DerivedFields, places: &mut Places) -> Result<(), Unprocessable> {
        let ip = places.ip;
        self.copy_to(ip + 1)?;
        if self.out[ip] >> 4 != 6 {
            return Err(Unprocessable);
        }
        places.version = Some(IpVersion::V6);
        places.ip_length = self.if_wanted(wanted, [DerivedField::Ipv6PayloadLength; 2], ip + 4)?;
        let mut at = ip + 40;
        self.copy_to(at)?;
        places.transport = at;
        if wanted.intersection(UDP_FIELDS).is_empty() && wanted.intersection(TCP_FIELDS).is_empty()
        {
            return Ok(());
        }
        let mut next = self.out[ip + 6];
        loop {
            // The headers that say how long they are (RFC 8200 §4, RFC
            // 6564, RFC 4302): not Fragment, after which the packet may
            // lack its transport header (§6.2.2).
            if !matches!(next, 0 | 43 | 51 | 60 | 135 | 139 | 140) {
                break;
            }
            self.copy_to(at + 8)?;
            let units = usize::from(self.out[at + 1]);
            // The pseudo-header has the last destination of a source route,
            // which is not worth looking for: tunnels do not pass these.
            if next == 43 && self.out[at + 3] != 0 && wanted.has_transport_checksum() {
                return Err(Unprocessable);
            }
            let len = match next {
                51 => (units + 2) * 4,
                _ => (units + 1) * 8,
            };
            next = self.out[at];
            at += len.max(8);
            self.copy_to(at)?;
        }
        places.transport = at;
        self.transport(wanted, next, places)
    }

    /// The fields of the transport header at `places.transport`.
    fn transport(
        &mut self,
        wanted: DerivedFields,
        protocol: u8,
        places: &mut Places,
    ) -> Result<(), Unprocessable> {
        use DerivedField::{
            Ipv4TcpChecksum, Ipv4UdpChecksum, Ipv4UdpLength, Ipv6TcpChecksum, Ipv6UdpChecksum,
            Ipv6UdpLength,
        };
        let at = places.transport;
        let udp = !wanted.intersection(UDP_FIELDS).is_empty();
        let tcp = !wanted.intersection(TCP_FIELDS).is_empty();
        places.protocol = protocol;
        match (protocol, udp, tcp) {
            (UDP, true, false) => {
                places.udp_length =
                    self.if_wanted(wanted, [Ipv4UdpLength, Ipv6UdpLength], at + 4)?;
                places.transport_checksum =
                    self.if_wanted(wanted, [Ipv4UdpChecksum, Ipv6UdpChecksum], at + 6)?;
                self.copy_to(at + 8)
            }
            (TCP, false, true) => {
                places.transport_checksum =
                    self.if_wanted(wanted, [Ipv4TcpChecksum, Ipv6TcpChecksum], at + 16)?;
                self.copy_to(at + 20)
            }
            _ => Err(Unprocessable),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IpVersion {
    V4,
    V6,
}

/// Where the headers and the derived fields of a packet are.
#[derive(Default)]
struct Places {
    /// The version, if a field of the IP packet is derived.
    version: Option<IpVersion>,
    ip: usize,
    transport: usize,
    protocol: u8,
    /// The end of the packet, without a derived frame check sequence.
    end: usize,
    ip_length: Option<usize>,
    header_checksum: Option<usize>,
    udp_length: Option<usize>,
    transport_checksum: Option<usize>,
    fcs: Option<usize>,
}

impl Places {
    /// The places and lengths of the derived fields.
    fn in_order(&self) -> impl Iterator<Item = (usize, usize)> {
        let short = [
            self.ip_length,
            self.header_checksum,
            self.udp_length,
            self.transport_checksum,
        ];
        let short = short.into_iter().flatten().map(|at| (at, 2));
        short.chain(self.fcs.map(|at| (at, 4)))
    }

    /// Computes the fields, lengths before checksums (§6.1.2).
    fn fill(&self, packet: &mut [u8]) -> Result<(), Unprocessable> {
        if let Some(version) = self.version {
            self.fill_ip(version, packet)?;
        }
        if let Some(at) = self.fcs {
            let (frame, fcs) = packet.split_at_mut(at);
            fcs.copy_from_slice(&frame_check_sequence(frame));
        }
        Ok(())
    }

    /// Whether the IP packet ends where its header says, if that changes the
    /// UDP length or the TCP checksum. `packet` is a whole one.
    fn agree_on_end(&self, packet: &[u8]) -> bool {
        let to_end =
            self.udp_length.is_some() || self.transport_checksum.is_some() && self.protocol != UDP;
        let Some(version) = self.version.filter(|_| to_end) else {
            return true;
        };
        let (counted_from, length_at) = self.ip_length_field(version);
        counted_from + usize::from(get(packet, length_at)) == self.end
    }

    /// From where the length field of the IP header counts, and where it is.
    fn ip_length_field(&self, version: IpVersion) -> (usize, usize) {
        match version {
            IpVersion::V4 => (self.ip, self.ip + 2),
            IpVersion::V6 => (self.ip + 40, self.ip + 4),
        }
    }

    fn fill_ip(&self, version: IpVersion, packet: &mut [u8]) -> Result<(), Unprocessable> {
        let (counted_from, length_at) = self.ip_length_field(version);
        if self.ip_length.is_some() {
            put(packet, length_at, length(self.end - counted_from)?);
        }
        let ip_len = usize::from(get(packet, length_at));
        let ip_end = counted_from + ip_len;
        // The header checksum alone does not depend on the length (§6.6).
        let needs_len = self.ip_length.or(self.udp_length);
        let needs_len = needs_len.or(self.transport_checksum).is_some();
        // Of an IPv6 packet, this also refuses jumbograms (§6.4).
        let wrong = ip_len == 0 || ip_end > self.end || ip_end < self.transport;
        if needs_len && wrong {
            return Err(Unprocessable);
        }
        if let Some(at) = self.header_checksum {
            put(packet, at, 0);
            let checksum = !sum(&packet[self.ip..self.transport]);
            put(packet, at, checksum);
        }
        let segment_len = ip_end.saturating_sub(self.transport);
        if let Some(at) = self.udp_length {
            if segment_len < 8 {
                return Err(Unprocessable);
            }
            put(packet, at, length(segment_len)?);
        }
        let Some(at) = self.transport_checksum else {
            return Ok(());
        };
        let covered = if self.protocol == UDP {
            usize::from(get(packet, self.transport + 4))
        } else {
            let header_len = usize::from(packet[self.transport + 12] >> 4) * 4;
            if header_len < 20 || header_len > segment_len {
                return Err(Unprocessable);
            }
            segment_len
        };
        if covered < 8 || covered > segment_len {
            return Err(Unprocessable);
        }
        let addresses = match version {
            IpVersion::V4 => self.ip + 12..self.ip + 20,
            IpVersion::V6 => self.ip + 8..self.ip + 40,
        };
        let pseudo_header = add(
            sum(&packet[addresses]),
            fold(covered as u64 + u64::from(self.protocol)),
        );
        put(packet, at, 0);
        let segment = sum(&packet[self.transport..self.transport + covered]);
        let mut checksum = !add(segment, pseudo_header);
        if checksum == 0 && self.protocol == UDP {
            checksum = 0xffff;
        }
        put(packet, at, checksum);
        Ok(())
    }
}

fn length(len: usize) -> Result<u16, Unprocessable> {
    u16::try_from(len).map_err(|_| Unprocessable)
}

fn get(packet: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([packet[at], packet[at + 1]])
}

fn put(packet: &mut [u8], at: usize, value: u16) {
    packet[at..at + 2].copy_from_slice(&value.to_be_bytes());
}
