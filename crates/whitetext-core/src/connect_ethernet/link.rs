//! What one end of an Ethernet tunnel lets through (§6, §9.1, §10).

use alloc::vec::Vec;
use core::fmt;

use super::{
    Datagram, FrameInfo, InvalidFrame, SourceFilter, decode_datagram, encode_frame, parse_frame,
};
use crate::capsule::{Capsule, DATAGRAM, Event};

/// One end of an Ethernet tunnel: it makes the capsules of the frames that
/// this end sends, and finds the frames in those of the other end, without
/// what this end does not take.
///
/// ```
/// use whitetext_core::capsule::{Decoder, Event};
/// use whitetext_core::connect_ethernet::{DropReason, Link, Received, SourceFilter};
///
/// // A client that is one host, behind an interface with an MTU of 1500.
/// let mut proxy = Link::new().mtu(1500).sources(SourceFilter::first(1));
/// let client = Link::new();
///
/// let mut frame = vec![0xff; 6];
/// frame.extend([0x02, 0, 0, 0, 0, 0x01, 0x08, 0x00]);
/// let mut stream = Vec::new();
/// client.send(&frame)?.encode(&mut stream)?;
/// // Another host's address.
/// frame[11] = 0x02;
/// client.send(&frame)?.encode(&mut stream)?;
///
/// let mut decoder = Decoder::new(65_536);
/// decoder.push(&stream);
/// let mut received = Vec::new();
/// while let Some(event) = decoder.next() {
///     received.push(proxy.receive(event));
/// }
/// assert!(matches!(&received[0], Received::Frame(frame, _) if frame.len() == 14));
/// assert_eq!(received[1], Received::Dropped(DropReason::Source));
/// assert_eq!(proxy.dropped().source, 1);
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Link {
    sources: SourceFilter,
    mtu: Option<usize>,
    dropped: DropCounts,
}

impl Link {
    /// An end that takes frames of any size from any host.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes frames with at most `mtu` bytes of
    /// [payload](FrameInfo::payload_len) only: as much as the interface or
    /// the network that they go to takes (§9.1).
    pub fn mtu(mut self, mtu: usize) -> Self {
        self.mtu = Some(mtu);
        self
    }

    /// Takes frames from the addresses that `sources` allows only (§10).
    pub fn sources(mut self, sources: SourceFilter) -> Self {
        self.sources = sources;
        self
    }

    /// The `DATAGRAM` capsule that carries `frame` (§6), which starts at
    /// its destination address and has no Frame Check Sequence. Fails for
    /// one that ends inside its header.
    pub fn send(&self, frame: &[u8]) -> Result<Capsule, InvalidFrame> {
        parse_frame(frame)?;
        let mut datagram = Vec::with_capacity(1 + frame.len());
        encode_frame(frame, &mut datagram);
        Ok(Capsule::datagram(datagram))
    }

    /// Reads what a [`Decoder`](crate::capsule::Decoder) found in the
    /// stream of the other end. Nothing in it is an error (§6, RFC 9297
    /// §3.2): what this end cannot use is dropped or ignored, and the tunnel
    /// goes on.
    pub fn receive(&mut self, event: Event) -> Received {
        let mut value = match event {
            Event::Capsule(capsule) if capsule.capsule_type == DATAGRAM => capsule.value,
            // Longer than the decoder takes, whatever its context is.
            Event::Skipped { capsule_type, .. } if capsule_type == DATAGRAM => {
                return self.drop_for(DropReason::Oversized);
            }
            _ => return Received::Ignored,
        };
        let Some(Datagram::Ethernet(frame)) = decode_datagram(&value) else {
            return Received::Ignored;
        };
        let info = match self.check(frame) {
            Ok(info) => info,
            Err(reason) => return self.drop_for(reason),
        };
        let context_len = value.len() - frame.len();
        value.drain(..context_len);
        Received::Frame(value, info)
    }

    /// How many frames this end dropped, for each reason.
    pub fn dropped(&self) -> DropCounts {
        self.dropped
    }

    fn check(&mut self, frame: &[u8]) -> Result<FrameInfo, DropReason> {
        let info = parse_frame(frame).map_err(|InvalidFrame| DropReason::Malformed)?;
        if self.mtu.is_some_and(|mtu| info.payload_len > mtu) {
            return Err(DropReason::Oversized);
        }
        if !self.sources.allows(info.source) {
            return Err(DropReason::Source);
        }
        Ok(info)
    }

    fn drop_for(&mut self, reason: DropReason) -> Received {
        let count = match reason {
            DropReason::Malformed => &mut self.dropped.malformed,
            DropReason::Oversized => &mut self.dropped.oversized,
            DropReason::Source => &mut self.dropped.source,
        };
        *count = count.saturating_add(1);
        Received::Dropped(reason)
    }
}

/// What a [`Link`] found in a capsule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Received {
    /// A frame that this end takes, and its header.
    Frame(Vec<u8>, FrameInfo),
    /// A frame that this end drops.
    Dropped(DropReason),
    /// Something else that an extension defines, or an HTTP Datagram without
    /// a Context ID: endpoints skip what they do not know (§6, RFC 9297
    /// §3.2).
    Ignored,
}

/// Why a [`Link`] dropped a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DropReason {
    /// It ends inside its header.
    Malformed,
    /// It is larger than the [MTU](Link::mtu) or than the decoder of the
    /// capsules takes (§9.1).
    Oversized,
    /// The [filter](Link::sources) does not allow its source address (§10).
    Source,
}

impl fmt::Display for DropReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed frame",
            Self::Oversized => "frame too large",
            Self::Source => "source address not allowed",
        })
    }
}

/// How many frames a [`Link`] dropped, by [`DropReason`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DropCounts {
    /// Frames that end inside their header.
    pub malformed: u64,
    /// Frames that are too large (§9.1), and HTTP Datagrams that the decoder
    /// of the capsules skipped for their size, whatever their context.
    pub oversized: u64,
    /// Frames from a source address that is not allowed (§10).
    pub source: u64,
}
