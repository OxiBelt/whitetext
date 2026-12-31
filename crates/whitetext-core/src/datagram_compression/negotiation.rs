//! What an end of a tunnel offers and uses (§3).

use super::{Capabilities, Compressor, Contexts, DerivedFields, Layout};
use crate::{HeaderMap, HeaderName};

/// Whether an end of a tunnel compresses the datagrams that it sends, and
/// which contexts of its peer it takes (§3). The default is to compress, and
/// to take what [`Capabilities::recommended`] says.
///
/// Each end puts its capabilities into the header section of its request or
/// response, and makes its [`Compressor`] of the other's:
///
/// ```
/// use core::time::Duration;
/// use whitetext_core::HeaderMap;
/// use whitetext_core::datagram_compression::{DatagramCompression, Layout};
///
/// let compression = DatagramCompression::new();
/// let (mut request, mut response) = (HeaderMap::new(), HeaderMap::new());
/// compression.offer(Layout::Ip, &mut request);
///
/// // At the proxy.
/// let mut proxy = compression.proxy(Layout::Ip, &request);
/// compression.offer(Layout::Ip, &mut response);
///
/// // And back at the client.
/// let mut client = compression.client(Layout::Ip, &response);
/// let packed = client.pack(b"a packet", Duration::ZERO)?;
/// let (_, packet) = proxy.unpack(&packed.datagram, Duration::ZERO)?;
/// assert_eq!(&*packet, b"a packet");
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DatagramCompression {
    accept: Option<Capabilities>,
    compress: bool,
}

impl Default for DatagramCompression {
    fn default() -> Self {
        Self::new()
    }
}

impl DatagramCompression {
    /// Compression in both directions, as far as the peer supports it.
    pub const fn new() -> Self {
        Self {
            accept: None,
            compress: true,
        }
    }

    /// Which contexts of the peer to take, in place of the recommended ones.
    /// The default [`Capabilities`] take none. What does not apply to the
    /// payloads of a tunnel, such as derived fields of UDP payloads, is
    /// left out.
    pub const fn accept(mut self, capabilities: Capabilities) -> Self {
        self.accept = Some(capabilities);
        self
    }

    /// Whether to compress the datagrams that this end sends.
    pub const fn compress(mut self, compress: bool) -> Self {
        self.compress = compress;
        self
    }

    /// What this end takes in a tunnel whose payloads are `layout`.
    pub fn capabilities(&self, layout: Layout) -> Capabilities {
        let recommended = Capabilities::recommended(layout);
        self.accept.map_or(recommended, |accept| Capabilities {
            derived: accept.derived.intersection(recommended.derived),
            checksum: accept.checksum && recommended.checksum,
            ..accept
        })
    }

    /// Sets the `HTTP-Datagram-Contexts` field of a request or of the
    /// response that opens the tunnel. There is none if this end takes no
    /// contexts and has no limit.
    pub fn offer(&self, layout: Layout, headers: &mut HeaderMap) {
        headers.remove(HeaderName::HTTP_DATAGRAM_CONTEXTS);
        let capabilities = self.capabilities(layout);
        if capabilities != Capabilities::default() {
            headers.append(
                HeaderName::HTTP_DATAGRAM_CONTEXTS,
                capabilities.to_header_value(),
            );
        }
    }

    /// The compressor of the client whose tunnel `response` opened.
    pub fn client(&self, layout: Layout, response: &HeaderMap) -> Compressor {
        let (local, peer) = self.agree(layout, response);
        Compressor::new(Contexts::client(layout, local, peer))
    }

    /// The compressor of the proxy for the tunnel that `request` asks for.
    pub fn proxy(&self, layout: Layout, request: &HeaderMap) -> Compressor {
        let (local, peer) = self.agree(layout, request);
        Compressor::new(Contexts::proxy(layout, local, peer))
    }

    fn agree(&self, layout: Layout, headers: &HeaderMap) -> (Capabilities, Capabilities) {
        let mut peer = Capabilities::from_headers(headers);
        if !self.compress {
            // Its limit still holds.
            peer = Capabilities {
                mtu: peer.mtu,
                ..Capabilities::default()
            };
        } else if layout == Layout::Opaque {
            // There are no headers to find these in.
            peer.derived = DerivedFields::NONE;
            peer.checksum = false;
        }
        (self.capabilities(layout), peer)
    }
}
