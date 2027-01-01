//! Ethernet frames over a `connect-ethernet` tunnel.

use whitetext_core::connect_ethernet::{DropCounts, Link, Received, encode_frame, parse_frame};

use crate::capsule::{Receiver, Sender, Tunnel};
use crate::error::Error;

/// An Ethernet tunnel through a proxy
/// (draft-ietf-masque-connect-ethernet-18): whole Ethernet frames, without
/// their Frame Check Sequence, in HTTP Datagrams with Context ID 0, carried
/// in `DATAGRAM` capsules.
///
/// The client opens one with
/// [`Client::connect_ethernet`](crate::client::Client::connect_ethernet).
/// Its [`Link`] says which frames of the peer this end takes: any, until
/// [`with_link`](Self::with_link) limits their size or their source
/// addresses. Capsules of other types and datagrams of other contexts,
/// which extensions define, are dropped (§6, RFC 9297 §3.2).
///
/// ```no_run
/// # #[cfg(feature = "h1")]
/// # async fn run(
/// #     tls: whitetext::tls::browntls::ClientConfig,
/// #     frame: Vec<u8>,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::client::Client;
/// use whitetext::connect_ethernet::{Link, Template, parse_frame};
///
/// let template = Template::parse("https://proxy.example/.well-known/masque/ethernet/")?;
/// let client = Client::builder().tls(tls).build();
/// let tunnel = client.connect_ethernet(&template).await?;
/// let mut tunnel = tunnel.with_link(Link::new().mtu(1500));
/// tunnel.send(&frame).await?;
/// while let Some(frame) = tunnel.recv().await {
///     println!("{:?}", parse_frame(&frame?)?);
/// }
/// # Ok(())
/// # }
/// ```
///
/// A server that is not to use the crate's own proxy accepts a request
/// with [`capsule::Accept`](crate::capsule::Accept), after
/// [`check_request`](crate::connect_ethernet::check_request) and a check
/// that it came over TLS (§4), and makes the tunnel with
/// [`new`](Self::new).
#[derive(Debug)]
pub struct EthernetTunnel {
    sender: EthernetSender,
    receiver: EthernetReceiver,
}

impl EthernetTunnel {
    /// The Ethernet tunnel over the capsules of `tunnel`, whose end here
    /// takes what `link` does. Frames that are longer than the
    /// [`max_value_len`](crate::capsule::Config::max_value_len) of `tunnel`
    /// count as too large.
    pub fn new(tunnel: Tunnel, link: Link) -> Self {
        let (sender, receiver) = tunnel.split();
        Self {
            sender: EthernetSender { inner: sender },
            receiver: EthernetReceiver {
                inner: receiver,
                link,
            },
        }
    }

    /// Takes what `link` does from here on.
    pub fn with_link(mut self, link: Link) -> Self {
        self.receiver.link = link;
        self
    }

    /// Sends a frame: see [`EthernetSender::send`].
    pub async fn send(&mut self, frame: &[u8]) -> Result<(), Error> {
        self.sender.send(frame).await
    }

    /// The next frame: see [`EthernetReceiver::recv`].
    pub async fn recv(&mut self) -> Option<Result<Vec<u8>, Error>> {
        self.receiver.recv().await
    }

    /// How many frames of the peer were dropped: see [`Link::dropped`].
    pub fn dropped(&self) -> DropCounts {
        self.receiver.dropped()
    }

    /// Ends this direction of the tunnel: see [`Sender::finish`].
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.sender.finish().await
    }

    /// The sending and the receiving half, for separate tasks.
    pub fn split(self) -> (EthernetSender, EthernetReceiver) {
        (self.sender, self.receiver)
    }
}

/// The sending half of an [`EthernetTunnel`].
///
/// Cancelling a call may leave part of a capsule written, after which the
/// tunnel is broken, as with [`Sender::send`].
#[derive(Debug)]
pub struct EthernetSender {
    inner: Sender,
}

impl EthernetSender {
    /// Sends a frame, from its destination address on and without its Frame
    /// Check Sequence, in an HTTP Datagram (§6).
    ///
    /// One that ends inside its header fails with
    /// [`ErrorKind::EthernetFrame`] and is not sent; the tunnel goes on.
    /// Other errors are the tunnel's, as with [`Sender::send`].
    ///
    /// [`ErrorKind::EthernetFrame`]: crate::ErrorKind::EthernetFrame
    pub async fn send(&mut self, frame: &[u8]) -> Result<(), Error> {
        parse_frame(frame)?;
        let mut datagram = Vec::with_capacity(1 + frame.len());
        encode_frame(frame, &mut datagram);
        self.inner.send_datagram(&datagram).await
    }

    /// Ends this direction of the tunnel: see [`Sender::finish`].
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.inner.finish().await
    }
}

/// The receiving half of an [`EthernetTunnel`].
#[derive(Debug)]
pub struct EthernetReceiver {
    inner: Receiver,
    link: Link,
}

impl EthernetReceiver {
    /// The next frame that the [`Link`] of this end takes, or `None` once
    /// the peer ended the tunnel. It fails as [`Receiver::recv`] does, and
    /// then returns `None`. It is cancel safe.
    pub async fn recv(&mut self) -> Option<Result<Vec<u8>, Error>> {
        loop {
            match self.next().await? {
                Ok(Received::Frame(frame, _)) => return Some(Ok(frame)),
                Ok(_) => {}
                Err(error) => return Some(Err(error)),
            }
        }
    }

    /// What the next capsule holds.
    pub(super) async fn next(&mut self) -> Option<Result<Received, Error>> {
        let event = self.inner.recv().await?;
        Some(event.map(|event| self.link.receive(event)))
    }

    /// How many frames of the peer were dropped: see [`Link::dropped`].
    pub fn dropped(&self) -> DropCounts {
        self.link.dropped()
    }
}
