//! Tunnels of any protocol whose datagrams are compressed.

use whitetext_core::capsule::{Capsule, Event};
use whitetext_core::datagram_compression::{
    AssignError, Compressor, Contexts, Definition, Received, Undeliverable,
};

use super::Shared;
use super::shared::Read;
use crate::capsule::{Receiver, Sender, Tunnel};
use crate::error::Error;

/// A capsule [`Tunnel`] whose HTTP Datagrams are compressed: the low-level
/// interface, for protocols that this crate does not know and for
/// applications that define contexts themselves. The clients and proxies
/// of IP and UDP tunnels need no more than their `datagram_compression`
/// option.
///
/// [`send`](Self::send) compresses packets with the contexts that the
/// [`Compressor`] sets up. [`assign`](Self::assign) defines another one,
/// and [`with_contexts`](Self::with_contexts) compresses with it, for
/// [`send_datagram`](Self::send_datagram).
///
/// ```no_run
/// # async fn run(uri: whitetext::Uri) -> Result<(), whitetext::Error> {
/// use whitetext::capsule::Config;
/// use whitetext::client::Client;
/// use whitetext::datagram_compression::{
///     CompressedEvent, CompressedTunnel, DatagramCompression, Layout,
/// };
/// use whitetext::{Method, RequestHead};
///
/// // A protocol that carries Ethernet frames, say.
/// let compression = DatagramCompression::new();
/// let mut head = RequestHead::from_uri(Method::GET, uri);
/// compression.offer(Layout::Ethernet, &mut head.headers);
/// let client = Client::new();
/// let (tunnel, response) = client.open_tunnel(head, "example", Config::default()).await?;
/// let compressor = compression.client(Layout::Ethernet, &response.headers);
/// let mut tunnel = CompressedTunnel::new(tunnel, compressor);
/// tunnel.send(b"a frame").await?;
/// while let Some(event) = tunnel.recv().await {
///     if let CompressedEvent::Datagram { context_id: 0, payload } = event? {
///         println!("a frame of {} bytes", payload.len());
///     }
///     // The peer compresses once it reads this.
///     tunnel.acknowledge().await?;
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct CompressedTunnel {
    sender: CompressedSender,
    receiver: CompressedReceiver,
}

impl CompressedTunnel {
    /// The compressed tunnel over the capsules of `tunnel`, none of which may
    /// have been sent or read. The `HTTP-Datagram-Contexts` fields of its
    /// request and response are what `compressor` was made of.
    pub fn new(tunnel: Tunnel, compressor: Compressor) -> Self {
        let (sender, receiver) = tunnel.split();
        let shared = Shared::new(compressor);
        Self {
            sender: CompressedSender {
                inner: sender,
                shared: shared.clone(),
            },
            receiver: CompressedReceiver {
                inner: receiver,
                shared,
                failed: false,
            },
        }
    }

    /// Sends a packet of Context ID 0: see [`CompressedSender::send`].
    pub async fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        self.sender.send(packet).await
    }

    /// Sends a datagram as it is: see [`CompressedSender::send_datagram`].
    pub async fn send_datagram(&mut self, datagram: &[u8]) -> Result<(), Error> {
        self.sender.send_datagram(datagram).await
    }

    /// Sends a capsule: see [`CompressedSender::send_capsule`].
    pub async fn send_capsule(&mut self, capsule: &Capsule) -> Result<(), Error> {
        self.sender.send_capsule(capsule).await
    }

    /// Defines a context: see [`CompressedSender::assign`].
    pub async fn assign(
        &mut self,
        next_context_id: u64,
        definition: Definition,
    ) -> Result<u64, Error> {
        self.sender.assign(next_context_id, definition).await
    }

    /// Closes a context: see [`CompressedSender::close`].
    pub async fn close(&mut self, context_id: u64) -> Result<bool, Error> {
        self.sender.close(context_id).await
    }

    /// Sends the acknowledgements that wait: see
    /// [`CompressedSender::acknowledge`].
    pub async fn acknowledge(&mut self) -> Result<(), Error> {
        self.sender.acknowledge().await
    }

    /// Runs `f` on the contexts: see [`CompressedSender::with_contexts`].
    pub fn with_contexts<R>(&mut self, f: impl FnOnce(&mut Contexts) -> R) -> R {
        self.sender.with_contexts(f)
    }

    /// What arrives next: see [`CompressedReceiver::recv`].
    pub async fn recv(&mut self) -> Option<Result<CompressedEvent, Error>> {
        self.receiver.recv().await
    }

    /// Ends this direction of the tunnel: see [`Sender::finish`].
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.sender.finish().await
    }

    /// The sending and the receiving half, for separate tasks. The
    /// receiving half cannot send the acknowledgements of the peer's
    /// contexts: see [`CompressedSender::unacknowledged`].
    pub fn split(self) -> (CompressedSender, CompressedReceiver) {
        (self.sender, self.receiver)
    }
}

/// What arrives over a [`CompressedTunnel`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CompressedEvent {
    /// A datagram, reconstructed if it was compressed.
    Datagram {
        /// 0 for the packets of the tunnel's protocol, or the context of
        /// another extension, registered with
        /// [`Contexts::open_external`] or [`Contexts::allocate_external`].
        context_id: u64,
        /// The packet, without the Context ID.
        payload: Vec<u8>,
    },
    /// A datagram that was dropped, and why. The tunnel goes on.
    Dropped(Undeliverable),
    /// A context of either end changed. The acknowledgement of a context
    /// that the peer defined already waits to be sent:
    /// [`CompressedSender::acknowledge`] or the next packet sends it.
    Context(Received),
    /// A capsule of another type.
    Other(Event),
}

/// The sending half of a [`CompressedTunnel`].
///
/// Cancelling a call may leave part of a capsule written, after which the
/// tunnel is broken, as with [`Sender::send`]. If capsules about contexts
/// were in it, the calls after it fail with
/// [`ErrorKind::ConnectionClosed`](crate::ErrorKind::ConnectionClosed),
/// since the ends no longer agree.
#[derive(Debug)]
pub struct CompressedSender {
    inner: Sender,
    shared: Shared,
}

impl CompressedSender {
    /// Sends a packet of Context ID 0, compressed if its contexts are
    /// acknowledged, after the capsules of new contexts and the
    /// acknowledgements that wait: see [`Compressor::pack`].
    ///
    /// A packet longer than the peer takes fails with
    /// [`ErrorKind::PacketTooLong`](crate::ErrorKind::PacketTooLong) and is
    /// not sent; the tunnel goes on. Other errors are the tunnel's, as with
    /// [`Sender::send`].
    pub async fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        self.shared.send(&mut self.inner, packet).await
    }

    /// Sends the HTTP Datagram `datagram`, a Context ID and its payload, as
    /// it is: what [`Contexts::compress`] made, or one of another
    /// extension.
    pub async fn send_datagram(&mut self, datagram: &[u8]) -> Result<(), Error> {
        self.inner.send_datagram(datagram).await
    }

    /// Sends a capsule of the tunnel's protocol.
    pub async fn send_capsule(&mut self, capsule: &Capsule) -> Result<(), Error> {
        self.inner.send(capsule).await
    }

    /// Defines a context whose datagrams go on to `next_context_id`, and
    /// returns its Context ID: see [`Contexts::assign`]. Use it once the
    /// peer acknowledged it, which the receiving half reports. Fails with
    /// [`ErrorKind::DatagramContextRefused`] if the peer does not take it.
    ///
    /// [`ErrorKind::DatagramContextRefused`]: crate::ErrorKind::DatagramContextRefused
    pub async fn assign(
        &mut self,
        next_context_id: u64,
        definition: Definition,
    ) -> Result<u64, Error> {
        self.shared.check()?;
        let assigned: Result<_, AssignError> =
            self.with_contexts(|contexts| contexts.assign(next_context_id, definition));
        let (context_id, capsule) = assigned?;
        self.write(capsule).await?;
        Ok(context_id)
    }

    /// Closes a context of this end, and those that lead to it: see
    /// [`Contexts::close`]. Returns whether it was open.
    pub async fn close(&mut self, context_id: u64) -> Result<bool, Error> {
        self.shared.check()?;
        let Some(capsule) = self.with_contexts(|contexts| contexts.close(context_id)) else {
            return Ok(false);
        };
        self.write(capsule).await?;
        Ok(true)
    }

    async fn write(&mut self, capsule: Capsule) -> Result<(), Error> {
        let capsules = [capsule];
        self.shared.write(&mut self.inner, &capsules, None).await
    }

    /// Sends the acknowledgements of the contexts that the peer defined,
    /// if any wait. The next packet would send them too, but the peer
    /// cannot use its contexts until then.
    pub async fn acknowledge(&mut self) -> Result<(), Error> {
        self.shared.acknowledge(&mut self.inner).await
    }

    /// Waits until there is something to [`acknowledge`](Self::acknowledge).
    /// It is cancel safe, such as in a `tokio::select!` with the packets to
    /// send.
    pub fn unacknowledged(&self) -> impl Future<Output = ()> + Send + use<> {
        // The sender itself could not be shared between threads.
        self.shared.clone().unacknowledged()
    }

    /// Runs `f` on the contexts of both ends. Capsules that it makes have to
    /// be sent, in order. It must not wait for the other half.
    pub fn with_contexts<R>(&mut self, f: impl FnOnce(&mut Contexts) -> R) -> R {
        f(self.shared.state().compressor.contexts_mut())
    }

    /// Ends this direction of the tunnel: see [`Sender::finish`].
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.inner.finish().await
    }
}

/// The receiving half of a [`CompressedTunnel`].
#[derive(Debug)]
pub struct CompressedReceiver {
    inner: Receiver,
    shared: Shared,
    failed: bool,
}

impl CompressedReceiver {
    /// The next datagram, change of contexts or other capsule, or `None`
    /// once the peer ended the tunnel.
    ///
    /// A malformed capsule of this extension, or one longer than the
    /// tunnel's [`max_value_len`](crate::capsule::Config::max_value_len),
    /// fails with
    /// [`ErrorKind::DatagramContext`](crate::ErrorKind::DatagramContext):
    /// the stream must then be aborted, so drop the tunnel without
    /// finishing it. Otherwise it fails as [`Receiver::recv`] does. After an
    /// error it returns `None`. It is cancel safe.
    pub async fn recv(&mut self) -> Option<Result<CompressedEvent, Error>> {
        if self.failed {
            return None;
        }
        let read = match self.inner.recv().await? {
            Ok(event) => self.shared.read(event),
            Err(error) => Err(error),
        };
        self.failed = read.is_err();
        Some(read.map(|read| match read {
            Read::Datagram(context_id, mut payload, at) => {
                payload.drain(..at);
                CompressedEvent::Datagram {
                    context_id,
                    payload,
                }
            }
            Read::Dropped(reason) => CompressedEvent::Dropped(reason),
            Read::Context(received) => CompressedEvent::Context(received),
            Read::Other(event) => CompressedEvent::Other(event),
        }))
    }
}
