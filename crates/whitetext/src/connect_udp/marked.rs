//! UDP payloads with ECN and DSCP over a `connect-udp` tunnel
//! (draft-ietf-masque-connect-udp-ecn-dscp-02).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use whitetext_core::capsule::{Capsule, DATAGRAM, Event};
use whitetext_core::connect_udp::ecn_dscp::{Contexts, Dscp, InvalidEcnDscp, Marking};
use whitetext_core::connect_udp::{DatagramError, MAX_UDP_PAYLOAD};

use crate::capsule::{Receiver, Sender, Tunnel};
use crate::error::{Error, ErrorKind};

/// How many payloads wait to be written. A payload that waits here meets no
/// queue that could mark it, so there are few.
const QUEUE: usize = 4;
/// The longest Context ID.
const MAX_CONTEXT_ID_LEN: u64 = 8;

/// A UDP tunnel through a proxy whose payloads keep the ECN and DSCP bits
/// of their IP packets (draft-ietf-masque-connect-udp-ecn-dscp-02), for
/// transports such as QUIC that react to congestion marks.
///
/// The client opens one with
/// [`Client::connect_udp_marked`](crate::client::Client::connect_udp_marked);
/// the proxy side is
/// [`UdpProxy::ecn_dscp`](crate::server::UdpProxy::ecn_dscp). A proxy that
/// does not support the extension carries the payloads without markings:
/// see [`is_enabled`](Self::is_enabled). A server that is not to use
/// `UdpProxy` accepts a request with
/// [`capsule::Accept`](crate::capsule::Accept), adds the field of
/// [`Contexts::proxy`] to the response and makes the tunnel with
/// [`new`](Self::new).
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::client::Client;
/// use whitetext::connect_udp::ecn_dscp::{Contexts, Dscp, Ecn, Marking};
/// use whitetext::connect_udp::{Target, Template};
///
/// let template = Template::parse(
///     "http://proxy.example:8080/.well-known/masque/udp/{target_host}/{target_port}/",
/// )?;
/// let target: Target = "192.0.2.1:443".parse()?;
/// let contexts = Contexts::client(&[Dscp::DEFAULT]);
/// let mut tunnel = Client::new()
///     .connect_udp_marked(&template, &target, contexts)
///     .await?;
/// let ect1 = Marking::new(Dscp::DEFAULT, Ecn::Ect1);
/// tunnel.send(b"a QUIC packet", ect1).await?;
/// if let Some(received) = tunnel.recv().await {
///     let (payload, marking) = received?;
///     println!("{} bytes, {:?}", payload.len(), marking.ecn);
/// }
/// tunnel.finish().await?;
/// # Ok(())
/// # }
/// ```
///
/// A task of the tunnel writes what it sends, so that the capsules of the
/// peer are answered whatever the application does. It ends with the
/// sending half.
#[derive(Debug)]
pub struct MarkedUdpTunnel {
    sender: MarkedUdpSender,
    receiver: MarkedUdpReceiver,
}

impl MarkedUdpTunnel {
    /// The tunnel over the capsules of `tunnel`, whose ends negotiated
    /// `contexts` in the request and its response. It must be called in a
    /// Tokio runtime.
    pub fn new(tunnel: Tunnel, contexts: Contexts) -> Self {
        let (sender, receiver) = tunnel.split();
        let contexts = Arc::new(Mutex::new(contexts));
        let (messages, queue) = mpsc::channel(QUEUE);
        let (answers, pending) = mpsc::unbounded_channel();
        let writer = write(sender, Arc::clone(&contexts), pending, queue);
        let writer = Writer(tokio::spawn(writer).abort_handle());
        Self {
            sender: MarkedUdpSender {
                messages,
                contexts: Arc::clone(&contexts),
                finishing: None,
                finished: false,
                _writer: writer,
            },
            receiver: MarkedUdpReceiver {
                inner: receiver,
                contexts,
                answers,
                failed: false,
            },
        }
    }

    /// Whether the peer supports the extension: see
    /// [`MarkedUdpSender::is_enabled`].
    pub fn is_enabled(&self) -> bool {
        self.sender.is_enabled()
    }

    /// Sends a UDP payload: see [`MarkedUdpSender::send`].
    pub async fn send(&mut self, payload: &[u8], marking: Marking) -> Result<(), Error> {
        self.sender.send(payload, marking).await
    }

    /// Stops using a DSCP: see [`MarkedUdpSender::close`].
    pub async fn close(&mut self, dscp: Dscp) -> Result<(), Error> {
        self.sender.close(dscp).await
    }

    /// The next UDP payload: see [`MarkedUdpReceiver::recv`].
    pub async fn recv(&mut self) -> Option<Result<(Vec<u8>, Marking), Error>> {
        self.receiver.recv().await
    }

    /// Ends this direction of the tunnel: see [`MarkedUdpSender::finish`].
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.sender.finish().await
    }

    /// The sending and the receiving half, for separate tasks.
    pub fn split(self) -> (MarkedUdpSender, MarkedUdpReceiver) {
        (self.sender, self.receiver)
    }
}

/// The sending half of a [`MarkedUdpTunnel`]. Dropping it without
/// [`finish`](Self::finish) drops what was not written yet and aborts the
/// tunnel.
#[derive(Debug)]
pub struct MarkedUdpSender {
    messages: mpsc::Sender<Message>,
    contexts: Arc<Mutex<Contexts>>,
    /// The result of the last message, once it is sent.
    finishing: Option<oneshot::Receiver<Result<(), Error>>>,
    finished: bool,
    _writer: Writer,
}

impl MarkedUdpSender {
    /// Whether the peer supports the extension, as far as this end knows.
    /// Without it, every payload arrives as [`Marking::default`], and
    /// transports should not count on ECN.
    pub fn is_enabled(&self) -> bool {
        lock(&self.contexts).is_enabled()
    }

    /// Sends a UDP payload, which may be empty, that the peer is to pass on
    /// in an IP packet with `marking`. Waits while a few others wait to be
    /// written.
    ///
    /// If the tunnel cannot carry the marking, the payload goes with
    /// another or is dropped, as [`Contexts::outgoing`] describes; that a
    /// payload was dropped, here or by the peer, is not an error. A
    /// payload longer than 65,527 bytes fails with
    /// [`ErrorKind::Datagram`] and is not sent. Once the tunnel is broken
    /// or finished, it fails with [`ErrorKind::ConnectionClosed`]; the
    /// receiving half usually has the reason. Cancelling the call sends
    /// nothing or all.
    pub async fn send(&mut self, payload: &[u8], marking: Marking) -> Result<(), Error> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(DatagramError::TooLong.into());
        }
        self.push(Message::Payload(payload.to_vec(), marking)).await
    }

    /// Closes the Context IDs of `dscp`: later payloads with it go with
    /// DSCP 0 in both directions, and what the peer assigns for `dscp` is
    /// refused. Fails as [`send`](Self::send) does.
    pub async fn close(&mut self, dscp: Dscp) -> Result<(), Error> {
        self.push(Message::Close(dscp)).await
    }

    /// Hands a message to the writer, which reads none after the last one,
    /// even if [`finish`](Self::finish) was cancelled.
    async fn push(&self, message: Message) -> Result<(), Error> {
        if self.finishing.is_some() {
            return Err(ErrorKind::ConnectionClosed.into());
        }
        let sent = self.messages.send(message).await;
        sent.map_err(|_| ErrorKind::ConnectionClosed.into())
    }

    /// Ends this direction of the tunnel once what was sent is written: see
    /// [`Sender::finish`]. If the call is cancelled, another one waits for
    /// the same end.
    pub async fn finish(&mut self) -> Result<(), Error> {
        if self.finished {
            return Ok(());
        }
        let finishing = match &mut self.finishing {
            Some(finishing) => finishing,
            finishing => {
                let slot = self.messages.reserve().await;
                let slot = slot.map_err(|_| ErrorKind::ConnectionClosed)?;
                let (done, result) = oneshot::channel();
                slot.send(Message::Finish(done));
                finishing.insert(result)
            }
        };
        let result = finishing.await;
        self.finishing = None;
        self.finished = true;
        result.unwrap_or_else(|_| Err(ErrorKind::ConnectionClosed.into()))
    }
}

/// The receiving half of a [`MarkedUdpTunnel`].
#[derive(Debug)]
pub struct MarkedUdpReceiver {
    inner: Receiver,
    contexts: Arc<Mutex<Contexts>>,
    /// Answers to the peer's capsules, for the writer. The contexts bound
    /// how many there are.
    answers: mpsc::UnboundedSender<Capsule>,
    failed: bool,
}

impl MarkedUdpReceiver {
    /// The next UDP payload and the marking of its IP packet, or `None`
    /// once the peer ended the tunnel.
    ///
    /// It fails as [`UdpReceiver::recv`](super::UdpReceiver::recv) does,
    /// and with [`ErrorKind::EcnDscp`] for a malformed capsule of the
    /// extension or one longer than the tunnel's
    /// [`max_value_len`](crate::capsule::Config::max_value_len): the stream
    /// must then be aborted, so drop the tunnel without finishing it. After
    /// an error it returns `None`. It is cancel safe.
    pub async fn recv(&mut self) -> Option<Result<(Vec<u8>, Marking), Error>> {
        if self.failed {
            return None;
        }
        loop {
            let read = match self.inner.recv().await? {
                Ok(event) => self.read(event),
                Err(error) => Err(error),
            };
            match read {
                Ok(None) => {}
                Ok(Some(received)) => return Some(Ok(received)),
                Err(error) => {
                    self.failed = true;
                    return Some(Err(error));
                }
            }
        }
    }

    /// The payload of an event, if it has one.
    fn read(&self, event: Event) -> Result<Option<(Vec<u8>, Marking)>, Error> {
        let mut contexts = lock(&self.contexts);
        match event {
            Event::Capsule(mut capsule) if capsule.capsule_type == DATAGRAM => {
                let Some((payload, marking)) = contexts.decode_datagram(&capsule.value)? else {
                    return Ok(None);
                };
                let start = capsule.value.len() - payload.len();
                capsule.value.drain(..start);
                Ok(Some((capsule.value, marking)))
            }
            Event::Capsule(capsule) => {
                for answer in contexts.receive(&capsule)? {
                    // Without a writer the tunnel is ending.
                    let _ = self.answers.send(answer);
                }
                Ok(None)
            }
            // Too long for a UDP payload of any context (RFC 9298 §5).
            Event::Skipped {
                capsule_type: DATAGRAM,
                length,
            } if length > MAX_CONTEXT_ID_LEN + MAX_UDP_PAYLOAD as u64 => {
                Err(DatagramError::TooLong.into())
            }
            Event::Skipped { capsule_type, .. }
                if contexts.is_enabled() && contexts.capsule_types().contains(capsule_type) =>
            {
                Err(InvalidEcnDscp::TOO_LONG.into())
            }
            Event::Skipped { .. } => Ok(None),
        }
    }
}

fn lock(contexts: &Mutex<Contexts>) -> MutexGuard<'_, Contexts> {
    contexts.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the application sends.
#[derive(Debug)]
enum Message {
    Payload(Vec<u8>, Marking),
    Close(Dscp),
    Finish(oneshot::Sender<Result<(), Error>>),
}

/// The task that writes, which ends with its owner.
#[derive(Debug)]
struct Writer(AbortHandle);

impl Drop for Writer {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Writes the messages of the application, and first the answers to the
/// peer. A failure drops the queues, which the next message finds out.
async fn write(
    mut sender: Sender,
    contexts: Arc<Mutex<Contexts>>,
    mut answers: mpsc::UnboundedReceiver<Capsule>,
    mut messages: mpsc::Receiver<Message>,
) -> Result<(), Error> {
    let mut datagram = Vec::new();
    loop {
        let message = tokio::select! {
            biased;
            Some(answer) = answers.recv() => {
                sender.send(&answer).await?;
                continue;
            }
            message = messages.recv() => message,
        };
        match message {
            Some(Message::Payload(payload, marking)) => {
                // Looked up only now, since the peer may have closed the
                // Context ID while the payload waited.
                let outgoing = lock(&contexts).outgoing(marking);
                if let Some(assign) = &outgoing.assign {
                    sender.send(assign).await?;
                }
                datagram.clear();
                if outgoing.encode_datagram(&payload, &mut datagram)? {
                    sender.send_datagram(&datagram).await?;
                }
            }
            Some(Message::Close(dscp)) => {
                let capsules = lock(&contexts).close(dscp);
                for capsule in capsules {
                    sender.send(&capsule).await?;
                }
            }
            Some(Message::Finish(done)) => {
                let finished = sender.finish().await;
                let _ = done.send(finished);
                return Ok(());
            }
            None => return Ok(()),
        }
    }
}
