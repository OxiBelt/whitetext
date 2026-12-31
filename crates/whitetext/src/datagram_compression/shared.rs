//! The contexts of a tunnel, which its two halves share.

use std::borrow::Cow;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;
use whitetext_core::capsule::{Capsule, DATAGRAM, Event};
use whitetext_core::datagram_compression::{
    Compressor, ContextError, Received, Undeliverable, is_context_capsule,
};

use crate::capsule::Sender;
use crate::error::{Error, ErrorKind};

/// How many acknowledgements wait to be sent. A peer that has more to come
/// does not read them, and only makes and closes contexts.
const MAX_PENDING: usize = 1024;

/// The contexts of a tunnel and the acknowledgements that wait to be sent.
#[derive(Clone, Debug)]
pub(crate) struct Shared(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    state: Mutex<State>,
    start: Instant,
    /// Told of new acknowledgements.
    waiting: Notify,
}

#[derive(Debug)]
pub(super) struct State {
    pub(super) compressor: Compressor,
    pending: Vec<Capsule>,
    /// Whether capsules about contexts are being written. If they still are
    /// when the next write begins, that was cancelled: the peer may lack
    /// them, and the ends no longer agree on the contexts.
    writing: bool,
}

/// What a capsule of the peer was.
pub(super) enum Read {
    /// A datagram of the context, 0 for one of the tunnel's protocol. The
    /// payload starts at the offset.
    Datagram(u64, Vec<u8>, usize),
    /// A datagram to drop.
    Dropped(Undeliverable),
    /// A change of contexts, whose acknowledgement now waits.
    Context(Received),
    /// Not for this extension.
    Other(Event),
}

impl Shared {
    pub(crate) fn new(compressor: Compressor) -> Self {
        Self(Arc::new(Inner {
            state: Mutex::new(State {
                compressor,
                pending: Vec::new(),
                writing: false,
            }),
            start: Instant::now(),
            waiting: Notify::new(),
        }))
    }

    /// The state, whose methods leave it whole even if one panicked.
    pub(super) fn state(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> Duration {
        self.0.start.elapsed()
    }

    /// The longest packet that the peer takes.
    #[cfg(any(feature = "connect-ip", feature = "connect-udp"))]
    pub(crate) fn peer_mtu(&self) -> Option<u64> {
        self.state().compressor.contexts().peer().mtu
    }

    /// Fails if a call that wrote capsules was cancelled.
    pub(super) fn check(&self) -> Result<(), Error> {
        if self.state().writing {
            return Err(Error::new(ErrorKind::ConnectionClosed));
        }
        Ok(())
    }

    /// Sends capsules about contexts, and the datagram after them.
    pub(super) async fn write(
        &self,
        sender: &mut Sender,
        capsules: &[Capsule],
        datagram: Option<&[u8]>,
    ) -> Result<(), Error> {
        if capsules.is_empty() {
            return sender.send_all(capsules, datagram).await;
        }
        self.state().writing = true;
        sender.send_all(capsules, datagram).await?;
        self.state().writing = false;
        Ok(())
    }

    /// Sends `packet`, after the acknowledgements that wait and the capsules
    /// of new contexts.
    pub(crate) async fn send(&self, sender: &mut Sender, packet: &[u8]) -> Result<(), Error> {
        self.check()?;
        let (mut capsules, packed) = {
            let now = self.now();
            let mut state = self.state();
            let packed = state.compressor.pack(packet, now)?;
            (std::mem::take(&mut state.pending), packed)
        };
        capsules.extend(packed.capsules);
        self.write(sender, &capsules, Some(&packed.datagram)).await
    }

    /// Sends the acknowledgements that wait.
    pub(crate) async fn acknowledge(&self, sender: &mut Sender) -> Result<(), Error> {
        self.check()?;
        let pending = std::mem::take(&mut self.state().pending);
        if pending.is_empty() {
            return Ok(());
        }
        self.write(sender, &pending, None).await
    }

    /// Waits until there are acknowledgements to send. Cancel safe.
    pub(crate) async fn unacknowledged(self) {
        while self.state().pending.is_empty() {
            self.0.waiting.notified().await;
        }
    }

    pub(super) fn read(&self, event: Event) -> Result<Read, Error> {
        let capsule = match event {
            Event::Skipped { capsule_type, .. } if is_context_capsule(capsule_type) => {
                return Err(ContextError::TOO_LONG.into());
            }
            Event::Capsule(capsule) => capsule,
            other => return Ok(Read::Other(other)),
        };
        let now = self.now();
        let mut state = self.state();
        if capsule.capsule_type != DATAGRAM {
            let Some(received) = state.compressor.receive(&capsule, now)? else {
                return Ok(Read::Other(Event::Capsule(capsule)));
            };
            if let Received::Assigned {
                acknowledgement, ..
            } = &received
            {
                if state.pending.len() >= MAX_PENDING {
                    return Err(ContextError::FLOOD.into());
                }
                state.pending.push(acknowledgement.clone());
                self.0.waiting.notify_one();
            }
            return Ok(Read::Context(received));
        }
        let len = capsule.value.len();
        let (context_id, packet) = match state.compressor.unpack(&capsule.value, now) {
            // Not copied: the packet is the end of the datagram.
            Ok((id, Cow::Borrowed(rest))) => (id, Err(len - rest.len())),
            Ok((id, Cow::Owned(packet))) => (id, Ok(packet)),
            Err(reason) => return Ok(Read::Dropped(reason)),
        };
        Ok(match packet {
            Ok(packet) => Read::Datagram(context_id, packet, 0),
            Err(at) => Read::Datagram(context_id, capsule.value, at),
        })
    }

    /// Reads what arrived for a tunnel whose protocol only has datagrams of
    /// Context ID 0: `None` if it was for this extension or is to be
    /// dropped. Datagrams come out as they were before compression.
    #[cfg(any(feature = "connect-ip", feature = "connect-udp"))]
    pub(crate) fn restore(&self, event: Event) -> Result<Option<Event>, Error> {
        Ok(match self.read(event)? {
            Read::Datagram(0, mut payload, at) => {
                // Context ID 0, whatever the datagram had.
                if at == 0 {
                    payload.insert(0, 0);
                } else {
                    payload.drain(..at - 1);
                    payload[0] = 0;
                }
                Some(Event::Capsule(Capsule::datagram(payload)))
            }
            Read::Other(event) => Some(event),
            Read::Datagram(..) | Read::Dropped(_) | Read::Context(_) => None,
        })
    }
}
