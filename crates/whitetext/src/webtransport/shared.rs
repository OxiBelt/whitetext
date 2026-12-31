//! The state that the handles of a session and its driver share.

use std::collections::HashMap;
use std::ops::{Deref, DerefMut};
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use tokio::sync::Notify;
use whitetext_core::webtransport::{CloseReason, Direction, Session, SessionEvent, StreamId};

/// The most that one write on the transport takes.
const MAX_WRITE: usize = 16 * 1024;
/// Input is read only while less output than this waits, so that a peer
/// that does not read cannot make the answers to its capsules pile up.
const READ_HIGH_WATER: usize = 256 * 1024;

#[derive(Debug)]
pub(super) struct Shared {
    state: Mutex<State>,
    /// By [`Direction`].
    pub(super) opened: [Notify; 2],
    pub(super) available: [Notify; 2],
    pub(super) datagram: Notify,
    pub(super) datagram_room: Notify,
    pub(super) draining: Notify,
    pub(super) closed: Notify,
}

#[derive(Debug)]
pub(super) struct State {
    pub(super) session: Session,
    /// The connection's peer sent `GOAWAY`.
    goaway: bool,
    /// The transport takes no more output.
    unwritable: bool,
    /// How many [`Handle`]s there are.
    handles: usize,
    /// Waits for output.
    writer: Option<Waker>,
    /// Waits for less output.
    reader: Option<Waker>,
    /// Who waits to read and to write each stream.
    reading: HashMap<StreamId, Waker>,
    writing: HashMap<StreamId, Waker>,
}

/// What the driver has to do next on the transport.
#[derive(Debug)]
pub(super) enum Output {
    Data(Vec<u8>),
    /// Everything was sent, and the session is over.
    End(CloseReason),
}

/// The state while it is locked. Once released, it tells everyone what
/// changed.
pub(super) struct Guard<'a> {
    shared: &'a Shared,
    // Dropped in this order: whoever is woken finds the state unlocked, and
    // so do the tasks that go with their last waker.
    state: MutexGuard<'a, State>,
    woken: Woken<'a>,
}

/// Whom to wake when dropped.
#[derive(Default)]
struct Woken<'a> {
    waiters: Vec<&'a Notify>,
    wakers: Vec<Waker>,
    /// Those that wait no more.
    unused: Vec<Waker>,
}

impl Drop for Woken<'_> {
    fn drop(&mut self) {
        self.waiters.iter().for_each(|n| n.notify_waiters());
        self.wakers.drain(..).for_each(Waker::wake);
    }
}

impl Deref for Guard<'_> {
    type Target = State;

    fn deref(&self) -> &State {
        &self.state
    }
}

impl DerefMut for Guard<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.state
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let (shared, state) = (self.shared, &mut *self.state);
        let Woken {
            waiters, wakers, ..
        } = &mut self.woken;
        while let Some(event) = state.session.poll_event() {
            match event {
                SessionEvent::Opened(direction) => {
                    waiters.push(&shared.opened[direction as usize]);
                }
                SessionEvent::StreamsAvailable(direction) => {
                    waiters.push(&shared.available[direction as usize]);
                }
                SessionEvent::Readable(id) => wakers.extend(state.reading.remove(&id)),
                SessionEvent::Writable(id) => wakers.extend(state.writing.remove(&id)),
                SessionEvent::Datagram => waiters.push(&shared.datagram),
                SessionEvent::DatagramWritable => waiters.push(&shared.datagram_room),
                SessionEvent::Draining => waiters.push(&shared.draining),
                SessionEvent::Closed => {
                    wakers.extend(state.reading.drain().map(|(_, waker)| waker));
                    wakers.extend(state.writing.drain().map(|(_, waker)| waker));
                    waiters.extend(&shared.opened);
                    waiters.extend(&shared.available);
                    waiters.extend([
                        &shared.datagram,
                        &shared.datagram_room,
                        &shared.draining,
                        &shared.closed,
                    ]);
                }
                _ => {}
            }
        }
        if state.writer.is_some() && state.has_work() {
            wakers.extend(state.writer.take());
        }
        if state.reader.is_some() && state.may_read() {
            wakers.extend(state.reader.take());
        }
    }
}

impl Guard<'_> {
    /// Drops a waker that is not needed once the state is unlocked.
    fn drop_later(&mut self, waker: Option<Waker>) {
        self.woken.unused.extend(waker);
    }

    /// Has the task of `cx` woken when the stream can be read.
    pub(super) fn wait_to_read(&mut self, id: StreamId, cx: &Context<'_>) {
        let old = self.reading.insert(id, cx.waker().clone());
        self.drop_later(old);
    }

    /// Has the task of `cx` woken when the stream can be written.
    pub(super) fn wait_to_write(&mut self, id: StreamId, cx: &Context<'_>) {
        let old = self.writing.insert(id, cx.waker().clone());
        self.drop_later(old);
    }

    pub(super) fn stop_reading(&mut self, id: StreamId) {
        let old = self.reading.remove(&id);
        self.drop_later(old);
    }

    pub(super) fn stop_writing(&mut self, id: StreamId) {
        let old = self.writing.remove(&id);
        self.drop_later(old);
    }
}

impl State {
    /// Whether the driver has something to send or to end.
    fn has_work(&mut self) -> bool {
        !self.session.output().is_empty() || self.session.close_reason().is_some()
    }

    fn may_read(&mut self) -> bool {
        self.unwritable
            || self.session.output().len() < READ_HIGH_WATER
            || self.session.close_reason().is_some()
    }

    /// Whether the peer asked to end the session soon.
    pub(super) fn is_draining(&self) -> bool {
        self.goaway || self.session.is_draining()
    }
}

impl Shared {
    pub(super) fn lock(&self) -> Guard<'_> {
        Guard {
            shared: self,
            state: self.state.lock().unwrap_or_else(PoisonError::into_inner),
            woken: Woken::default(),
        }
    }

    /// Waits until `attempt` finds something, trying again whenever
    /// `notify` tells.
    pub(super) async fn wait<T>(
        &self,
        notify: &Notify,
        mut attempt: impl FnMut(&mut State) -> Option<T>,
    ) -> T {
        loop {
            let mut notified = pin!(notify.notified());
            // Before the attempt, so that nothing is missed after it.
            notified.as_mut().enable();
            if let Some(found) = attempt(&mut self.lock()) {
                return found;
            }
            notified.await;
        }
    }

    /// Waits for the end of the session.
    pub(super) async fn closed(&self) -> CloseReason {
        let ended = |state: &mut State| state.session.close_reason().cloned();
        self.wait(&self.closed, ended).await
    }

    /// Notes that the connection's peer sent `GOAWAY`.
    pub(super) fn go_away(&self) {
        self.lock().goaway = true;
        self.draining.notify_waiters();
    }

    /// What the driver sends next, which it has to do at once.
    pub(super) fn poll_output(&self, cx: &mut Context<'_>) -> Poll<Output> {
        let mut state = self.lock();
        let output = state.session.output();
        if !output.is_empty() {
            let data = output[..output.len().min(MAX_WRITE)].to_vec();
            state.session.consume(data.len());
            return Poll::Ready(Output::Data(data));
        }
        if let Some(reason) = state.session.close_reason() {
            return Poll::Ready(Output::End(reason.clone()));
        }
        let old = state.writer.replace(cx.waker().clone());
        state.drop_later(old);
        Poll::Pending
    }

    /// Notes that the transport takes no more output, for which input must not
    /// wait then: it may tell how the session ended.
    pub(super) fn set_unwritable(&self) {
        self.lock().unwritable = true;
    }

    /// Waits until the driver may read more input.
    pub(super) fn poll_read_room(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.lock();
        if state.may_read() {
            return Poll::Ready(());
        }
        let old = state.reader.replace(cx.waker().clone());
        state.drop_later(old);
        Poll::Pending
    }
}

/// What the application holds of a session, which closes when the last is
/// dropped.
#[derive(Debug)]
pub(super) struct Handle(Arc<Shared>);

impl Handle {
    pub(super) fn new(session: Session) -> Self {
        Self(Arc::new(Shared {
            state: Mutex::new(State {
                session,
                goaway: false,
                unwritable: false,
                handles: 1,
                writer: None,
                reader: None,
                reading: HashMap::new(),
                writing: HashMap::new(),
            }),
            opened: Default::default(),
            available: Default::default(),
            datagram: Notify::new(),
            datagram_room: Notify::new(),
            draining: Notify::new(),
            closed: Notify::new(),
        }))
    }

    /// The state, for the driver, which does not keep the session open.
    pub(super) fn shared(&self) -> Arc<Shared> {
        Arc::clone(&self.0)
    }

    pub(super) fn opened(&self, direction: Direction) -> &Notify {
        &self.0.opened[direction as usize]
    }

    pub(super) fn available(&self, direction: Direction) -> &Notify {
        &self.0.available[direction as usize]
    }
}

impl Deref for Handle {
    type Target = Shared;

    fn deref(&self) -> &Shared {
        &self.0
    }
}

impl Clone for Handle {
    fn clone(&self) -> Self {
        self.0.lock().handles += 1;
        Self(Arc::clone(&self.0))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.handles -= 1;
        if state.handles == 0 {
            state.session.close(0, "");
        }
    }
}
