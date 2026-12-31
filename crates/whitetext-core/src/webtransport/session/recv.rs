//! What arrives in a session.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use super::super::{Capsule, Direction, Event, MAX_STREAMS, SessionError, StreamId};
use super::send::SendHalf;
use super::{
    CloseReason, DATAGRAM_OVERHEAD, Session, SessionEvent, Stream, StreamError, stream_limit,
};
use crate::capsule::varint;

/// A limit for the peer that moves on as this end consumes.
#[derive(Clone, Copy, Debug)]
pub(super) struct Credit {
    pub(super) consumed: u64,
    /// The limit that the peer has.
    pub(super) max: u64,
    window: u64,
    /// By how much the limit grows at least.
    step: u64,
    /// The greatest limit that can be sent.
    ceiling: u64,
}

impl Credit {
    /// For the bytes of a stream or of all.
    pub(super) fn data(max: u64, window: u64) -> Self {
        Self {
            consumed: 0,
            max,
            window,
            step: window / 2,
            ceiling: varint::MAX,
        }
    }

    /// For streams of the peer, of which each that ends makes room for
    /// another.
    pub(super) fn streams(max: u64, window: u64) -> Self {
        Self {
            consumed: 0,
            max: max.min(MAX_STREAMS),
            window,
            step: 1,
            ceiling: MAX_STREAMS,
        }
    }

    /// The limit to send, once a step of the window is used up.
    fn due(&mut self) -> Option<u64> {
        let target = self.consumed.saturating_add(self.window).min(self.ceiling);
        let more = target.checked_sub(self.max)?;
        if more == 0 || more < self.step {
            return None;
        }
        self.max = target;
        Some(target)
    }
}

/// Where the side of a stream is that the peer sends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Open,
    /// The peer ended it.
    Finished,
    /// The peer reset it with this code.
    Reset(u32),
    /// There is none, or its end was read.
    Done,
}

/// The side of a stream that the peer sends on.
#[derive(Debug)]
pub(super) struct RecvHalf {
    state: State,
    /// This end does not want the data.
    stopped: bool,
    /// A `WT_STREAM` capsule came for the stream.
    started: bool,
    received: u64,
    credit: Credit,
    data: VecDeque<u8>,
    /// The application was told since it last found nothing.
    notified: bool,
}

impl RecvHalf {
    /// `None` for a stream on which the peer does not send.
    fn new(credit: Option<Credit>) -> Self {
        Self {
            state: match credit {
                Some(_) => State::Open,
                None => State::Done,
            },
            stopped: false,
            started: false,
            received: 0,
            credit: credit.unwrap_or(Credit::data(0, 0)),
            data: VecDeque::new(),
            notified: false,
        }
    }

    pub(super) fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// How much data waits to be read.
    #[cfg(test)]
    pub(super) fn buffered(&self) -> usize {
        self.data.len()
    }
}

impl Session {
    /// Takes bytes that arrived on the transport. After an error the
    /// session is over, and the transport is to be reset with it. What
    /// arrives after the end of a session is dropped.
    pub fn recv(&mut self, mut data: &[u8]) -> Result<(), SessionError> {
        while self.closed.is_none() {
            let result = match self.decoder.decode(&mut data) {
                Ok(None) => return Ok(()),
                Ok(Some(event)) => self.on_event(event),
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                self.fail(error);
            }
        }
        self.check()
    }

    /// Says that the peer ended the transport, and with it the session.
    pub fn recv_end(&mut self) -> Result<(), SessionError> {
        if self.closed.is_none() {
            match self.decoder.finish() {
                Ok(()) => self.end(CloseReason::Remote {
                    code: 0,
                    reason: Default::default(),
                }),
                Err(error) => self.fail(error),
            }
        }
        self.check()
    }

    /// Ends the session because of an error of the peer. The transport is
    /// reset, so there is nothing more to send.
    fn fail(&mut self, error: SessionError) {
        self.out.clear();
        self.out_sent = 0;
        self.end(CloseReason::Error(error));
    }

    fn check(&self) -> Result<(), SessionError> {
        match self.closed {
            Some(CloseReason::Error(error)) => Err(error),
            _ => Ok(()),
        }
    }

    fn on_event(&mut self, event: Event<'_>) -> Result<(), SessionError> {
        match event {
            Event::Stream { id, length, fin } => self.on_stream(id, length, fin)?,
            Event::Data { id, data, fin } => self.on_data(id, data, fin),
            Event::Datagram(payload) => self.on_datagram(payload),
            Event::DatagramTooLarge { .. } => {}
            Event::Capsule(capsule) => self.on_capsule(capsule)?,
        }
        Ok(())
    }

    fn on_capsule(&mut self, capsule: Capsule) -> Result<(), SessionError> {
        match capsule {
            Capsule::ResetStream {
                id,
                code,
                reliable_size,
            } => {
                let recv = &mut self.receiving(id)?.recv;
                if recv.received != reliable_size {
                    return Err(SessionError::stream_state(
                        "reliable size is not what was received",
                    ));
                }
                recv.state = State::Reset(code);
                self.on_recv_end(id);
            }
            Capsule::StopSending { id, code } => self.on_stop_sending(id, code)?,
            Capsule::MaxData(max) => {
                if max <= self.max_data {
                    return Err(SessionError::flow_control("WT_MAX_DATA without increase"));
                }
                self.max_data = max;
                self.wake_writers();
            }
            Capsule::MaxStreamData { id, max } => self.on_max_stream_data(id, max)?,
            Capsule::MaxStreams { direction, max } => {
                let own = &mut self.own[direction as usize];
                if max <= own.max {
                    return Err(SessionError::flow_control(
                        "WT_MAX_STREAMS without increase",
                    ));
                }
                own.max = max;
                if core::mem::take(&mut own.blocked) {
                    self.events
                        .push_back(SessionEvent::StreamsAvailable(direction));
                }
            }
            Capsule::StreamDataBlocked { id, .. } => {
                self.receiving(id)?;
            }
            // Credit does not depend on these (§4.4).
            Capsule::DataBlocked(_) | Capsule::StreamsBlocked { .. } => {}
            Capsule::CloseSession { code, reason } => {
                self.end(CloseReason::Remote { code, reason });
            }
            Capsule::DrainSession => {
                if !self.draining {
                    self.draining = true;
                    self.events.push_back(SessionEvent::Draining);
                }
            }
        }
        Ok(())
    }

    /// The stream `id`, or `None` if it is over. A capsule for a stream that
    /// the peer had not opened yet opens it, and all before it (§6.7).
    pub(super) fn find(&mut self, id: StreamId) -> Result<Option<&mut Stream>, SessionError> {
        let (direction, index) = (id.direction(), id.index());
        if id.initiator() == self.role {
            if index >= self.own[direction as usize].announced {
                return Err(SessionError::stream_state(
                    "capsule for a stream that was not opened",
                ));
            }
        } else {
            let theirs = &self.theirs[direction as usize];
            if index >= theirs.credit.max {
                return Err(SessionError::flow_control("too many streams"));
            }
            if index >= theirs.opened {
                self.open_theirs(direction, index);
            }
        }
        Ok(self.streams.get_mut(&id))
    }

    fn open_theirs(&mut self, direction: Direction, last: u64) {
        let first = self.theirs[direction as usize].opened;
        for index in first..=last {
            // Always there: the limit is at most `MAX_STREAMS`.
            if let Some(id) = StreamId::new(self.role.peer(), direction, index) {
                self.insert(id);
                self.theirs[direction as usize].accept.push_back(id);
            }
        }
        let theirs = &mut self.theirs[direction as usize];
        theirs.opened = last + 1;
        if theirs.accept.len() as u64 == last + 1 - first {
            self.events.push_back(SessionEvent::Opened(direction));
        }
    }

    /// Adds the new stream `id`.
    pub(super) fn insert(&mut self, id: StreamId) {
        let peer = self.role.peer();
        let credit = id.sends(peer).then(|| {
            Credit::data(
                stream_limit(&self.local, self.role, id),
                stream_limit(&self.config.windows, self.role, id),
            )
        });
        if credit.is_some() {
            self.credit_due.insert(id);
        }
        let max = id
            .sends(self.role)
            .then(|| stream_limit(&self.remote, peer, id));
        let stream = Stream {
            send: SendHalf::new(max),
            recv: RecvHalf::new(credit),
        };
        self.streams.insert(id, stream);
    }

    /// The stream `id`, on which the peer sends and is not done.
    fn receiving(&mut self, id: StreamId) -> Result<&mut Stream, SessionError> {
        if !id.sends(self.role.peer()) {
            return Err(SessionError::stream_state(
                "peer sends on a stream of the other end",
            ));
        }
        match self.find(id)? {
            Some(stream) if stream.recv.state == State::Open => Ok(stream),
            _ => Err(SessionError::stream_state(
                "capsule for a stream that ended",
            )),
        }
    }

    fn on_stream(&mut self, id: StreamId, length: u64, fin: bool) -> Result<(), SessionError> {
        let received = self.received;
        let max = self.credit.max;
        let recv = &mut self.receiving(id)?.recv;
        // Empty capsules only open or end a stream (§6.4). One that others
        // opened, by a higher ID, may still have such an opening one.
        if core::mem::replace(&mut recv.started, true) && length == 0 && !fin {
            return Err(SessionError::general("empty WT_STREAM without a purpose"));
        }
        // Within the limits, and so far from an overflow.
        if length > recv.credit.max.saturating_sub(recv.received) {
            return Err(SessionError::flow_control("too much data on a stream"));
        }
        if length > max.saturating_sub(received) {
            return Err(SessionError::flow_control("too much data in the session"));
        }
        recv.received += length;
        self.received += length;
        Ok(())
    }

    fn on_data(&mut self, id: StreamId, data: &[u8], fin: bool) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        let recv = &mut stream.recv;
        if recv.stopped {
            self.credit.consumed += data.len() as u64;
        } else {
            recv.data.extend(data);
        }
        if fin {
            recv.state = State::Finished;
            self.on_recv_end(id);
        } else if !data.is_empty() {
            self.notify_reader(id);
        }
    }

    /// The peer ended or reset its side of the stream.
    fn on_recv_end(&mut self, id: StreamId) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        self.credit_due.remove(&id);
        if stream.recv.stopped {
            stream.recv.state = State::Done;
            self.retire(id);
        } else {
            self.notify_reader(id);
        }
    }

    fn notify_reader(&mut self, id: StreamId) {
        if let Some(stream) = self.streams.get_mut(&id)
            && !stream.recv.stopped
            && !core::mem::replace(&mut stream.recv.notified, true)
        {
            self.events.push_back(SessionEvent::Readable(id));
        }
    }

    fn on_datagram(&mut self, payload: Vec<u8>) {
        let size = payload.len() + DATAGRAM_OVERHEAD;
        if size > self.config.datagram_buffer {
            return;
        }
        if self.datagrams.is_empty() {
            self.events.push_back(SessionEvent::Datagram);
        }
        self.datagrams_size += size;
        self.datagrams.push_back(payload);
        while self.datagrams_size > self.config.datagram_buffer {
            self.recv_datagram();
        }
    }

    /// The next stream of `direction` that the peer opened, in the order of
    /// their IDs, if there is one that was not accepted yet.
    pub fn accept(&mut self, direction: Direction) -> Option<StreamId> {
        self.theirs[direction as usize].accept.pop_front()
    }

    /// Reads data of a stream into `buf`: how many bytes, and 0 at the end
    /// of the stream, or if `buf` is empty.
    ///
    /// What arrived before a reset, or before the end of the session, comes
    /// before [`StreamError::Reset`] and [`StreamError::SessionClosed`].
    /// After the end or a reset was read, there is
    /// [`no such stream`](StreamError::NoStream) to read.
    pub fn read(&mut self, id: StreamId, buf: &mut [u8]) -> Result<usize, StreamError> {
        let Some(stream) = self.streams.get_mut(&id) else {
            return Err(StreamError::NoStream);
        };
        let recv = &mut stream.recv;
        if recv.stopped || recv.state == State::Done {
            return Err(StreamError::NoStream);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if recv.data.is_empty() {
            let result = match recv.state {
                State::Finished => Ok(0),
                State::Reset(code) => Err(StreamError::Reset(code)),
                _ if self.closed.is_some() => return Err(StreamError::SessionClosed),
                _ => {
                    recv.notified = false;
                    return Err(StreamError::Blocked);
                }
            };
            recv.state = State::Done;
            self.retire(id);
            return result;
        }
        let (front, _) = recv.data.as_slices();
        let n = front.len().min(buf.len());
        buf[..n].copy_from_slice(&front[..n]);
        recv.data.drain(..n);
        if recv.data.is_empty() {
            // An idle stream holds no memory for data.
            recv.data = VecDeque::new();
        }
        recv.credit.consumed += n as u64;
        self.credit.consumed += n as u64;
        if recv.state == State::Open {
            self.credit_due.insert(id);
        }
        Ok(n)
    }

    /// Gives up reading a stream, and tells the peer, with a code for its
    /// application, not to send more (§6.3). It does nothing if the end of
    /// the stream was read.
    pub fn stop(&mut self, id: StreamId, code: u32) {
        let closed = self.closed.is_some();
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        let recv = &mut stream.recv;
        if recv.stopped || recv.state == State::Done {
            return;
        }
        recv.stopped = true;
        self.credit.consumed += core::mem::take(&mut recv.data).len() as u64;
        self.credit_due.remove(&id);
        if recv.state != State::Open {
            recv.state = State::Done;
            self.retire(id);
        } else if !closed {
            self.announce(id);
            Capsule::StopSending { id, code }.encode(&mut self.out);
        }
    }

    /// Raises the limits of the peer that are due, unless it does not read
    /// what it got.
    pub(super) fn give_credit(&mut self) {
        if !self.has_room() {
            return;
        }
        if let Some(max) = self.credit.due() {
            Capsule::MaxData(max).encode(&mut self.out);
        }
        for direction in [Direction::Bidirectional, Direction::Unidirectional] {
            if let Some(max) = self.theirs[direction as usize].credit.due() {
                Capsule::MaxStreams { direction, max }.encode(&mut self.out);
            }
        }
        while self.has_room()
            && let Some(id) = self.credit_due.pop_first()
        {
            if let Some(stream) = self.streams.get_mut(&id)
                && let Some(max) = stream.recv.credit.due()
            {
                Capsule::MaxStreamData { id, max }.encode(&mut self.out);
            }
        }
    }
}
