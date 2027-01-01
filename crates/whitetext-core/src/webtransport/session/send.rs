//! What a session sends.

use super::super::{Capsule, Direction, SessionError, StreamId, encode_stream};
use super::{Session, SessionEvent, StreamError};

/// The most data in one `WT_STREAM` capsule, so that streams take turns.
const MAX_CHUNK: usize = 16 * 1024;

/// Where the side of a stream is that this end sends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Open,
    /// The peer stopped it with this code, the application does not know
    /// yet.
    Stopped(u32),
    /// There is none, or it ended or was reset.
    Done,
}

/// The side of a stream that this end sends on.
#[derive(Debug)]
pub(super) struct SendHalf {
    state: State,
    /// The peer sent `WT_STOP_SENDING`.
    pub(super) stop_received: bool,
    sent: u64,
    /// The peer's limit.
    max: u64,
    /// The limit for which `WT_STREAM_DATA_BLOCKED` was sent.
    blocked: Option<u64>,
    /// The application waits to write, and an event is due.
    waiting: bool,
    /// The stream is among [`Session::writers`].
    pub(super) queued: bool,
}

impl SendHalf {
    /// `None` for a stream on which this end does not send.
    pub(super) fn new(max: Option<u64>) -> Self {
        Self {
            state: match max {
                Some(_) => State::Open,
                None => State::Done,
            },
            stop_received: false,
            sent: 0,
            max: max.unwrap_or(0),
            blocked: None,
            waiting: false,
            queued: false,
        }
    }

    pub(super) fn is_done(&self) -> bool {
        self.state == State::Done
    }
}

impl Session {
    /// Opens a stream. It fails with [`StreamError::Blocked`] if the peer
    /// allows no more; [`SessionEvent::StreamsAvailable`] tells when it
    /// does.
    ///
    /// The peer learns of the stream at once, even without data.
    pub fn open(&mut self, direction: Direction) -> Result<StreamId, StreamError> {
        if self.closed.is_some() {
            return Err(StreamError::SessionClosed);
        }
        let room = self.has_room();
        let own = &mut self.own[direction as usize];
        let id = StreamId::new(self.role, direction, own.opened).filter(|_| own.opened < own.max);
        let Some(id) = id else {
            let max = own.max;
            if !core::mem::replace(&mut own.blocked, true) && room {
                Capsule::StreamsBlocked { direction, max }.encode(&mut self.out);
            }
            return Err(StreamError::Blocked);
        };
        own.opened += 1;
        self.insert(id);
        Ok(id)
    }

    /// Tells the peer of all streams that this end opened. An empty
    /// `WT_STREAM` capsule opens a stream and all before it (§6.7).
    pub(super) fn announce_streams(&mut self) {
        for direction in [Direction::Bidirectional, Direction::Unidirectional] {
            if let Some(last) = self.own[direction as usize].opened.checked_sub(1)
                && let Some(id) = StreamId::new(self.role, direction, last)
            {
                self.announce(id);
            }
        }
    }

    /// Makes sure that the peer knows the stream `id`.
    pub(super) fn announce(&mut self, id: StreamId) {
        if self.is_news(id) {
            encode_stream(id, &[], false, &mut self.out);
        }
    }

    /// Whether the peer does not know `id` yet, which it will now.
    fn is_news(&mut self, id: StreamId) -> bool {
        if id.initiator() != self.role {
            return false;
        }
        let own = &mut self.own[id.direction() as usize];
        let news = id.index() >= own.announced;
        if news {
            own.announced = id.index() + 1;
        }
        news
    }

    /// The side of a stream to send on.
    fn sending(&mut self, id: StreamId) -> Result<&mut SendHalf, StreamError> {
        if let Some(code) = self.stopped(id) {
            if let Some(stream) = self.streams.get_mut(&id) {
                stream.send.state = State::Done;
            }
            self.retire(id);
            return Err(StreamError::Stopped(code));
        }
        match self.streams.get_mut(&id).map(|stream| &mut stream.send) {
            None => Err(StreamError::NoStream),
            Some(send) if send.is_done() => Err(StreamError::NoStream),
            Some(_) if self.closed.is_some() => Err(StreamError::SessionClosed),
            Some(send) => Ok(send),
        }
    }

    /// Sends the start of `data` on a stream: how many bytes of it. If none
    /// can be sent now, for the limits of the peer or because it does not
    /// read, it fails with [`StreamError::Blocked`], and
    /// [`SessionEvent::Writable`] tells when to try again.
    pub fn write(&mut self, id: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        let room = self.has_room();
        let session_max = self.max_data;
        let session_left = session_max.saturating_sub(self.sent);
        let send = self.sending(id)?;
        if data.is_empty() {
            return Ok(0);
        }
        let left = send.max.saturating_sub(send.sent);
        let n = u64::min(left, session_left).min(data.len().min(MAX_CHUNK) as u64) as usize;
        if room && n > 0 {
            send.sent += n as u64;
            self.sent += n as u64;
            self.is_news(id);
            encode_stream(id, &data[..n], false, &mut self.out);
            return Ok(n);
        }
        send.waiting = true;
        if room && left == 0 {
            // `WT_MAX_STREAM_DATA` wakes it.
            let max = send.max;
            if send.blocked.replace(max) != Some(max) {
                self.announce(id);
                Capsule::StreamDataBlocked { id, max }.encode(&mut self.out);
            }
            return Err(StreamError::Blocked);
        }
        if !core::mem::replace(&mut send.queued, true) {
            self.writers.push_back(id);
        }
        if !room {
            self.output_blocked = true;
        } else if self.data_blocked.replace(session_max) != Some(session_max) {
            Capsule::DataBlocked(session_max).encode(&mut self.out);
        }
        Err(StreamError::Blocked)
    }

    /// Ends this end's side of a stream.
    pub fn finish(&mut self, id: StreamId) -> Result<(), StreamError> {
        self.sending(id)?.state = State::Done;
        self.is_news(id);
        encode_stream(id, &[], true, &mut self.out);
        self.retire(id);
        Ok(())
    }

    /// Gives up this end's side of a stream, with a code for the peer's
    /// application (§6.2). It does nothing if that side is over.
    pub fn reset(&mut self, id: StreamId, code: u32) {
        let Ok(send) = self.sending(id) else {
            return;
        };
        send.state = State::Done;
        let reliable_size = send.sent;
        self.announce(id);
        Capsule::ResetStream {
            id,
            code,
            reliable_size,
        }
        .encode(&mut self.out);
        self.retire(id);
    }

    /// The code with which the peer stopped a stream, until
    /// [`StreamError::Stopped`] reported it.
    pub fn stopped(&self, id: StreamId) -> Option<u32> {
        match self.streams.get(&id)?.send.state {
            State::Stopped(code) => Some(code),
            _ => None,
        }
    }

    /// Tells the streams that wait for room or the limit of the session.
    pub(super) fn wake_writers(&mut self) {
        while let Some(id) = self.writers.pop_front() {
            if let Some(stream) = self.streams.get_mut(&id) {
                stream.send.queued = false;
            }
            self.wake_writer(id);
        }
    }

    fn wake_writer(&mut self, id: StreamId) {
        if let Some(stream) = self.streams.get_mut(&id)
            && core::mem::take(&mut stream.send.waiting)
        {
            self.events.push_back(SessionEvent::Writable(id));
        }
    }

    /// The side of a stream that a capsule of the peer is for, `None` if the
    /// stream is over, which the peer may not have known.
    fn sending_of(&mut self, id: StreamId) -> Result<Option<&mut SendHalf>, SessionError> {
        if !id.sends(self.role) {
            return Err(SessionError::stream_state(
                "capsule for the sender of a stream",
            ));
        }
        Ok(self.find(id)?.map(|stream| &mut stream.send))
    }

    pub(super) fn on_stop_sending(&mut self, id: StreamId, code: u32) -> Result<(), SessionError> {
        const TWICE: SessionError = SessionError::stream_state("second WT_STOP_SENDING");
        let Some(send) = self.sending_of(id)? else {
            if !self.stopped.insert(id) {
                return Err(TWICE);
            }
            if self.stopped.len() > super::MAX_REMEMBERED {
                self.stopped.pop_first();
            }
            return Ok(());
        };
        if core::mem::replace(&mut send.stop_received, true) {
            return Err(TWICE);
        }
        if send.state == State::Open {
            send.state = State::Stopped(code);
            send.waiting = false;
            let reliable_size = send.sent;
            Capsule::ResetStream {
                id,
                code,
                reliable_size,
            }
            .encode(&mut self.out);
            self.events.push_back(SessionEvent::Writable(id));
        }
        Ok(())
    }

    pub(super) fn on_max_stream_data(
        &mut self,
        id: StreamId,
        max: u64,
    ) -> Result<(), SessionError> {
        let stopped = match self.sending_of(id)? {
            None => self.stopped.contains(&id),
            Some(send) if send.stop_received => true,
            Some(send) => {
                if max <= send.max {
                    return Err(SessionError::flow_control(
                        "WT_MAX_STREAM_DATA without increase",
                    ));
                }
                send.max = max;
                false
            }
        };
        if stopped {
            return Err(SessionError::stream_state(
                "WT_MAX_STREAM_DATA after WT_STOP_SENDING",
            ));
        }
        self.wake_writer(id);
        Ok(())
    }
}
