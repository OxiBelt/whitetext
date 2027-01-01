//! Two applications that act only on events.
//!
//! Each opens the streams that it wants, writes what it wants on each and
//! reads what comes, and after a try that found nothing it tries again only
//! once an event says so, as a runtime does. Everything has to end then:
//! credit or an event that got lost leaves a stream behind.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use whitetext_core::webtransport::{Direction, Role, Session, SessionEvent, StreamError, StreamId};

use super::{DIRECTIONS, config, limits};
use crate::input::Input;

/// Rounds after which two applications that still do something never end.
const MAX_ROUNDS: usize = 500_000;

/// What an application wants with the streams that it opens, and those that
/// answer.
#[derive(Clone, Copy)]
struct Plan {
    /// How much to write.
    len: usize,
    /// How much to read before it stops the stream.
    read: usize,
}

struct App {
    session: Session,
    /// The streams to open, and whether it is worth a try, by direction.
    wanted: [VecDeque<Plan>; 2],
    may_open: [bool; 2],
    may_accept: [bool; 2],
    /// What the peer's streams get.
    answer: Plan,
    writing: BTreeMap<StreamId, usize>,
    writable: BTreeSet<StreamId>,
    reading: BTreeMap<StreamId, usize>,
    readable: BTreeSet<StreamId>,
}

impl App {
    fn new(input: &mut Input<'_>, session: Session, longest: usize) -> Self {
        let mut plan = || Plan {
            len: usize::from(input.u16()) % longest,
            read: match input.byte() {
                0..=191 => usize::MAX,
                part => usize::from(part - 191) * longest / 64,
            },
        };
        let answer = plan();
        let wanted = [0, 1].map(|_| (0..8).map(|_| plan()).collect());
        Self {
            session,
            wanted,
            may_open: [true; 2],
            may_accept: [true; 2],
            answer,
            writing: BTreeMap::new(),
            writable: BTreeSet::new(),
            reading: BTreeMap::new(),
            readable: BTreeSet::new(),
        }
    }

    fn start(&mut self, id: StreamId, plan: Plan) {
        let role = self.session.role();
        if id.sends(role) {
            self.writing.insert(id, plan.len);
            self.writable.insert(id);
        }
        if id.sends(role.peer()) {
            self.reading.insert(id, plan.read);
            self.readable.insert(id);
        }
    }

    /// Does all that an event allows; whether there was anything.
    fn act(&mut self) -> bool {
        let mut acted = false;
        while let Some(event) = self.session.poll_event() {
            match event {
                SessionEvent::Opened(direction) => self.may_accept[direction as usize] = true,
                SessionEvent::StreamsAvailable(direction) => {
                    self.may_open[direction as usize] = true;
                }
                SessionEvent::Readable(id) => drop(self.readable.insert(id)),
                SessionEvent::Writable(id) => drop(self.writable.insert(id)),
                other => panic!("{other:?}"),
            }
        }
        for direction in DIRECTIONS {
            if core::mem::take(&mut self.may_accept[direction as usize]) {
                while let Some(id) = self.session.accept(direction) {
                    self.start(id, self.answer);
                    acted = true;
                }
            }
            acted |= self.open(direction);
        }
        while let Some(id) = self.writable.pop_first() {
            acted |= self.write(id);
        }
        while let Some(id) = self.readable.pop_first() {
            acted |= self.read(id);
        }
        acted
    }

    fn open(&mut self, direction: Direction) -> bool {
        let mut opened = false;
        while self.may_open[direction as usize] {
            let Some(&plan) = self.wanted[direction as usize].front() else {
                break;
            };
            match self.session.open(direction) {
                Ok(id) => {
                    self.wanted[direction as usize].pop_front();
                    self.start(id, plan);
                    opened = true;
                }
                Err(error) => {
                    assert_eq!(error, StreamError::Blocked);
                    self.may_open[direction as usize] = false;
                }
            }
        }
        opened
    }

    fn write(&mut self, id: StreamId) -> bool {
        let mut wrote = false;
        while let Some(left) = self.writing.get_mut(&id) {
            let result = if *left == 0 {
                self.session.finish(id).map(|()| 0)
            } else {
                self.session.write(id, &vec![1; *left])
            };
            match result {
                Ok(0) | Err(StreamError::Stopped(_)) => drop(self.writing.remove(&id)),
                Ok(n) => *left -= n,
                Err(error) => {
                    assert_eq!(error, StreamError::Blocked);
                    break;
                }
            }
            wrote = true;
        }
        wrote
    }

    fn read(&mut self, id: StreamId) -> bool {
        let mut read = false;
        while let Some(left) = self.reading.get_mut(&id) {
            if *left == 0 {
                self.session.stop(id, 1);
                self.reading.remove(&id);
                return true;
            }
            let mut buf = [0; 700];
            let len = buf.len().min(*left);
            match self.session.read(id, &mut buf[..len]) {
                Ok(0) => drop(self.reading.remove(&id)),
                Ok(n) => *left -= n,
                Err(error) => {
                    assert_eq!(error, StreamError::Blocked);
                    break;
                }
            }
            read = true;
        }
        read
    }

    /// Everything that this application wanted has happened.
    fn check(&self) {
        assert!(
            self.wanted.iter().all(VecDeque::is_empty),
            "streams not opened"
        );
        assert!(self.writing.is_empty(), "{:?}", self.writing.keys());
        assert!(self.reading.is_empty(), "{:?}", self.reading.keys());
    }
}

/// The mode of the target in which both ends act on events.
pub(super) fn events(input: &mut Input<'_>) {
    let mut configs = [config(input), config(input)];
    for config in &mut configs {
        // Every stream can be opened in the end.
        config.windows.max_streams_uni += 1;
        config.windows.max_streams_bidi += 1;
    }
    let given = configs.each_ref().map(|c| limits(input, c.windows));
    // Not more than some hundred round trips.
    let least = configs.iter().map(|c| {
        let w = c.windows;
        w.max_data
            .min(w.max_stream_data_uni)
            .min(w.max_stream_data_bidi_local)
            .min(w.max_stream_data_bidi_remote)
    });
    let longest = usize::try_from(least.min().unwrap() * 50)
        .unwrap()
        .clamp(20, 60_000);
    // How much the transport takes at a time, enough for an end in time.
    let pieces = [input.u16(), input.u16()].map(|n| usize::from(n) + 1 + longest / 200);
    let mut app = |i: usize, role| {
        let session = Session::new(role, configs[i].clone(), given[i], given[1 - i]);
        App::new(input, session, longest)
    };
    let mut apps = [app(0, Role::Client), app(1, Role::Server)];
    for _ in 0..MAX_ROUNDS {
        let mut progress = false;
        for (from, piece) in pieces.into_iter().enumerate() {
            progress |= apps[from].act();
            let output = apps[from].session.output();
            let bytes = output[..output.len().min(piece)].to_vec();
            apps[from].session.consume(bytes.len());
            apps[1 - from].session.recv(&bytes).unwrap();
            progress |= !bytes.is_empty();
        }
        if !progress {
            apps.iter().for_each(App::check);
            return;
        }
    }
    panic!("no end");
}
