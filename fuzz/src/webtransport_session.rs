//! `webtransport_session`: the state of a WebTransport session
//! (draft-ietf-webtrans-http2-16).
//!
//! The input is a program. In one mode ([`events`]), two applications act
//! only when an event tells them to, and all that they want has to happen.
//! In another, two [`Session`]s talk to each other
//! while their applications open, write, end, reset, stop and read streams
//! and send datagrams, and the transport carries any number of bytes at a
//! time. Neither may find an error in what the other sends, data arrives as
//! it was written, in order, and all of it in the end, with the end, reset
//! or stop that the other side gave. In the last mode, one session takes
//! bytes and capsules of the input: after an error it stays closed with it,
//! and neither its output nor what it lets the peer buffer grows beyond its
//! limits.

use std::collections::{BTreeMap, VecDeque};

use whitetext_core::webtransport::{
    Capsule, CloseReason, Config, DatagramError, Direction, Limits, Role, Session, StreamError,
    StreamId, encode_datagram, encode_stream,
};

use crate::input::Input;

mod events;

/// How many operations a program has at most.
const OPS: usize = 512;
/// The most output that waits: 64 KiB before writers are refused, the last
/// write and datagram, and the capsules that answer a peer.
const MAX_OUTPUT: usize = 256 * 1024;

const DIRECTIONS: [Direction; 2] = [Direction::Bidirectional, Direction::Unidirectional];

/// The `webtransport_session` fuzz target.
pub fn webtransport_session(data: &[u8]) {
    let mut input = Input::new(data);
    match input.choose(3) {
        0 => pair(&mut input),
        1 => hostile(&mut input),
        _ => events::events(&mut input),
    }
}

/// Small windows, so that limits matter.
fn config(input: &mut Input<'_>) -> Config {
    let mut config = Config::default();
    let data = |input: &mut Input<'_>| *input.pick(&[1, 7, 100, 5000, 200_000]);
    config.windows = Limits {
        max_data: data(input),
        max_stream_data_uni: data(input),
        max_stream_data_bidi_local: data(input),
        max_stream_data_bidi_remote: data(input),
        max_streams_uni: u64::from(input.byte() % 6),
        max_streams_bidi: u64::from(input.byte() % 6),
    };
    config.max_datagram_size = usize::from(input.byte());
    config.datagram_buffer = usize::from(input.u16()) / 16;
    config
}

/// Limits of settings that the other end got: none, the windows, or more.
fn limits(input: &mut Input<'_>, windows: Limits) -> Limits {
    match input.choose(3) {
        0 => Limits::default(),
        1 => windows,
        _ => Limits {
            max_data: windows.max_data + 90,
            max_stream_data_uni: windows.max_stream_data_uni + 80,
            max_stream_data_bidi_local: windows.max_stream_data_bidi_local + 70,
            max_stream_data_bidi_remote: windows.max_stream_data_bidi_remote + 60,
            max_streams_uni: windows.max_streams_uni + 1,
            max_streams_bidi: windows.max_streams_bidi + 2,
        },
    }
}

/// How one side of a stream ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Finished,
    Reset(u32),
}

/// What is known of one direction of a stream.
#[derive(Debug, Default)]
struct Flow {
    /// Written and not read.
    data: VecDeque<u8>,
    end: Option<End>,
    /// With which code the reader stopped it.
    stopped: Option<u32>,
    /// The reader read the end, or stopped.
    read: bool,
}

struct Side {
    session: Session,
    /// The streams that the application has.
    streams: Vec<StreamId>,
    /// The directions of streams that this side sends on.
    flows: BTreeMap<StreamId, Flow>,
    datagrams: VecDeque<Vec<u8>>,
    config: Config,
    /// The limits that the peer got at first.
    given: Limits,
}

impl Side {
    fn stream(&self, input: &mut Input<'_>) -> Option<StreamId> {
        (!self.streams.is_empty()).then(|| *input.pick(&self.streams))
    }
}

fn pair(input: &mut Input<'_>) {
    let configs = [config(input), config(input)];
    let given = configs.each_ref().map(|c| limits(input, c.windows));
    let side = |i: usize, role| Side {
        session: Session::new(role, configs[i].clone(), given[i], given[1 - i]),
        streams: Vec::new(),
        flows: BTreeMap::new(),
        datagrams: VecDeque::new(),
        config: configs[i].clone(),
        given: given[i],
    };
    let mut sides = [side(0, Role::Client), side(1, Role::Server)];
    for _ in 0..OPS {
        if input.is_empty() {
            break;
        }
        let op = input.byte();
        let [a, b] = &mut sides;
        let (one, other) = if op & 1 == 0 { (a, b) } else { (b, a) };
        match op / 2 % 10 {
            0 => {
                if let Ok(id) = one.session.open(*input.pick(&DIRECTIONS)) {
                    assert_eq!(id.initiator(), one.session.role());
                    one.streams.push(id);
                }
            }
            1 => accept(one),
            2 | 3 => write(input, one, other),
            4 => finish(input, one, other),
            5 => {
                if let Some(id) = one.stream(input) {
                    let n = 1 + usize::from(input.u16());
                    read(one, other, id, n);
                }
            }
            6 => {
                let Some(id) = one.stream(input) else {
                    continue;
                };
                let code = input.byte().into();
                one.session.stop(id, code);
                let flow = other.flows.entry(id).or_default();
                if id.sends(one.session.role().peer()) && !flow.read {
                    flow.read = true;
                    flow.stopped = Some(code);
                }
            }
            7 => {
                let payload = input.short_field();
                match one.session.send_datagram(payload) {
                    Ok(()) => one.datagrams.push_back(payload.to_vec()),
                    Err(error) => assert_eq!(error, DatagramError::Blocked),
                }
            }
            8 => drop(transfer(one, other, usize::from(input.u16()))),
            _ => {
                if let Some(datagram) = one.session.recv_datagram() {
                    assert!(datagram.len() <= one.config.max_datagram_size);
                    // Some may have been dropped before it.
                    let sent = other.datagrams.iter().position(|d| *d == datagram);
                    other.datagrams.drain(..=sent.unwrap());
                }
            }
        }
        while one.session.poll_event().is_some() {}
    }
    settle(&mut sides);
}

fn accept(side: &mut Side) {
    for direction in DIRECTIONS {
        if let Some(id) = side.session.accept(direction) {
            assert_eq!(
                (id.initiator(), id.direction()),
                (side.session.role().peer(), direction)
            );
            // In the order of their IDs.
            let same =
                |s: &&StreamId| s.initiator() == id.initiator() && s.direction() == direction;
            let before = side.streams.iter().filter(same).count() as u64;
            assert_eq!(id.index(), before);
            side.streams.push(id);
        }
    }
}

fn write(input: &mut Input<'_>, one: &mut Side, other: &Side) {
    let Some(id) = one.stream(input) else { return };
    let len = usize::from(input.u16());
    let first = input.byte();
    let data: Vec<u8> = (0..len).map(|i| first.wrapping_add(i as u8)).collect();
    let result = one.session.write(id, &data);
    let flow = one.flows.entry(id).or_default();
    match result {
        Ok(n) => {
            assert!(n <= len && (n > 0 || len == 0));
            assert!(id.sends(one.session.role()) && flow.end.is_none());
            flow.data.extend(&data[..n]);
            assert!(flow.stopped.is_some() || flow.data.len() as u64 <= window(other, id));
        }
        Err(StreamError::Blocked) => {}
        Err(error) => refused(flow, id.sends(one.session.role()), error),
    }
}

/// How much the application of `side` lets the peer send on `id`.
fn window(side: &Side, id: StreamId) -> u64 {
    let windows = side.config.windows.max(side.given);
    if id.direction() == Direction::Unidirectional {
        windows.max_stream_data_uni
    } else if id.initiator() == side.session.role() {
        windows.max_stream_data_bidi_local
    } else {
        windows.max_stream_data_bidi_remote
    }
}

/// Checks why nothing can be sent on a stream.
fn refused(flow: &mut Flow, sends: bool, error: StreamError) {
    match error {
        StreamError::Stopped(code) => {
            assert_eq!(flow.stopped, Some(code));
            assert_eq!(flow.end, None);
            flow.end = Some(End::Reset(code));
        }
        StreamError::NoStream => assert!(!sends || flow.end.is_some()),
        other => panic!("{other:?}"),
    }
}

fn finish(input: &mut Input<'_>, one: &mut Side, _: &Side) {
    let Some(id) = one.stream(input) else { return };
    let sends = id.sends(one.session.role());
    let flow = one.flows.entry(id).or_default();
    if input.bool() {
        let code = input.byte().into();
        let stopped = one.session.stopped(id);
        one.session.reset(id, code);
        if sends && flow.end.is_none() {
            flow.end = Some(End::Reset(stopped.unwrap_or(code)));
        }
    } else {
        match one.session.finish(id) {
            Ok(()) => {
                assert!(sends && flow.end.is_none());
                flow.end = Some(End::Finished);
            }
            Err(error) => refused(flow, sends, error),
        }
    }
}

/// Reads up to `n` bytes that `other` sent on `id`; whether any came.
fn read(one: &mut Side, other: &mut Side, id: StreamId, n: usize) -> bool {
    let mut buf = vec![0; n];
    let result = one.session.read(id, &mut buf);
    if !id.sends(other.session.role()) {
        assert_eq!(result, Err(StreamError::NoStream));
        return false;
    }
    let flow = other.flows.entry(id).or_default();
    match result {
        Ok(0) => {
            assert!(!flow.read && flow.data.is_empty());
            assert_eq!(flow.end, Some(End::Finished));
            flow.read = true;
        }
        Ok(n) => {
            let expected: Vec<u8> = flow.data.drain(..n).collect();
            assert_eq!(buf[..n], expected);
        }
        Err(StreamError::Reset(code)) => {
            assert!(!flow.read && flow.data.is_empty());
            assert_eq!(flow.end, Some(End::Reset(code)));
            flow.read = true;
        }
        Err(StreamError::Blocked) => assert!(!flow.read),
        Err(StreamError::NoStream) => assert!(flow.read),
        Err(error) => panic!("{error:?}"),
    }
    matches!(result, Ok(1..))
}

/// Carries up to `n` bytes of what `from` sends; whether there were any.
fn transfer(from: &mut Side, to: &mut Side, n: usize) -> bool {
    let output = from.session.output();
    assert!(output.len() <= MAX_OUTPUT);
    let bytes = output[..output.len().min(n)].to_vec();
    from.session.consume(bytes.len());
    to.session.recv(&bytes).unwrap();
    !bytes.is_empty()
}

/// Lets everything arrive and be read, and ends the session.
fn settle([a, b]: &mut [Side; 2]) {
    loop {
        let mut progress = false;
        for back in [false, true] {
            let (one, other) = if back {
                (&mut *b, &mut *a)
            } else {
                (&mut *a, &mut *b)
            };
            progress |= transfer(one, other, usize::MAX);
            let before = other.streams.len();
            accept(other);
            progress |= other.streams.len() > before;
            for id in other.streams.clone() {
                progress |= read(other, one, id, 1 << 16);
            }
        }
        if !progress {
            break;
        }
    }
    for back in [false, true] {
        let (one, other) = if back {
            (&mut *b, &mut *a)
        } else {
            (&mut *a, &mut *b)
        };
        assert_eq!(one.streams.len(), other.streams.len());
        for (id, flow) in &one.flows {
            if id.sends(one.session.role()) && flow.stopped.is_none() {
                assert!(flow.data.is_empty(), "{id:?}");
                assert_eq!(flow.read, flow.end.is_some(), "{id:?}");
            }
        }
    }
    a.session.close(7, "over");
    transfer(a, b, usize::MAX);
    let reason = "over".to_owned();
    let expected = CloseReason::Remote { code: 7, reason };
    assert_eq!(b.session.close_reason(), Some(&expected));
}

/// One end against a peer that sends anything.
fn hostile(input: &mut Input<'_>) {
    let role = *input.pick(&[Role::Client, Role::Server]);
    let config = config(input);
    let local = limits(input, config.windows);
    let remote = limits(input, config.windows);
    let mut session = Session::new(role, config.clone(), local, remote);
    let mut streams = Vec::new();
    for _ in 0..OPS {
        if input.is_empty() {
            break;
        }
        let received = match input.choose(12) {
            0 => session.recv(input.field()),
            1..=4 => {
                let capsule = capsule(input);
                let split = usize::from(input.byte()).min(capsule.len());
                let first = session.recv(&capsule[..split]);
                first.and_then(|()| session.recv(&capsule[split..]))
            }
            5 => {
                for direction in DIRECTIONS {
                    while let Some(id) = session.accept(direction) {
                        assert_eq!(id.initiator(), role.peer());
                        streams.push(id);
                    }
                }
                Ok(())
            }
            6 => {
                streams.extend(session.open(*input.pick(&DIRECTIONS)));
                Ok(())
            }
            op @ 7..=9 => {
                if !streams.is_empty() {
                    let id = *input.pick(&streams);
                    let code = input.byte().into();
                    let mut buf = vec![0; 1 + usize::from(input.u16())];
                    match op {
                        7 => drop(session.write(id, &buf)),
                        8 => drop(session.read(id, &mut buf)),
                        _ if code == 0 => drop(session.finish(id)),
                        _ if code & 1 == 0 => session.reset(id, code),
                        _ => session.stop(id, code),
                    }
                }
                Ok(())
            }
            10 => {
                let n = usize::from(input.u16());
                session.consume(n);
                Ok(())
            }
            _ => {
                let datagram = session.recv_datagram().unwrap_or_default();
                assert!(datagram.len() <= config.max_datagram_size);
                Ok(())
            }
        };
        assert!(session.output().len() <= MAX_OUTPUT);
        while session.poll_event().is_some() {}
        if let Err(error) = received {
            let reason = CloseReason::Error(error);
            assert_eq!(session.close_reason(), Some(&reason));
            assert_eq!(session.recv(b"more"), Err(error));
            assert_eq!(session.output(), b"");
            break;
        }
    }
    // Nobody can make it hold more unread data than its window.
    let mut held = 0;
    for direction in DIRECTIONS {
        while let Some(id) = session.accept(direction) {
            streams.push(id);
        }
    }
    let mut buf = vec![0; 1 << 16];
    for id in streams {
        while let Ok(n @ 1..) = session.read(id, &mut buf) {
            held += n as u64;
        }
    }
    let window = config.windows.max_data.max(local.max_data);
    assert!(held <= window, "{held} bytes in a window of {window}");
    let _ = session.recv_end();
    assert!(session.close_reason().is_some());
}

/// A capsule for one of the first streams, with numbers near the limits.
fn capsule(input: &mut Input<'_>) -> Vec<u8> {
    let id = StreamId::from_u64(u64::from(input.byte() % 32)).unwrap();
    let direction = *input.pick(&DIRECTIONS);
    let code = input.byte().into();
    let max = u64::from(input.u16()) << (input.byte() % 5);
    let mut out = Vec::new();
    let capsule = match input.choose(12) {
        0..=2 => {
            let data = input.short_field();
            encode_stream(id, data, input.bool(), &mut out);
            return out;
        }
        3 => {
            encode_datagram(input.short_field(), &mut out);
            return out;
        }
        4 => Capsule::ResetStream {
            id,
            code,
            reliable_size: max,
        },
        5 => Capsule::StopSending { id, code },
        6 => Capsule::MaxData(max),
        7 => Capsule::MaxStreamData { id, max },
        8 => Capsule::MaxStreams { direction, max },
        9 => Capsule::StreamDataBlocked { id, max },
        10 => Capsule::StreamsBlocked { direction, max },
        _ if code == 1 => Capsule::CloseSession {
            code,
            reason: String::new(),
        },
        _ => Capsule::DrainSession,
    };
    capsule.encode(&mut out);
    out
}
