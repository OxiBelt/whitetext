use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use super::super::{
    Capsule, Direction, Limits, MAX_STREAMS, Role, SessionErrorKind, StreamId, encode_stream,
};
use super::*;

const BIDI: Direction = Direction::Bidirectional;
const UNI: Direction = Direction::Unidirectional;

fn limits(data: u64, stream: u64, streams: u64) -> Limits {
    Limits {
        max_data: data,
        max_stream_data_uni: stream,
        max_stream_data_bidi_local: stream,
        max_stream_data_bidi_remote: stream,
        max_streams_uni: streams,
        max_streams_bidi: streams,
    }
}

/// Both ends of a session whose windows and first limits are `limits`.
fn pair(limits: Limits) -> (Session, Session) {
    let config = Config {
        windows: limits,
        ..Config::default()
    };
    let new = |role| Session::new(role, config.clone(), limits, limits);
    (new(Role::Client), new(Role::Server))
}

/// Carries all output from `from` to `to`.
fn send(from: &mut Session, to: &mut Session) {
    let bytes = from.output().to_vec();
    from.consume(bytes.len());
    to.recv(&bytes).unwrap();
}

/// Carries output both ways until there is none.
fn exchange(a: &mut Session, b: &mut Session) {
    while !a.output().is_empty() || !b.output().is_empty() {
        send(a, b);
        send(b, a);
    }
}

fn events(session: &mut Session) -> Vec<SessionEvent> {
    core::iter::from_fn(|| session.poll_event()).collect()
}

/// Everything that can be read now, and what stopped it.
fn read_all(session: &mut Session, id: StreamId) -> (Vec<u8>, Result<usize, StreamError>) {
    let mut all = Vec::new();
    let mut buf = [0; 7];
    loop {
        match session.read(id, &mut buf) {
            Ok(n) if n > 0 => all.extend_from_slice(&buf[..n]),
            end => return (all, end),
        }
    }
}

fn write_all(session: &mut Session, id: StreamId, mut data: &[u8]) {
    while !data.is_empty() {
        let n = session.write(id, data).unwrap();
        data = &data[n..];
    }
}

fn wire(capsules: &[Capsule]) -> Vec<u8> {
    let mut out = Vec::new();
    for capsule in capsules {
        capsule.encode(&mut out);
    }
    out
}

fn stream(id: u64, data: &[u8], fin: bool) -> Vec<u8> {
    let mut out = Vec::new();
    encode_stream(sid(id), data, fin, &mut out);
    out
}

fn sid(id: u64) -> StreamId {
    StreamId::from_u64(id).unwrap()
}

/// A server that gave the limits 100, 10 for a stream and 2 streams, and
/// got the same. Its windows never grow the limits.
fn server() -> Session {
    let config = Config {
        windows: Limits::default(),
        ..Config::default()
    };
    Session::new(Role::Server, config, limits(100, 10, 2), limits(100, 10, 2))
}

/// The error of `parts` sent to `session`.
fn fails(mut session: Session, parts: &[&[u8]]) -> SessionErrorKind {
    let (last, first) = parts.split_last().unwrap();
    for part in first {
        session.recv(part).unwrap();
    }
    let error = session.recv(last).unwrap_err();
    assert_eq!(session.close_reason(), Some(&CloseReason::Error(error)));
    assert_eq!(events(&mut session).last(), Some(&SessionEvent::Closed));
    // It stays failed, and has nothing to send.
    assert_eq!(session.recv(b""), Err(error));
    assert_eq!(session.recv_end(), Err(error));
    assert!(session.output().is_empty());
    assert_eq!(session.open(BIDI), Err(StreamError::SessionClosed));
    error.kind()
}

#[test]
fn both_ends_open_streams_of_both_kinds() {
    let (mut client, mut server) = pair(Config::default().windows);
    for (a, b) in [(true, BIDI), (false, BIDI), (true, UNI), (false, UNI)] {
        let (from, to) = match a {
            true => (&mut client, &mut server),
            false => (&mut server, &mut client),
        };
        let id = from.open(b).unwrap();
        write_all(from, id, b"hello");
        from.finish(id).unwrap();
        exchange(from, to);
        assert_eq!(
            events(to),
            [SessionEvent::Opened(b), SessionEvent::Readable(id)]
        );
        assert_eq!(to.accept(b), Some(id));
        assert_eq!(to.accept(b), None);
        assert_eq!(read_all(to, id), (b"hello".to_vec(), Ok(0)));
        assert_eq!(to.read(id, &mut [0]), Err(StreamError::NoStream));
        assert_eq!(from.write(id, b"x"), Err(StreamError::NoStream));
        if b == UNI {
            assert_eq!(to.write(id, b"x"), Err(StreamError::NoStream));
            assert_eq!(from.read(id, &mut [0]), Err(StreamError::NoStream));
            continue;
        }
        write_all(to, id, b"answer");
        to.finish(id).unwrap();
        exchange(from, to);
        assert_eq!(events(from), [SessionEvent::Readable(id)]);
        assert_eq!(read_all(from, id), (b"answer".to_vec(), Ok(0)));
    }
    assert!(client.streams.is_empty() && server.streams.is_empty());
}

#[test]
fn capsules_raise_limits_that_settings_did_not_give() {
    let new = |role| {
        Session::new(
            role,
            Config::default(),
            Limits::default(),
            Limits::default(),
        )
    };
    let (mut client, mut server) = (new(Role::Client), new(Role::Server));
    assert_eq!(client.open(BIDI), Err(StreamError::Blocked));
    exchange(&mut client, &mut server);
    assert_eq!(
        events(&mut client),
        [SessionEvent::StreamsAvailable(BIDI)],
        "not for a direction that nobody asked for"
    );
    let id = client.open(BIDI).unwrap();
    assert_eq!(client.write(id, b"data"), Err(StreamError::Blocked));
    exchange(&mut client, &mut server);
    assert_eq!(events(&mut client), [SessionEvent::Writable(id)]);
    assert_eq!(client.write(id, b"data"), Ok(4));
    // The answer does not wait: the client raised that limit too.
    assert_eq!(server.write(id, b"answer"), Ok(6));
    exchange(&mut client, &mut server);
    assert_eq!(read_all(&mut client, id).0, b"answer");
}

#[test]
fn much_data_flows_through_small_windows() {
    let (mut client, mut server) = pair(limits(1000, 300, 5));
    let ids: Vec<_> = (0..5).map(|_| client.open(UNI).unwrap()).collect();
    let data: Vec<u8> = (0..20_000u32).map(|n| n as u8).collect();
    let mut sent = [0; 5];
    let mut got = vec![Vec::new(); 5];
    let mut rounds = 0;
    while got.iter().any(|got| got.len() < data.len()) {
        rounds += 1;
        assert!(rounds < 1000, "stuck at {sent:?}");
        for (i, &id) in ids.iter().enumerate() {
            while sent[i] < data.len() {
                match client.write(id, &data[sent[i]..]) {
                    Ok(n) => sent[i] += n,
                    Err(error) => {
                        assert_eq!(error, StreamError::Blocked);
                        break;
                    }
                }
            }
        }
        exchange(&mut client, &mut server);
        let buffered: usize = server.streams.values().map(|s| s.recv.buffered()).sum();
        assert!(buffered <= 1000);
        for (i, &id) in ids.iter().enumerate() {
            got[i].extend(read_all(&mut server, id).0);
        }
        exchange(&mut client, &mut server);
    }
    assert!(got.iter().all(|got| *got == data));
}

#[test]
fn every_blocked_writer_is_told() {
    let (mut client, mut server) = pair(limits(100, 60, 5));
    let (a, b) = (client.open(UNI).unwrap(), client.open(UNI).unwrap());
    // `a` runs into the limit of the stream, `b` into that of the session.
    assert_eq!(client.write(a, &[1; 80]), Ok(60));
    assert_eq!(client.write(a, &[1; 20]), Err(StreamError::Blocked));
    assert_eq!(client.write(b, &[2; 80]), Ok(40));
    assert_eq!(client.write(b, &[2; 40]), Err(StreamError::Blocked));
    assert_eq!(client.write(b, &[2; 40]), Err(StreamError::Blocked));
    exchange(&mut client, &mut server);
    assert_eq!(events(&mut client), []);
    assert_eq!(read_all(&mut server, a).0.len(), 60);
    exchange(&mut client, &mut server);
    let mut told = events(&mut client);
    told.sort_by_key(|event| match event {
        SessionEvent::Writable(id) => id.as_u64(),
        _ => panic!("{event:?}"),
    });
    assert_eq!(told, [SessionEvent::Writable(a), SessionEvent::Writable(b)]);
    // First blocked by its stream, then by the session.
    assert_eq!(client.write(a, &[1; 60]), Ok(60));
    assert_eq!(client.write(a, &[1; 1]), Err(StreamError::Blocked));
    exchange(&mut client, &mut server);
    for id in [a, b] {
        assert_eq!(read_all(&mut server, id).1, Err(StreamError::Blocked));
    }
    exchange(&mut client, &mut server);
    assert_eq!(events(&mut client), [SessionEvent::Writable(a)]);
}

#[test]
fn output_is_bounded_while_the_peer_does_not_read() {
    let (mut client, mut server) = pair(limits(1 << 30, 1 << 30, 10));
    let id = client.open(UNI).unwrap();
    let mut written = 0;
    while let Ok(n) = client.write(id, &[0; 100_000]) {
        written += n;
    }
    assert!((HIGH_WATER..2 * HIGH_WATER).contains(&written));
    assert_eq!(client.send_datagram(b"x"), Err(DatagramError::Blocked));
    assert!(client.output().len() < 2 * HIGH_WATER);
    client.consume(1000);
    assert_eq!(events(&mut client), []);
    exchange(&mut client, &mut server);
    assert_eq!(
        events(&mut client),
        [SessionEvent::Writable(id), SessionEvent::DatagramWritable]
    );
    client.send_datagram(b"x").unwrap();
    client.write(id, b"x").unwrap();
}

#[test]
fn credit_waits_while_the_peer_does_not_read() {
    let mut server = Session::new(
        Role::Server,
        Config::default(),
        Limits::default(),
        limits(1 << 30, 1 << 30, 10),
    );
    let id = server.open(UNI).unwrap();
    while server.write(id, &[0; 100_000]).is_ok() {}
    let full = server.output().len();
    assert_eq!(server.output().len(), full);
    server.consume(full);
    assert!(!server.output().is_empty());
}

#[test]
fn resets_come_after_the_data_and_stops_reset() {
    let (mut client, mut server) = pair(Config::default().windows);
    let id = client.open(BIDI).unwrap();
    write_all(&mut client, id, b"partial");
    client.reset(id, 5);
    client.reset(id, 6);
    client.stop(id, 7);
    client.stop(id, 8);
    exchange(&mut client, &mut server);
    assert_eq!(
        read_all(&mut server, id),
        (b"partial".to_vec(), Err(StreamError::Reset(5)))
    );
    assert_eq!(server.stopped(id), Some(7));
    assert_eq!(server.write(id, b"x"), Err(StreamError::Stopped(7)));
    assert_eq!(server.write(id, b"x"), Err(StreamError::NoStream));
    assert!(client.streams.is_empty() && server.streams.is_empty());
    // A stop of a stream that the peer does not know yet opens it.
    let id = server.open(BIDI).unwrap();
    server.stop(id, 1);
    exchange(&mut client, &mut server);
    assert_eq!(client.stopped(id), Some(1));
    client.reset(id, 0);
    assert_eq!(client.streams.len(), 1);
    server.reset(id, 0);
    exchange(&mut client, &mut server);
    assert_eq!(read_all(&mut client, id).1, Err(StreamError::Reset(0)));
    assert!(client.streams.is_empty() && server.streams.is_empty());
}

#[test]
fn data_of_stopped_streams_is_dropped_and_credited() {
    let (mut client, mut server) = pair(limits(100, 100, 1));
    for _ in 0..50 {
        let id = client.open(UNI).unwrap();
        assert_eq!(client.write(id, &[0; 90]), Ok(90));
        send(&mut client, &mut server);
        assert_eq!(server.accept(UNI), Some(id));
        server.stop(id, 3);
        // On its way when the stop arrives.
        assert_eq!(client.write(id, &[0; 90]), Ok(10));
        exchange(&mut client, &mut server);
        assert_eq!(client.write(id, b"x"), Err(StreamError::Stopped(3)));
        exchange(&mut client, &mut server);
        assert_eq!(server.read(id, &mut [0]), Err(StreamError::NoStream));
        assert!(client.streams.is_empty() && server.streams.is_empty());
    }
}

#[test]
fn stopping_races_with_the_end() {
    let (mut client, mut server) = pair(Config::default().windows);
    let id = client.open(UNI).unwrap();
    client.finish(id).unwrap();
    let end = client.output().to_vec();
    client.consume(end.len());
    // The server's stop of a stream that the client forgot is no error, but
    // a second one is.
    assert!(client.streams.is_empty());
    let stop = wire(&[Capsule::StopSending { id, code: 0 }]);
    client.recv(&stop).unwrap();
    server.recv(&end).unwrap();
    server.stop(id, 0);
    // Only room for another stream.
    let max = Config::default().windows.max_streams_uni + 1;
    let room = Capsule::MaxStreams {
        direction: UNI,
        max,
    };
    assert_eq!(server.output(), wire(&[room]));
    let credit = Capsule::MaxStreamData { id, max: 1 << 40 };
    assert_eq!(fails(client, &[&stop]), SessionErrorKind::StreamState);

    let (mut client, _) = pair(Config::default().windows);
    let id = client.open(UNI).unwrap();
    client.finish(id).unwrap();
    client.output();
    let credit = wire(&[credit]);
    assert_eq!(
        fails(client, &[&credit, &stop, &credit]),
        SessionErrorKind::StreamState
    );
    // The same while the stream lives.
    let mut server = server_with_stream();
    server
        .recv(&wire(&[Capsule::StopSending {
            id: sid(1),
            code: 0,
        }]))
        .unwrap();
    server.reset(sid(1), 0);
    assert_eq!(
        fails(
            server,
            &[&wire(&[Capsule::MaxStreamData {
                id: sid(1),
                max: 99
            }])]
        ),
        SessionErrorKind::StreamState
    );
}

/// A [`server`] that opened stream 1.
fn server_with_stream() -> Session {
    let mut server = server();
    server.open(BIDI).unwrap();
    let n = server.output().len();
    server.consume(n);
    server
}

#[test]
fn streams_are_opened_in_order_and_limited() {
    let mut server = server();
    server.recv(&stream(4, b"second", false)).unwrap();
    assert_eq!(server.accept(BIDI), Some(sid(0)));
    assert_eq!(server.accept(BIDI), Some(sid(4)));
    assert_eq!(server.accept(BIDI), None);
    // The first may still have its own opening capsule, once.
    server.recv(&stream(0, b"", false)).unwrap();
    assert_eq!(
        fails(server, &[&stream(0, b"", false)]),
        SessionErrorKind::General
    );
    assert_eq!(
        fails(self::server(), &[&stream(8, b"", false)]),
        SessionErrorKind::FlowControl
    );
    assert_eq!(
        fails(
            self::server(),
            &[&stream(2, b"", true), &stream(10, b"", true)]
        ),
        SessionErrorKind::FlowControl
    );
}

#[test]
fn closed_streams_make_room_for_new_ones() {
    let (mut client, mut server) = pair(limits(100, 10, 2));
    for n in 0..20 {
        let id = client.open(BIDI).unwrap();
        assert_eq!(id.index(), n);
        client.finish(id).unwrap();
        exchange(&mut client, &mut server);
        assert_eq!(server.accept(BIDI), Some(id));
        assert_eq!(server.read(id, &mut [0]), Ok(0));
        server.finish(id).unwrap();
        exchange(&mut client, &mut server);
        assert_eq!(client.read(id, &mut [0]), Ok(0));
    }
    // One that is over in one direction counts as open.
    let ids = [client.open(BIDI).unwrap(), client.open(BIDI).unwrap()];
    for id in ids {
        client.finish(id).unwrap();
    }
    exchange(&mut client, &mut server);
    assert_eq!(client.open(BIDI), Err(StreamError::Blocked));
}

#[test]
fn violations_of_limits_end_the_session() {
    let flow_control = |parts: &[&[u8]]| {
        assert_eq!(
            fails(server_with_stream(), parts),
            SessionErrorKind::FlowControl
        );
    };
    flow_control(&[&stream(0, &[0; 11], false)]);
    flow_control(&[&stream(0, &[0; 10], false), &stream(0, &[0], false)]);
    // Before any of the data arrives.
    flow_control(&[&stream(0, &[0; 11], false)[..6]]);
    for max in [0, 99, 100] {
        flow_control(&[&wire(&[Capsule::MaxData(max)])]);
        flow_control(&[&wire(&[Capsule::MaxStreamData {
            id: sid(1),
            max: max / 10,
        }])]);
    }
    for direction in [BIDI, UNI] {
        for max in [0, 1, 2, MAX_STREAMS + 1] {
            flow_control(&[&wire(&[Capsule::MaxStreams { direction, max }])]);
        }
    }
    // The limit of the session, with room in the streams.
    let config = Config {
        windows: Limits::default(),
        ..Config::default()
    };
    let session = Session::new(Role::Server, config, limits(15, 10, 2), Limits::default());
    assert_eq!(
        fails(
            session,
            &[&stream(0, &[0; 10], false), &stream(4, &[0; 6], false)]
        ),
        SessionErrorKind::FlowControl
    );
}

#[test]
fn capsules_for_streams_in_the_wrong_state_end_the_session() {
    let reset = |id, reliable_size| {
        wire(&[Capsule::ResetStream {
            id: sid(id),
            code: 0,
            reliable_size,
        }])
    };
    let blocked = |id| {
        wire(&[Capsule::StreamDataBlocked {
            id: sid(id),
            max: 0,
        }])
    };
    let stop = |id| {
        wire(&[Capsule::StopSending {
            id: sid(id),
            code: 0,
        }])
    };
    let max = |id| {
        wire(&[Capsule::MaxStreamData {
            id: sid(id),
            max: 99,
        }])
    };
    let cases: [&[&[u8]]; 16] = [
        // After its end or its reset.
        &[&stream(0, b"", true), &stream(0, b"x", false)],
        &[&stream(0, b"", true), &stream(0, b"", true)],
        &[&stream(0, b"", true), &reset(0, 0)],
        &[&stream(0, b"", true), &blocked(0)],
        &[&reset(0, 0), &stream(0, b"x", false)],
        &[&reset(0, 0), &reset(0, 0)],
        &[&reset(0, 0), &blocked(0)],
        // Reliable sizes that are not what was sent.
        &[&stream(0, b"xx", false), &reset(0, 1)],
        &[&stream(0, b"xx", false), &reset(0, 3)],
        // Streams of the server that it did not open.
        &[&stream(5, b"", false)],
        &[&stop(5)],
        &[&max(3)],
        // The wrong direction.
        &[&stream(3, b"", false)],
        &[&stop(2)],
        &[&max(2)],
        &[&stop(1), &stop(1)],
    ];
    for (i, case) in cases.into_iter().enumerate() {
        assert_eq!(
            fails(server_with_stream(), case),
            SessionErrorKind::StreamState,
            "{i}"
        );
    }
    // All of these may be the first of a stream.
    for first in [reset(0, 0), blocked(0), stop(0), max(0)] {
        let mut server = server();
        server.recv(&first).unwrap();
        assert_eq!(server.accept(BIDI), Some(sid(0)));
    }
}

#[test]
fn an_unopened_stream_is_unknown_to_the_peer() {
    // The server opened stream 1, but did not send that yet.
    let mut server = server();
    server.open(BIDI).unwrap();
    assert_eq!(
        fails(server, &[&stream(1, b"x", false)]),
        SessionErrorKind::StreamState
    );
}

#[test]
fn datagrams_are_dropped_not_buffered_without_end() {
    let config = Config {
        max_datagram_size: 100,
        datagram_buffer: 3 * (100 + DATAGRAM_OVERHEAD),
        ..Config::default()
    };
    let new = |role| Session::new(role, config.clone(), Limits::default(), Limits::default());
    let (mut client, mut server) = (new(Role::Client), new(Role::Server));
    for n in 0..5 {
        client.send_datagram(&[n; 100]).unwrap();
    }
    client.send_datagram(&[9; 101]).unwrap();
    exchange(&mut client, &mut server);
    assert_eq!(events(&mut server), [SessionEvent::Datagram]);
    for n in 2..5 {
        assert_eq!(server.recv_datagram(), Some(vec![n; 100]));
    }
    assert_eq!(server.recv_datagram(), None);
    client.send_datagram(b"").unwrap();
    exchange(&mut client, &mut server);
    assert_eq!(events(&mut server), [SessionEvent::Datagram]);
    assert_eq!(server.recv_datagram(), Some(vec![]));
    assert_eq!(
        client.send_datagram(&[0; MAX_DATAGRAM_SIZE + 1]),
        Err(DatagramError::TooLarge)
    );
}

#[test]
fn sessions_close_with_a_reason() {
    let (mut client, mut server) = pair(Config::default().windows);
    let id = client.open(UNI).unwrap();
    client.write(id, b"last words").unwrap();
    client.drain();
    client.close(7, "done");
    client.close(8, "again");
    assert_eq!(client.write(id, b"x"), Err(StreamError::SessionClosed));
    assert_eq!(
        client.send_datagram(b"x"),
        Err(DatagramError::SessionClosed)
    );
    assert_eq!(events(&mut client), [SessionEvent::Closed]);
    let mut bytes = client.output().to_vec();
    // What comes after the end is ignored.
    bytes.extend_from_slice(&[0xff; 40]);
    server.recv(&bytes).unwrap();
    server.recv_end().unwrap();
    assert!(server.is_draining());
    assert_eq!(
        events(&mut server),
        [
            SessionEvent::Opened(UNI),
            SessionEvent::Readable(id),
            SessionEvent::Draining,
            SessionEvent::Closed
        ]
    );
    assert_eq!(
        server.close_reason(),
        Some(&CloseReason::Remote {
            code: 7,
            reason: "done".to_string()
        })
    );
    assert_eq!(
        read_all(&mut server, id),
        (b"last words".to_vec(), Err(StreamError::SessionClosed))
    );
    assert!(server.output().is_empty());
    assert_eq!(
        client.close_reason().unwrap().to_string(),
        "session closed by this end with code 7: \"done\""
    );
}

#[test]
fn the_end_of_the_transport_ends_the_session() {
    let (mut client, mut server) = pair(Config::default().windows);
    client.recv_end().unwrap();
    assert_eq!(
        client.close_reason(),
        Some(&CloseReason::Remote {
            code: 0,
            reason: String::new()
        })
    );
    server.recv(&[0x40]).unwrap();
    let error = server.recv_end().unwrap_err();
    assert_eq!(error.kind(), SessionErrorKind::General);

    let (mut client, _) = pair(Config::default().windows);
    client.open(UNI).unwrap();
    assert!(!client.output().is_empty());
    client.abort();
    assert!(client.output().is_empty());
    assert_eq!(client.close_reason(), Some(&CloseReason::Aborted));
}

#[test]
fn finished_streams_leave_the_queue_of_writers() {
    // The session's limit blocks every write, and never moves.
    let (mut client, mut server) = pair(limits(0, 100, 2));
    for _ in 0..50 {
        let id = client.open(BIDI).unwrap();
        exchange(&mut client, &mut server);
        assert_eq!(server.accept(BIDI), Some(id));
        assert_eq!(server.write(id, b"x"), Err(StreamError::Blocked));
        client.stop(id, 1);
        client.finish(id).unwrap();
        exchange(&mut client, &mut server);
        assert_eq!(server.read(id, &mut [0; 9]), Ok(0));
        assert_eq!(server.write(id, b"x"), Err(StreamError::Stopped(1)));
        exchange(&mut client, &mut server);
        client.read(id, &mut [0; 9]).unwrap_err();
    }
    assert!(server.streams.is_empty());
    assert!(server.writers.is_empty());
}

#[test]
fn each_stream_that_ends_makes_room_for_another() {
    let (mut client, mut server) = pair(limits(100, 100, 5));
    let ids: Vec<_> = (0..5).map(|_| client.open(UNI).unwrap()).collect();
    assert_eq!(client.open(UNI), Err(StreamError::Blocked));
    client.finish(ids[3]).unwrap();
    exchange(&mut client, &mut server);
    assert_eq!(server.read(ids[3], &mut [0; 9]), Ok(0));
    exchange(&mut client, &mut server);
    client.open(UNI).unwrap();
    assert_eq!(client.open(UNI), Err(StreamError::Blocked));
}

#[test]
fn limits_of_streams_stay_within_what_ids_allow() {
    let all = limits(u64::MAX, u64::MAX, u64::MAX);
    let mut session = Session::new(Role::Client, Config::default(), all, all);
    assert_eq!(session.own.each_ref().map(|own| own.max), [MAX_STREAMS; 2]);
    let theirs = session.theirs.each_ref().map(|t| t.credit.max);
    assert_eq!(theirs, [MAX_STREAMS; 2]);
    assert_eq!(session.output(), b"");
}

#[test]
fn consuming_more_than_there_is_takes_all() {
    let (mut client, _) = pair(limits(100, 100, 1));
    client.drain();
    client.output();
    client.consume(1);
    client.consume(usize::MAX);
    assert_eq!(client.output(), b"");
}
