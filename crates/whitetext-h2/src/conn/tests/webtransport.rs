//! WebTransport over HTTP/2 (draft-ietf-webtrans-http2-16): the settings
//! and the limits with which sessions start.

use whitetext_core::webtransport::Limits;
use whitetext_core::{Protocol, ResponseHead, StatusCode};

use super::*;
use crate::conn::{SendError, SessionLimits};
use crate::frame::{Setting, SettingId};

fn limits(n: u64) -> Limits {
    Limits {
        max_data: n + 1,
        max_stream_data_uni: n + 2,
        max_stream_data_bidi_local: n + 3,
        max_stream_data_bidi_remote: n + 4,
        max_streams_uni: n + 5,
        max_streams_bidi: n + 6,
    }
}

fn config(limits: Limits) -> Config {
    Config {
        webtransport: Some(limits),
        ..Config::default()
    }
}

fn webtransport(init: Option<&str>) -> RequestHead {
    let mut head = get("/session");
    head.method = Method::CONNECT;
    head.scheme = Some(Scheme::HTTPS);
    head.protocol = Some(Protocol::WEBTRANSPORT);
    if let Some(init) = init {
        field(&mut head.headers, "webtransport-init", init);
    }
    head
}

/// The settings that `c` sent first, about WebTransport.
fn sent(c: &Connection, preface: usize) -> Vec<(u16, u32)> {
    let frames = frames(&c.pending_transmit()[preface..]);
    let Some(Frame::Settings(settings)) = frames.first() else {
        panic!("{frames:?}")
    };
    settings
        .iter()
        .map(|s| (s.id.0, s.value))
        .filter(|&(id, _)| id == 0x8 || id > 0xff)
        .collect()
}

#[test]
fn settings_carry_support_and_limits() {
    let server = Connection::server(config(limits(0)));
    assert_eq!(
        sent(&server, 0),
        [
            (0x8, 1),
            (0x2b67, 1),
            (0x2b61, 1),
            (0x2b62, 2),
            (0x2b63, 3),
            (0x2b66, 4),
            (0x2b64, 5),
            (0x2b65, 6),
        ]
    );
    // Without limits, a server still says that it supports WebTransport. A
    // client does not (§3.1), and limits beyond settings are lowered.
    let server = Connection::server(config(Limits::default()));
    assert_eq!(sent(&server, 0), [(0x8, 1), (0x2b67, 1)]);
    let client = Connection::client(config(Limits {
        max_data: u64::MAX,
        ..Limits::default()
    }));
    let preface = frame::PREFACE.len();
    assert_eq!(sent(&client, preface), [(0x2b61, u32::MAX)]);
    assert_eq!(sent(&Connection::server(Config::default()), 0), []);
}

#[test]
fn sessions_start_with_settings_and_field() {
    let (mut c, mut s) = connected(config(limits(100)), config(limits(200)));
    assert!(c.peer_enables_webtransport());
    // The field raises two of the client's limits and lowers none.
    let head = webtransport(Some("u=1000, bl=2000, br=1"));
    let id = c.send_request(&head, false).unwrap();
    pump(&mut c, &mut s);
    s.send_response(id, &ResponseHead::new(StatusCode::OK), false)
        .unwrap();
    pump(&mut c, &mut s);
    let client = Limits {
        max_stream_data_uni: 1000,
        max_stream_data_bidi_local: 2000,
        ..limits(100)
    };
    assert_eq!(
        c.webtransport_limits(id),
        Some(SessionLimits {
            local: client,
            remote: limits(200)
        })
    );
    assert_eq!(
        s.webtransport_limits(id),
        Some(SessionLimits {
            local: limits(200),
            remote: client
        })
    );
    // Later settings change nothing for the session (§4.3.1), but the next
    // one starts with them.
    let mut update = Vec::new();
    let lower = Setting::new(SettingId::WT_INITIAL_MAX_DATA, 7);
    frame::encode_settings(&mut update, &[lower]).unwrap();
    c.recv(&update).unwrap();
    assert_eq!(c.webtransport_limits(id).unwrap().remote, limits(200));
    let next = c.send_request(&webtransport(None), false).unwrap();
    // A session starts only with a response that accepts it.
    pump(&mut c, &mut s);
    assert_eq!(c.webtransport_limits(next), None);
    assert_eq!(s.webtransport_limits(next), None);
    s.send_response(next, &ResponseHead::new(StatusCode::OK), false)
        .unwrap();
    pump(&mut c, &mut s);
    assert_eq!(c.webtransport_limits(next).unwrap().remote.max_data, 7);
    let refused = c.send_request(&webtransport(None), false).unwrap();
    pump(&mut c, &mut s);
    s.send_response(refused, &ResponseHead::new(StatusCode::FORBIDDEN), false)
        .unwrap();
    pump(&mut c, &mut s);
    assert_eq!(c.webtransport_limits(refused), None);
    assert_eq!(s.webtransport_limits(refused), None);
    // Other requests have none.
    let other = c.send_request(&get("/"), true).unwrap();
    assert_eq!(c.webtransport_limits(other), None);
}

#[test]
fn settings_apply_once_acknowledged() {
    // The server's settings do not count for a request that the client sent
    // before it acknowledged them, here by hand.
    let mut c = Connection::client(config(limits(100)));
    let mut s = Connection::server(config(limits(200)));
    let bytes = s.pending_transmit().to_vec();
    s.consume_transmit(bytes.len());
    c.recv(&bytes).unwrap();
    let id = c.send_request(&webtransport(None), false).unwrap();
    let bytes = c.pending_transmit().to_vec();
    // Client preface, SETTINGS, ACK, HEADERS: leave the ACK out.
    let ack = [0, 0, 0, 4, 1, 0, 0, 0, 0];
    let at = bytes.windows(9).position(|w| w == ack).unwrap();
    s.recv(&bytes[..at]).unwrap();
    s.recv(&bytes[at + 9..]).unwrap();
    s.recv(&ack).unwrap();
    s.send_response(id, &ResponseHead::new(StatusCode::OK), false)
        .unwrap();
    assert_eq!(
        s.webtransport_limits(id),
        Some(SessionLimits {
            local: Limits::default(),
            remote: limits(100)
        })
    );
    // The client saw no acknowledgement of its own before the response.
    let bytes = s.pending_transmit().to_vec();
    let at = bytes.windows(9).position(|w| w == ack).unwrap();
    c.recv(&[&bytes[..at], &bytes[at + 9..]].concat()).unwrap();
    assert_eq!(c.webtransport_limits(id).unwrap().local, Limits::default());
}

#[test]
fn clients_wait_for_the_setting() {
    let disabled = |config: Config| {
        let mut c = Connection::client(Config::default());
        assert_eq!(
            c.send_request(&webtransport(None), false),
            Err(SendError::ExtendedConnectDisabled)
        );
        let mut s = Connection::server(config);
        pump(&mut c, &mut s);
        assert!(!c.peer_enables_webtransport());
        c.send_request(&webtransport(None), false)
    };
    assert_eq!(
        disabled(Config {
            enable_connect_protocol: true,
            ..Config::default()
        }),
        Err(SendError::WebTransportDisabled)
    );
    assert_eq!(
        disabled(Config::default()),
        Err(SendError::ExtendedConnectDisabled)
    );
    let (mut c, _) = connected(Config::default(), config(limits(0)));
    assert!(matches!(
        c.send_request(&webtransport(Some("u=-1")), false),
        Err(SendError::InvalidHead(_))
    ));
}

#[test]
fn a_server_can_turn_webtransport_off_and_on() {
    let (mut c, _) = connected(Config::default(), config(limits(0)));
    let mut set = |value| {
        let mut bytes = Vec::new();
        let setting = Setting::new(SettingId::WT_ENABLED, value);
        frame::encode_settings(&mut bytes, &[setting]).unwrap();
        let result = c.recv(&bytes).map_err(|e| e.code);
        (result, c.peer_enables_webtransport())
    };
    assert_eq!(set(0), (Ok(()), false));
    assert_eq!(set(1), (Ok(()), true));
    assert_eq!(set(2).0, Err(ErrorCode::PROTOCOL_ERROR));
    // From a client it means nothing (§3.1).
    let (_, mut s) = connected(Config::default(), config(limits(0)));
    let mut bytes = Vec::new();
    let setting = Setting::new(SettingId::WT_ENABLED, 2);
    frame::encode_settings(&mut bytes, &[setting]).unwrap();
    s.recv(&bytes).unwrap();
}

#[test]
fn an_invalid_field_is_left_to_the_application() {
    let mut p = Peer::server(config(limits(0)));
    let fields = [
        (":method", "CONNECT"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
        (":protocol", "webtransport"),
        ("webtransport-init", "u=x"),
    ];
    p.headers(1, &fields, false);
    p.flush().unwrap();
    let events = events(&mut p.conn);
    assert!(matches!(&events[..], [Event::Request { .. }]), "{events:?}");
    let refusal = ResponseHead::new(StatusCode::BAD_REQUEST);
    p.conn.send_response(sid(1), &refusal, true).unwrap();
}

#[test]
fn session_errors_have_codes() {
    use whitetext_core::webtransport::SessionErrorKind;
    for (kind, code) in [
        (SessionErrorKind::General, ErrorCode::PROTOCOL_ERROR),
        (SessionErrorKind::StreamState, ErrorCode::STREAM_CLOSED),
        (SessionErrorKind::FlowControl, ErrorCode::FLOW_CONTROL_ERROR),
    ] {
        assert_eq!(crate::webtransport::error_code(kind), code);
    }
}
