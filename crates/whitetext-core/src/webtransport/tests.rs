use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::header::{HeaderMap, HeaderName, HeaderValue};
use crate::message::{RequestHead, ResponseHead};
use crate::method::Method;
use crate::protocol::Protocol;
use crate::status::StatusCode;

/// What a [`Decoder`] found, with the data of streams joined.
#[derive(Debug, PartialEq)]
enum Read {
    Stream(u64, Vec<u8>, bool),
    Datagram(Vec<u8>),
    TooLarge(u64),
    Capsule(Capsule),
}

/// Decodes `wire`, which comes `step` bytes at a time.
fn decode(wire: &[u8], step: usize) -> Result<Vec<Read>, SessionError> {
    let mut decoder = Decoder::new(16);
    let mut out = Vec::new();
    for mut chunk in wire.chunks(step) {
        while let Some(event) = decoder.decode(&mut chunk)? {
            match event {
                Event::Stream { id, .. } => out.push(Read::Stream(id.as_u64(), vec![], false)),
                Event::Data { id, data, fin } => match out.last_mut() {
                    Some(Read::Stream(last, all, end)) if *last == id.as_u64() => {
                        all.extend_from_slice(data);
                        *end = fin;
                    }
                    _ => panic!("data without its stream"),
                },
                Event::Datagram(payload) => out.push(Read::Datagram(payload)),
                Event::DatagramTooLarge { length } => out.push(Read::TooLarge(length)),
                Event::Capsule(capsule) => out.push(Read::Capsule(capsule)),
            }
        }
        assert!(chunk.is_empty());
    }
    decoder.finish()?;
    Ok(out)
}

/// The error of `wire`, the same however its bytes arrive.
fn error(wire: &[u8]) -> SessionErrorKind {
    let error = decode(wire, 1).unwrap_err();
    assert_eq!(decode(wire, wire.len().max(1)), Err(error));
    error.kind()
}

fn id(id: u64) -> StreamId {
    StreamId::from_u64(id).unwrap()
}

/// A capsule with any type and value.
fn raw(capsule_type: u64, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    assert!(varint::encode(capsule_type, &mut out));
    assert!(varint::encode(value.len() as u64, &mut out));
    out.extend_from_slice(value);
    out
}

#[test]
fn capsules_round_trip_however_they_arrive() {
    let capsules = [
        Capsule::ResetStream {
            id: id(4),
            code: u32::MAX,
            reliable_size: varint::MAX,
        },
        Capsule::StopSending { id: id(3), code: 7 },
        Capsule::MaxData(70_000),
        Capsule::MaxStreamData { id: id(1), max: 9 },
        Capsule::MaxStreams {
            direction: Direction::Bidirectional,
            max: MAX_STREAMS,
        },
        Capsule::MaxStreams {
            direction: Direction::Unidirectional,
            max: 0,
        },
        Capsule::DataBlocked(1),
        Capsule::StreamDataBlocked {
            id: id(varint::MAX),
            max: 2,
        },
        Capsule::StreamsBlocked {
            direction: Direction::Bidirectional,
            max: 3,
        },
        Capsule::StreamsBlocked {
            direction: Direction::Unidirectional,
            max: 4,
        },
        Capsule::DrainSession,
        Capsule::CloseSession {
            code: 0x0102_0304,
            reason: "안녕".to_string(),
        },
        Capsule::CloseSession {
            code: 0,
            reason: "x".repeat(MAX_REASON_LEN),
        },
    ];
    let mut wire = Vec::new();
    let mut expected = Vec::new();
    for capsule in capsules {
        capsule.encode(&mut wire);
        expected.push(Read::Capsule(capsule));
        // Neither padding nor unknown capsules are seen.
        wire.extend(raw(PADDING, &[0; 100]));
        wire.extend(raw(0x29, b"unknown"));
        encode_stream(id(300), b"some data", false, &mut wire);
        expected.push(Read::Stream(300, b"some data".to_vec(), false));
        encode_stream(id(300), b"", true, &mut wire);
        expected.push(Read::Stream(300, vec![], true));
        encode_stream(id(5), b"", false, &mut wire);
        expected.push(Read::Stream(5, vec![], false));
        encode_datagram(b"", &mut wire);
        expected.push(Read::Datagram(vec![]));
        encode_datagram(&[1; 16], &mut wire);
        expected.push(Read::Datagram(vec![1; 16]));
        encode_datagram(&[1; 17], &mut wire);
        expected.push(Read::TooLarge(17));
    }
    for step in [1, 2, 3, 7, 64, wire.len()] {
        assert_eq!(decode(&wire, step).as_ref(), Ok(&expected), "{step}");
    }
}

#[test]
fn wire_format_is_the_one_of_the_draft() {
    let mut out = Vec::new();
    encode_stream(id(4), b"hi", false, &mut out);
    encode_stream(id(4), b"", true, &mut out);
    assert_eq!(
        out,
        [
            0x99, 0x0b, 0x4d, 0x3c, 3, 4, b'h', b'i', //
            0x99, 0x0b, 0x4d, 0x3b, 1, 4,
        ]
    );
    out.clear();
    Capsule::ResetStream {
        id: id(4),
        code: 0x100,
        reliable_size: 2,
    }
    .encode(&mut out);
    assert_eq!(out, [0x99, 0x0b, 0x4d, 0x39, 4, 4, 0x41, 0, 2]);
    out.clear();
    Capsule::CloseSession {
        code: 1,
        reason: "x".to_string(),
    }
    .encode(&mut out);
    Capsule::DrainSession.encode(&mut out);
    assert_eq!(
        out,
        [0x68, 0x43, 5, 0, 0, 0, 1, b'x', 0x80, 0, 0x78, 0xae, 0]
    );
}

#[test]
fn stream_data_is_not_buffered() {
    let mut wire = Vec::new();
    // The capsule announces far more than there will be.
    varint::encode(0x190B_4D3B, &mut wire);
    varint::encode(varint::MAX, &mut wire);
    wire.push(8);
    wire.extend_from_slice(&[7; 5000]);
    let mut decoder = Decoder::new(0);
    let mut input = wire.as_slice();
    assert_eq!(
        decoder.decode(&mut input),
        Ok(Some(Event::Stream {
            id: id(8),
            length: varint::MAX - 1,
            fin: true
        }))
    );
    let Ok(Some(Event::Data { data, fin, .. })) = decoder.decode(&mut input) else {
        panic!("no data");
    };
    assert_eq!((data.len(), fin), (5000, false));
    assert_eq!(decoder.decode(&mut input), Ok(None));
    assert!(decoder.finish().is_err());
}

#[test]
fn malformed_capsules_are_session_errors() {
    use SessionErrorKind::{FlowControl, General};
    let mut large = Vec::new();
    varint::encode(1 << 32, &mut large);
    for (capsule_type, value, kind) in [
        // Too short, too long, and longer than any.
        (0x190B_4D39, &[4, 0][..], General),
        (0x190B_4D39, &[4, 0, 0, 0], General),
        (0x190B_4D39, &[0; 25], General),
        (0x190B_4D3A, &[4], General),
        (0x190B_4D3D, &[], General),
        (0x190B_4D3D, &[0x40], General),
        (0x190B_4D3E, &[4], General),
        (0x190B_4D41, &[1, 1], General),
        (0x190B_4D42, &[4, 1, 1], General),
        (0x78ae, &[0], General),
        (0x2843, &[0, 0, 0], General),
        (0x2843, &[0, 0, 0, 0, 0xff], General),
        (0x2843, &[b'x'; 4 + 1025], General),
        // A stream without an ID, or with a part of one.
        (0x190B_4D3B, &[], General),
        (0x190B_4D3C, &[0xc0, 0], General),
        // An error code above 32 bits.
        (0x190B_4D39, &[&[4], &large[..], &[0]].concat(), General),
        (0x190B_4D3A, &[&[4], &large[..]].concat(), General),
    ] {
        assert_eq!(error(&raw(capsule_type, value)), kind, "{capsule_type:x}");
    }
    let mut streams = Vec::new();
    varint::encode(MAX_STREAMS + 1, &mut streams);
    for capsule_type in [0x190B_4D3F, 0x190B_4D40, 0x190B_4D43, 0x190B_4D44] {
        assert_eq!(error(&raw(capsule_type, &streams)), FlowControl);
    }
    // The length alone says that a value is too long.
    let mut endless = Vec::new();
    varint::encode(0x2843, &mut endless);
    varint::encode(varint::MAX, &mut endless);
    assert_eq!(error(&endless), General);
}

#[test]
fn a_session_does_not_end_inside_a_capsule() {
    for wire in [
        raw(PADDING, &[0; 9]),
        raw(0, b"datagram"),
        raw(0x190B_4D3C, &[4, 1, 2]),
        raw(0x190B_4D3D, &[4]),
    ] {
        assert!(decode(&wire, 1).is_ok());
        for end in 1..wire.len() {
            assert_eq!(error(&wire[..end]), SessionErrorKind::General);
        }
    }
}

#[test]
fn stream_ids_tell_initiator_and_direction() {
    // §5.2 Table 1.
    for (n, initiator, direction) in [
        (0, Role::Client, Direction::Bidirectional),
        (1, Role::Server, Direction::Bidirectional),
        (2, Role::Client, Direction::Unidirectional),
        (3, Role::Server, Direction::Unidirectional),
    ] {
        let stream = StreamId::new(initiator, direction, 3).unwrap();
        assert_eq!(stream, id(12 + n));
        assert_eq!(stream.initiator(), initiator);
        assert_eq!(stream.direction(), direction);
        assert_eq!(stream.index(), 3);
        assert!(stream.sends(initiator));
        assert_eq!(
            stream.sends(initiator.peer()),
            direction == Direction::Bidirectional
        );
        let last = StreamId::new(initiator, direction, MAX_STREAMS - 1).unwrap();
        assert_eq!(StreamId::from_u64(last.as_u64()), Some(last));
        assert_eq!(StreamId::new(initiator, direction, MAX_STREAMS), None);
    }
    assert_eq!(StreamId::from_u64(varint::MAX + 1), None);
}

#[test]
fn reasons_are_cut_between_characters() {
    assert_eq!(truncate_reason("short"), "short");
    let long = "é".repeat(MAX_REASON_LEN);
    assert_eq!(truncate_reason(&long).len(), MAX_REASON_LEN);
    let odd = ["x", &long].concat();
    assert_eq!(truncate_reason(&odd).len(), MAX_REASON_LEN - 1);
    let mut wire = Vec::new();
    Capsule::CloseSession {
        code: 0,
        reason: odd,
    }
    .encode(&mut wire);
    assert!(decode(&wire, 100).is_ok());
}

fn headers(name: HeaderName, lines: &[&str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for line in lines {
        headers.append(
            name.clone(),
            HeaderValue::from_bytes(line.as_bytes()).unwrap(),
        );
    }
    headers
}

#[test]
fn init_field_carries_the_stream_limits() {
    let parse = |lines: &[&str]| Limits::from_init(&headers(HeaderName::WEBTRANSPORT_INIT, lines));
    assert_eq!(parse(&[]), Ok(Limits::default()));
    let limits = Limits {
        max_stream_data_uni: 1,
        max_stream_data_bidi_local: 2,
        max_stream_data_bidi_remote: 3,
        ..Limits::default()
    };
    let value = limits.to_init_value();
    assert_eq!(value.as_bytes(), b"u=1, bl=2, br=3");
    assert_eq!(parse(&["u=1, bl=2, br=3"]), Ok(limits));
    // Unknown keys and parameters are ignored.
    assert_eq!(parse(&["u=1;x=?0, new=(1 2)", "br=3, bl=2;y"]), Ok(limits));
    for invalid in [
        "u", "u=-1", "bl=1.5", "br=\"1\"", "u=(1)", "u=1,", "U=1", "1",
    ] {
        assert_eq!(parse(&[invalid]), Err(InvalidInit), "{invalid}");
    }
    let huge = Limits {
        max_stream_data_uni: u64::MAX,
        ..limits
    };
    assert_eq!(
        huge.to_init_value().as_bytes(),
        b"u=999999999999999, bl=2, br=3"
    );
    let settings = Limits {
        max_data: 10,
        max_stream_data_uni: 5,
        max_stream_data_bidi_local: 1,
        ..Limits::default()
    };
    assert_eq!(
        settings.max(limits),
        Limits {
            max_stream_data_uni: 5,
            max_data: 10,
            ..limits
        }
    );
}

#[test]
fn application_protocols_are_negotiated() {
    let value = available_protocols_value(["chat", "say \"hi\""]).unwrap();
    assert_eq!(value.as_bytes(), br#""chat", "say \"hi\"""#);
    let offered =
        |lines: &[&str]| available_protocols(&headers(HeaderName::WT_AVAILABLE_PROTOCOLS, lines));
    assert_eq!(offered(&["\"a\";q=1", "\"b\""]), ["a", "b"]);
    // A member of another type voids the field.
    for ignored in ["\"a\", b", "\"a\", (\"b\")", "\"a", ""] {
        assert_eq!(offered(&[ignored]), Vec::<String>::new());
    }
    let selected = |lines: &[&str]| selected_protocol(&headers(HeaderName::WT_PROTOCOL, lines));
    assert_eq!(protocol_value("a").unwrap().as_bytes(), b"\"a\"");
    assert_eq!(selected(&["\"a\";x"]).as_deref(), Some("a"));
    for ignored in [&[][..], &["a"], &["\"a\", \"b\""], &["\"a\"", "\"b\""]] {
        assert_eq!(selected(ignored), None);
    }
    assert_eq!(protocol_value("é"), Err(InvalidProtocolName));
    assert_eq!(
        available_protocols_value(Vec::<String>::new()),
        Err(InvalidProtocolName)
    );
}

#[test]
fn requests_and_responses_are_checked() {
    let uri = "https://example.org/chat".parse().unwrap();
    let mut request = RequestHead::from_uri(Method::CONNECT, uri);
    assert!(!is_request(&request));
    request.protocol = Some(Protocol::WEBTRANSPORT);
    assert!(is_request(&request));
    assert!(check_request(&request));
    let broken: [fn(&mut RequestHead); 5] = [
        |r| r.scheme = Some(crate::uri::Scheme::HTTP),
        |r| r.authority = None,
        |r| r.path = None,
        |r| r.method = Method::GET,
        |r| {
            r.headers
                .insert(HeaderName::CONTENT_LENGTH, HeaderValue::from_static("0"));
        },
    ];
    for change in broken {
        let mut request = request.clone();
        change(&mut request);
        assert!(is_request(&request));
        assert!(!check_request(&request));
    }

    let mut response = ResponseHead::new(StatusCode::OK);
    assert!(check_response(&response));
    response.status = StatusCode::NO_CONTENT;
    assert!(!check_response(&response));
    response.status = StatusCode::METHOD_NOT_ALLOWED;
    assert!(!check_response(&response));
}

#[test]
fn exporter_contexts_differ_by_session() {
    assert_eq!(
        exporter_context(5, b"key", b"c").unwrap(),
        [0, 0, 0, 0, 0, 0, 0, 5, 3, b'k', b'e', b'y', 1, b'c']
    );
    assert_eq!(exporter_context(5, b"k", b"").unwrap().last(), Some(&0));
    assert_eq!(exporter_context(5, b"", b"c"), None);
    assert_eq!(exporter_context(5, &[0; 256], b""), None);
    assert_eq!(exporter_context(5, b"k", &[0; 256]), None);
    assert!(exporter_context(5, &[0; 255], &[0; 255]).is_some());
}
