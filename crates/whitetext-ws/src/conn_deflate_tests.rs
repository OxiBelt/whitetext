//! `permessage-deflate` on a connection (RFC 7692 §6 and §7.2).

use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::deflate::{Config as DeflateConfig, Params};

const KEY: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

fn pair(params: Params, config: DeflateConfig) -> (Connection, Connection) {
    let c = Connection::client(Config::default(), || KEY).with_deflate(&params, &config);
    let s = Connection::server(Config::default()).with_deflate(&params, &config);
    (c, s)
}

/// A frame from a server: unmasked.
fn frame(fin: bool, rsv: u8, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let header = FrameHeader {
        fin,
        rsv,
        opcode: OpCode::new(opcode).unwrap(),
        mask: None,
        payload_len: payload.len() as u64,
    };
    let mut out = Vec::new();
    header.encode(&mut out).unwrap();
    out.extend_from_slice(payload);
    out
}

fn events(c: &mut Connection) -> Vec<Event> {
    core::iter::from_fn(|| c.poll_event()).collect()
}

fn output(c: &mut Connection) -> Vec<u8> {
    let out = c.pending_transmit().to_vec();
    c.consume_transmit(out.len());
    out
}

fn text(s: &str) -> Event {
    Event::Message(Message::Text(s.into()))
}

fn client() -> Connection {
    pair(Params::default(), DeflateConfig::default()).0
}

#[test]
fn the_examples_of_the_rfc() {
    // §7.2.3.1, whole and in fragments, then §7.2.3.2 on the same window.
    let mut c = client();
    c.recv(&[0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00])
        .unwrap();
    c.recv(&[0x41, 0x03, 0xf2, 0x48, 0xcd]).unwrap();
    c.recv(&[0x80, 0x04, 0xc9, 0xc9, 0x07, 0x00]).unwrap();
    c.recv(&frame(true, RSV1, 1, &[0xf2, 0x00, 0x11, 0x00, 0x00]))
        .unwrap();
    // An uncompressed message between them.
    c.recv(&frame(true, 0, 1, b"plain")).unwrap();
    // §7.2.3.3, as binary.
    c.recv(&frame(
        true,
        RSV1,
        2,
        &[
            0x00, 0x05, 0x00, 0xfa, 0xff, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x00,
        ],
    ))
    .unwrap();
    assert_eq!(
        events(&mut c),
        [
            text("Hello"),
            text("Hello"),
            text("Hello"),
            text("plain"),
            Event::Message(Message::Binary(b"Hello".to_vec())),
        ]
    );
}

#[test]
fn messages_both_ways() {
    for config in [
        DeflateConfig::default(),
        DeflateConfig {
            no_context_takeover: true,
            peer_no_context_takeover: true,
            min_size: 0,
            ..DeflateConfig::default()
        },
    ] {
        let params = DeflateConfig::default().accept(&[config.offer()]).unwrap();
        let (mut c, mut s) = pair(params, config);
        let long = "a long message, a long message, a long message".repeat(100);
        let binary: Vec<u8> = (0..5000u32).map(|i| (i % 7) as u8).collect();
        for _ in 0..2 {
            c.send_text(&long).unwrap();
            c.send_binary(&binary).unwrap();
            c.send_text("short").unwrap();
            c.send_ping(b"ping").unwrap();
            let wire = output(&mut c);
            assert!(wire.len() < long.len() / 4);
            // Byte by byte.
            for b in &wire {
                s.recv(core::slice::from_ref(b)).unwrap();
            }
            assert_eq!(
                events(&mut s),
                [
                    text(&long),
                    Event::Message(Message::Binary(binary.clone())),
                    text("short"),
                    Event::Ping(b"ping".to_vec()),
                ]
            );
            s.send_text(&long).unwrap();
            c.recv(&output(&mut s)).unwrap();
            // The pong answering the ping, then the message.
            assert_eq!(events(&mut c), [Event::Pong(b"ping".to_vec()), text(&long)]);
        }
    }
}

#[test]
fn reserved_bits() {
    let compressed = [0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
    let fails = |bytes: &[u8], code| {
        let mut c = client();
        let error = c.recv(bytes).unwrap_err();
        assert_eq!(error.code, code, "{}", error.reason);
    };
    use CloseCode as C;
    // RSV1 on a continuation frame or a control frame, other bits.
    let mut bytes = frame(false, RSV1, 1, &compressed[..3]);
    bytes.extend(frame(true, RSV1, 0, &compressed[3..]));
    fails(&bytes, C::PROTOCOL_ERROR);
    fails(&frame(true, RSV1, 9, b""), C::PROTOCOL_ERROR);
    fails(&frame(true, RSV1 | 1, 1, &compressed), C::PROTOCOL_ERROR);
    fails(&frame(true, 2, 1, b"x"), C::PROTOCOL_ERROR);
    // Without the extension, RSV1 is refused too.
    let mut plain = Connection::client(Config::default(), || KEY);
    let error = plain.recv(&frame(true, RSV1, 1, &compressed)).unwrap_err();
    assert_eq!(error.reason, "reserved bits set without an extension");
    // Data that does not decompress, or to text that is not UTF-8.
    fails(&frame(true, RSV1, 1, &[0xff, 0xff]), C::INVALID_DATA);
    fails(
        &frame(true, RSV1, 1, &[0x00, 0x01, 0x00, 0xfe, 0xff, 0xc3, 0x00]),
        C::INVALID_DATA,
    );
}

#[test]
fn limits_apply_to_decompressed_messages() {
    let config = Config {
        max_message_size: 1000,
    };
    let params = Params::default();
    let deflate = DeflateConfig::default();
    let new = || Connection::client(config.clone(), || KEY).with_deflate(&params, &deflate);
    let (_, mut s) = pair(params, deflate.clone());
    s.send_binary(&vec![0; 1000]).unwrap();
    let first = output(&mut s);
    s.send_binary(&vec![0; 1001]).unwrap();
    let second = output(&mut s);
    let mut c = new();
    c.recv(&first).unwrap();
    assert_eq!(
        events(&mut c),
        [Event::Message(Message::Binary(vec![0; 1000]))]
    );
    let error = c.recv(&second).unwrap_err();
    assert_eq!(error.code, CloseCode::MESSAGE_TOO_BIG);
    // The payload of a compressed message is bounded too: empty stored
    // blocks decompress to nothing.
    let mut c = new();
    let block = [0x00, 0x00, 0x00, 0xff, 0xff];
    let mut bytes = frame(false, RSV1, 2, &block);
    let limit = Codec::payload_limit(1000) as usize;
    for _ in 0..limit / block.len() - 1 {
        bytes.extend(frame(false, 0, 0, &block));
    }
    c.recv(&bytes).unwrap();
    let error = c.recv(&frame(true, 0, 0, &block)).unwrap_err();
    assert_eq!(error.code, CloseCode::MESSAGE_TOO_BIG);
}
