//! Seeds of the WebSocket targets (`ws_frame`, `ws_handshake`, `ws_conn`,
//! `ws_deflate`, `ws_uri`).

use crate::input::put_short_field;

/// Programs for `ws_conn`: a server and a client receiving fragments,
/// control frames and a close frame, and sending.
pub(crate) fn ws_conn() -> Vec<Vec<u8>> {
    use crate::input::put_field;
    use whitetext_ws::frame::{FrameHeader, OpCode, apply_mask};

    let frame = |masked: bool, fin: bool, opcode: u8, payload: &[u8]| {
        let mask = masked.then_some([1, 2, 3, 4]);
        let mut out = Vec::new();
        FrameHeader {
            fin,
            rsv: 0,
            opcode: OpCode::new(opcode).unwrap(),
            mask,
            payload_len: payload.len() as u64,
        }
        .encode(&mut out)
        .unwrap();
        let start = out.len();
        out.extend_from_slice(payload);
        if let Some(key) = mask {
            apply_mask(&mut out[start..], key, 0);
        }
        out
    };
    let mut seeds = Vec::new();
    for (client, limit) in [(false, 0), (true, 0), (false, 3)] {
        let masked = !client;
        let mut peer = frame(masked, false, 0x1, "hé".as_bytes());
        peer.extend(frame(masked, true, 0x9, b"ping"));
        peer.extend(frame(masked, true, 0x0, b"llo"));
        peer.extend(frame(masked, true, 0x2, &[0; 130]));
        peer.extend(frame(masked, true, 0x8, b"\x03\xe8bye"));
        let mut seed = vec![u8::from(client), limit];
        seed.push(1);
        put_short_field(&mut seed, b"hello");
        seed.push(0);
        put_field(&mut seed, &peer);
        seed.extend_from_slice(&[6, 0xff, 0xff]);
        seed.push(5);
        seed.extend_from_slice(&[0x03, 0xe8, 0, 1]);
        seeds.push(seed);
    }
    seeds
}

/// Programs for `ws_deflate`: messages both ways with each set of
/// parameters, and the examples of RFC 7692 §7.2.3 as raw input.
pub(crate) fn ws_deflate() -> Vec<Vec<u8>> {
    use crate::input::put_field;

    let mut raw = Vec::new();
    for example in [
        &b"\xc1\x07\xf2\x48\xcd\xc9\xc9\x07\x00"[..],
        b"\x41\x03\xf2\x48\xcd\x80\x04\xc9\xc9\x07\x00",
        b"\xc1\x05\xf2\x00\x11\x00\x00",
        b"\xc1\x0b\x00\x05\x00\xfa\xff\x48\x65\x6c\x6c\x6f\x00",
        b"\xc1\x08\xf3\x48\xcd\xc9\xc9\x07\x00\x00",
        b"\xc2\x0d\xf2\x48\x05\x00\x00\x00\xff\xff\xca\xc9\xc9\x07\x00",
        b"\xc1\x01\x00",
        // Empty final blocks, each a new stream.
        b"\xc2\x0a\x03\x00\x03\x00\x03\x00\x03\x00\x03\x00",
    ] {
        raw.extend_from_slice(example);
    }
    let mut seeds = Vec::new();
    for (agreed, own, limit) in [
        (0, 6, 0),
        (3, 0x31, 3),
        (4, 0x19, 0),
        (0x0d, 0x75, 4),
        (0x13, 0x10, 0),
    ] {
        let mut seed = vec![agreed, own, limit];
        for (op, from_client) in [(0, 1), (0, 0), (2, 1), (2, 0), (1, 1), (3, 1)] {
            seed.extend_from_slice(&[op, from_client]);
            if op < 2 {
                // Text, repeated 20 times.
                seed.extend_from_slice(&[1, 19]);
                put_short_field(&mut seed, b"hello, hello ");
            } else {
                seed.push(7);
            }
        }
        seed.push(4);
        put_field(&mut seed, &raw);
        seeds.push(seed);
    }
    seeds
}

pub(crate) fn ws_frame() -> Vec<Vec<u8>> {
    [
        // §5.7: "Hello" unmasked and masked, fragmented, a ping.
        &b"\x81\x05Hello"[..],
        b"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58\x01\x03Hel\x80\x02lo",
        b"\x89\x05Hello\x8a\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58",
        // 16- and 64-bit lengths, one not minimal.
        b"\x82\x7e\x01\x00",
        b"\x82\x7f\x00\x00\x00\x00\x00\x00\x00\x03abc",
        // Close frames: a code and reason, empty, one octet, masked.
        b"\x88\x05\x03\xe8bye\x88\x00\x88\x01\x03",
        b"\x88\x82\x01\x02\x03\x04\x02\xea",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

pub(crate) fn ws_handshake() -> Vec<Vec<u8>> {
    [
        // §1.2 and §1.3.
        &b"\x00GET /chat HTTP/1.1\r\nHost: server.example.com\r\n\
           Upgrade: websocket\r\nConnection: Upgrade\r\n\
           Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
           Origin: http://example.com\r\n\
           Sec-WebSocket-Protocol: chat, superchat\r\n\
           Sec-WebSocket-Version: 13\r\n\r\n"[..],
        b"\x00GET / HTTP/1.1\r\nHost: a\r\nUpgrade: WebSocket\r\n\
          Connection: keep-alive, Upgrade\r\n\
          Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\
          Sec-WebSocket-Version: 8\r\n\r\n",
        b"\x01HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
          Connection: Upgrade\r\n\
          Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
          Sec-WebSocket-Protocol: chat\r\n\r\n",
        b"\x01HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
          Connection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n",
        // RFC 7692 §5.2 and §7.1.
        b"\x00GET /chat HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\
          Connection: Upgrade\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
          Sec-WebSocket-Extensions: permessage-deflate; foo=x, \
          permessage-deflate; server_max_window_bits=\"10\"; \
          client_max_window_bits\r\n\
          Sec-WebSocket-Extensions: permessage-deflate; \
          client_no_context_takeover\r\n\
          Sec-WebSocket-Version: 13\r\n\r\n",
        b"\x01HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
          Connection: Upgrade\r\n\
          Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
          Sec-WebSocket-Extensions: permessage-deflate; \
          server_no_context_takeover; client_no_context_takeover; \
          server_max_window_bits=8\r\n\r\n",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

pub(crate) fn ws_uri() -> Vec<Vec<u8>> {
    [
        // RFC 6455 §1.3 and §3; RFC 8307 well-known URIs.
        &b"\x00ws://server.example.com/chat"[..],
        b"\x00WSS://[2001:db8::1]:8443?x=1",
        b"\x00ws://a/p?",
        b"\x00ws://a/.well-known/example/more?q",
        b"\x00ws://a/chat#top",
        b"\x00http://a/",
        b"\x01example",
        b"\x03a%2Fb:c@d",
        b"\x01a/b",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}
