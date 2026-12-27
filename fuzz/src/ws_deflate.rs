//! `ws_deflate`: WebSocket connections of `whitetext-ws` with
//! `permessage-deflate` (RFC 7692).
//!
//! Input: a byte of agreed parameters (no context takeover on either side,
//! limits on each side's window), a byte of each end's own settings
//! (level, no context takeover, smallest message compressed), a limit
//! selector, then operations: the client or the server sends a message,
//! what one end sent reaches the other in pieces, or a client receives a
//! piece of raw octets from a server.
//!
//! A client and a server that agreed on the parameters exchange messages:
//! each arrives as it was sent, in order, whatever the pieces, unless it
//! is over the limit, which fails the connection with 1009. A data frame
//! carries RSV1 only if compressed, and an end limited to a window
//! compresses only messages that fit it, without context takeover. Two
//! more clients receive the raw octets, one as given and one byte by byte:
//! they report the same events and fail together, with the same error
//! unless a compressed message has more than one problem (invalid data,
//! text or size), and no message is over the limit.

use whitetext_ws::conn::{Config, Connection, Event, Message};
use whitetext_ws::deflate::{self, Params};
use whitetext_ws::frame::{CloseCode, FrameHeader, OpCode, RSV1};

use crate::input::Input;

const MAX_OPS: usize = 48;

/// The `ws_deflate` fuzz target.
pub fn ws_deflate(data: &[u8]) {
    let mut input = Input::new(data);
    let agreed = input.byte();
    let mut params = Params::default();
    params.server_no_context_takeover = agreed & 1 != 0;
    params.client_no_context_takeover = agreed & 2 != 0;
    let bits = [None, Some(8), Some(12), Some(15)];
    params.server_max_window_bits = bits[usize::from(agreed >> 2 & 3)];
    params.client_max_window_bits = bits[usize::from(agreed >> 4 & 3)];
    let own = input.byte();
    let settings = |own: u8| {
        let mut config = deflate::Config::default();
        config.level = own % 10;
        config.no_context_takeover = own & 0x10 != 0;
        config.min_size = [0, 1, 32, 300][usize::from(own >> 5 & 3)];
        config
    };
    let (client_deflate, server_deflate) = (settings(own), settings(own.rotate_left(3)));
    let mut config = Config::default();
    config.max_message_size = *input.pick(&[16 << 20, 0, 5, 300, 40_000]);
    let max = config.max_message_size;
    let client = || {
        let mut key = 0u32;
        Connection::client(config.clone(), move || {
            key = key.wrapping_add(0x0102_0304);
            key.to_be_bytes()
        })
        .with_deflate(&params, &client_deflate)
    };
    let mut c = client();
    let mut s = Connection::server(config.clone()).with_deflate(&params, &server_deflate);
    let (mut raw_whole, mut raw_bytewise) = (client(), client());
    // Messages sent and not received yet, each way.
    let mut to_server: Vec<Message> = Vec::new();
    let mut to_client: Vec<Message> = Vec::new();
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        match input.byte() % 5 {
            0 | 1 => {
                let from_client = input.bool();
                let (from, queue) = if from_client {
                    (&mut c, &mut to_server)
                } else {
                    (&mut s, &mut to_client)
                };
                let message = message(&mut input);
                let before = from.pending_transmit().len();
                let sent = match &message {
                    Message::Text(t) => from.send_text(t),
                    Message::Binary(b) => from.send_binary(b),
                };
                if sent.is_ok() {
                    let out = &from.pending_transmit()[before..];
                    let rsv = last_frame(out).rsv;
                    // An end limited to a window compresses only what fits
                    // in it.
                    let limit = if from_client {
                        params.client_max_window_bits
                    } else {
                        params.server_max_window_bits
                    };
                    if let Some(bits) = limit.filter(|&b| b < 15)
                        && rsv != 0
                    {
                        assert!(len(&message) <= 1 << bits);
                    }
                    queue.push(message);
                }
            }
            2 | 3 => {
                let to_server_side = input.bool();
                let (from, to, queue) = if to_server_side {
                    (&mut c, &mut s, &mut to_server)
                } else {
                    (&mut s, &mut c, &mut to_client)
                };
                let out = from.pending_transmit().to_vec();
                let own = if to_server_side {
                    &client_deflate
                } else {
                    &server_deflate
                };
                check_frames(&out, to_server_side, &params, own);
                from.consume_transmit(out.len());
                let step = 1 + usize::from(input.byte());
                let mut result = Ok(());
                for piece in out.chunks(step) {
                    result = to.recv(piece);
                    if result.is_err() {
                        break;
                    }
                }
                while let Some(event) = to.poll_event() {
                    let Event::Message(m) = event else {
                        continue;
                    };
                    assert!(!queue.is_empty(), "a message that was not sent");
                    assert_eq!(m, queue.remove(0));
                }
                if let Err(error) = result {
                    // Only a message over the limit fails a connection.
                    assert_eq!(error.code, CloseCode::MESSAGE_TOO_BIG);
                    assert!(queue.first().is_some_and(|m| len(m) > max));
                    return;
                }
            }
            _ => {
                let piece = input.field();
                let a = raw_whole.recv(piece);
                let mut b = raw_bytewise.recv(&[]);
                for byte in piece {
                    if b.is_err() {
                        break;
                    }
                    b = raw_bytewise.recv(core::slice::from_ref(byte));
                }
                // Within a compressed message, which of its problems shows
                // first depends on the pieces: the decompressor takes a
                // whole piece before its text is checked.
                match (&a, &b) {
                    (Err(x), Err(y)) if x != y => {
                        for e in [x, y] {
                            assert!(matches!(
                                e.code,
                                CloseCode::INVALID_DATA | CloseCode::MESSAGE_TOO_BIG
                            ));
                        }
                    }
                    _ => assert_eq!(a, b),
                }
                let events: Vec<Event> = core::iter::from_fn(|| raw_whole.poll_event()).collect();
                let other: Vec<Event> = core::iter::from_fn(|| raw_bytewise.poll_event()).collect();
                assert_eq!(events, other);
                for event in events {
                    if let Event::Message(m) = event {
                        assert!(len(&m) <= max);
                    }
                }
            }
        }
    }
}

fn message(input: &mut Input<'_>) -> Message {
    let text = input.bool();
    let repeat = usize::from(input.byte() % 64) + 1;
    let data = input.short_field().repeat(repeat);
    if text {
        Message::Text(String::from_utf8_lossy(&data).into_owned())
    } else {
        Message::Binary(data)
    }
}

fn len(m: &Message) -> usize {
    match m {
        Message::Text(t) => t.len(),
        Message::Binary(b) => b.len(),
    }
}

/// The header of the last whole frame in `out`.
fn last_frame(mut out: &[u8]) -> FrameHeader {
    let mut last = None;
    while let Ok(Some((header, len))) = FrameHeader::decode(out) {
        out = &out[len + header.payload_len as usize..];
        last = Some(header);
    }
    last.expect("a frame was sent")
}

/// Checks the frames one end sent: RSV1 only on data frames, and an end
/// whose window is limited compresses without context takeover.
fn check_frames(mut out: &[u8], from_client: bool, params: &Params, own: &deflate::Config) {
    while let Ok(Some((header, len))) = FrameHeader::decode(out) {
        assert!(header.rsv == 0 || header.rsv == RSV1);
        if header.rsv == RSV1 {
            assert!(matches!(header.opcode, OpCode::TEXT | OpCode::BINARY));
            let (limit, reset) = if from_client {
                (
                    params.client_max_window_bits,
                    params.client_no_context_takeover,
                )
            } else {
                (
                    params.server_max_window_bits,
                    params.server_no_context_takeover,
                )
            };
            if limit.is_some_and(|b| b < 15) {
                assert!(reset || own.no_context_takeover);
            }
        }
        out = &out[len + header.payload_len as usize..];
    }
    assert!(out.is_empty(), "a partial frame");
}
