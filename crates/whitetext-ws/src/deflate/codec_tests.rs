use alloc::vec;
use alloc::vec::Vec;

use titanium_press::deflate::{Deflater, Level};

use super::*;

const HELLO: &[u8] = b"Hello";
const MAX: usize = 1 << 20;

fn codec(role: Role, params: Params, config: Config) -> Codec {
    Codec::new(role, &params, &config)
}

fn default_codec() -> Codec {
    codec(Role::Client, Params::default(), Config::default())
}

/// Decompresses one message whose payload comes in `pieces`.
fn receive(codec: &mut Codec, pieces: &[&[u8]], max: usize) -> Result<Vec<u8>, InflateError> {
    let mut message = Vec::new();
    for piece in pieces {
        codec.decompress(piece, &mut message, max)?;
    }
    codec.end_message(&mut message, max)?;
    Ok(message)
}

fn send(codec: &mut Codec, data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    codec.compress(data, &mut out).then_some(out)
}

#[test]
fn the_examples_of_the_rfc() {
    // §7.2.3.1, also in fragments, and §7.2.3.3 to §7.2.3.6.
    for pieces in [
        &[&[0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00][..]][..],
        &[&[0xf2, 0x48, 0xcd], &[0xc9, 0xc9, 0x07, 0x00]],
        &[&[
            0x00, 0x05, 0x00, 0xfa, 0xff, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x00,
        ]],
        &[&[0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x00]],
        &[&[
            0xf2, 0x48, 0x05, 0x00, 0x00, 0x00, 0xff, 0xff, 0xca, 0xc9, 0xc9, 0x07, 0x00,
        ]],
    ] {
        assert_eq!(receive(&mut default_codec(), pieces, MAX).unwrap(), HELLO);
    }
    assert_eq!(receive(&mut default_codec(), &[&[0x00]], MAX).unwrap(), b"");
    assert_eq!(receive(&mut default_codec(), &[], MAX).unwrap(), b"");
    // §7.2.3.2: the second message refers to the first.
    let mut c = default_codec();
    let first = [0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
    assert_eq!(receive(&mut c, &[&first], MAX).unwrap(), HELLO);
    let second = [0xf2, 0x00, 0x11, 0x00, 0x00];
    assert_eq!(receive(&mut c, &[&second], MAX).unwrap(), HELLO);
    // Without context takeover the second one has nothing to refer to.
    let mut c = codec(
        Role::Client,
        Params {
            server_no_context_takeover: true,
            ..Params::default()
        },
        Config::default(),
    );
    assert_eq!(receive(&mut c, &[&first], MAX).unwrap(), HELLO);
    assert_eq!(receive(&mut c, &[&second], MAX), Err(InflateError::Invalid));
}

#[test]
fn the_window_survives_final_blocks() {
    // A stream that ends with BFINAL in each message, every one but the
    // first referring to the one before.
    let mut c = default_codec();
    let mut before: Vec<u8> = Vec::new();
    for i in 0..4u8 {
        let message: Vec<u8> = HELLO.iter().chain(&[b' ', b'0' + i]).copied().collect();
        let mut payload = Vec::new();
        let mut deflater = Deflater::with_dictionary(Level::DEFAULT, &before);
        deflater.write(&message, &mut payload);
        deflater.finish(&mut payload);
        assert_eq!(receive(&mut c, &[&payload], MAX).unwrap(), message);
        before.extend_from_slice(&message);
    }
    // A new stream within one message refers to the message so far.
    let mut payload = vec![0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
    let mut deflater = Deflater::with_dictionary(Level::DEFAULT, HELLO);
    deflater.write(HELLO, &mut payload);
    deflater.flush(&mut payload);
    payload.truncate(payload.len() - 4);
    for pieces in [&[&payload[..]][..], &[&payload[..7], &payload[7..]]] {
        let mut c = codec(
            Role::Server,
            Params {
                client_no_context_takeover: true,
                ..Params::default()
            },
            Config::default(),
        );
        assert_eq!(receive(&mut c, pieces, MAX).unwrap(), b"HelloHello");
    }
}

#[test]
fn messages_round_trip() {
    let data: Vec<Vec<u8>> = (0..40u32)
        .map(|i| {
            // Repetitive, then noisy, and some over the window.
            let len = (i as usize * 977) % 70_000;
            (0..len)
                .map(|j| {
                    let j = j as u32;
                    if i % 3 == 0 {
                        (j.wrapping_mul(2_654_435_761) >> 13) as u8
                    } else {
                        b"abcabd"[(j % 6) as usize] ^ (i as u8)
                    }
                })
                .collect()
        })
        .collect();
    for (own, peer, level, min_size) in [
        (false, false, 6, 32),
        (true, false, 1, 0),
        (false, true, 9, 100),
        (true, true, 0, 0),
    ] {
        let config = Config {
            no_context_takeover: own,
            level,
            min_size,
            ..Config::default()
        };
        let params = Params {
            client_no_context_takeover: peer,
            ..Params::default()
        };
        let mut client = codec(Role::Client, params, config.clone());
        let mut server = codec(Role::Server, params, config.clone());
        let mut compressed = 0;
        for message in &data {
            match send(&mut client, message) {
                Some(payload) => {
                    compressed += 1;
                    // In pieces of a few sizes.
                    let pieces: Vec<&[u8]> = payload.chunks(1 + message.len() % 300).collect();
                    assert_eq!(&receive(&mut server, &pieces, MAX).unwrap(), message);
                }
                None => assert!(message.len() < min_size || own || peer || level == 0),
            }
        }
        // Stored blocks only grow messages without context takeover.
        assert!(compressed > 20 || level == 0 && own, "{compressed}");
    }
}

#[test]
fn sizes_are_bounded() {
    let zeros = vec![0u8; 1 << 20];
    let mut c = default_codec();
    let payload = send(&mut c, &zeros).unwrap();
    assert!(payload.len() < 2000);
    assert_eq!(
        receive(&mut default_codec(), &[&payload], 1000),
        Err(InflateError::TooBig)
    );
    assert_eq!(
        receive(&mut default_codec(), &[&payload], zeros.len()).unwrap(),
        zeros
    );
    assert_eq!(
        receive(&mut default_codec(), &[&payload], zeros.len() - 1),
        Err(InflateError::TooBig)
    );
    // Not DEFLATE: a reserved block type, a bad stored length.
    assert_eq!(
        receive(&mut default_codec(), &[&[0xff, 0xff]], MAX),
        Err(InflateError::Invalid)
    );
    assert_eq!(
        receive(
            &mut default_codec(),
            &[&[0x00, 0x01, 0x00, 0x01, 0x00]],
            MAX
        ),
        Err(InflateError::Invalid)
    );
    assert!(Codec::payload_limit(10) > 20);
    assert_eq!(Codec::payload_limit(usize::MAX), u64::MAX);
}

#[test]
fn what_is_sent_compressed() {
    let text = b"a message that repeats, a message that repeats, a message";
    // Small messages, and those a peer limits the window of.
    let mut c = default_codec();
    assert_eq!(send(&mut c, b"tiny"), None);
    assert!(send(&mut c, text).is_some());
    let limited = Params {
        client_max_window_bits: Some(8),
        ..Params::default()
    };
    let mut c = codec(Role::Client, limited, Config::default());
    assert_eq!(send(&mut c, text), None);
    let own = Config {
        no_context_takeover: true,
        ..Config::default()
    };
    let mut c = codec(Role::Client, limited, own.clone());
    assert!(send(&mut c, text).is_some());
    assert_eq!(send(&mut c, &[b'x'; 257]), None);
    // A limit of 15 is none; the server's limit binds the server only.
    let limits = Params {
        server_max_window_bits: Some(8),
        client_max_window_bits: Some(15),
        ..Params::default()
    };
    assert!(send(&mut codec(Role::Client, limits, Config::default()), text).is_some());
    assert_eq!(
        send(&mut codec(Role::Server, limits, Config::default()), text),
        None
    );
    // Without context takeover, what does not shrink goes as it is.
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let noise: Vec<u8> = (0..200)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    let mut c = codec(Role::Client, Params::default(), own);
    assert_eq!(send(&mut c, &noise), None);
    // An empty message, which some peers send as one octet (§7.2.3.6).
    let mut c = codec(
        Role::Client,
        Params::default(),
        Config {
            min_size: 0,
            ..Config::default()
        },
    );
    let payload = send(&mut c, b"").unwrap();
    assert_eq!(
        receive(&mut default_codec(), &[&payload], MAX).unwrap(),
        b""
    );
}

#[test]
fn windows_keep_the_last_32_kib() {
    let mut w = Vec::new();
    keep_last(&mut w, &[1; 10]);
    assert_eq!(w.len(), 10);
    keep_last(&mut w, &[2; WINDOW]);
    assert_eq!(w, vec![2; WINDOW]);
    keep_last(&mut w, &[3; 5]);
    assert_eq!(w.len(), WINDOW);
    assert_eq!(&w[WINDOW - 6..], &[2, 3, 3, 3, 3, 3]);
    keep_last(&mut w, &[4; WINDOW + 7]);
    assert_eq!(w, vec![4; WINDOW]);
}

#[test]
fn new_streams_are_paid_for() {
    // A window to copy, then final blocks of two octets, each a new
    // stream: refused before they cost much.
    let mut c = default_codec();
    let a = vec![b'a'; WINDOW];
    let payload = send(&mut default_codec(), &a).unwrap();
    assert_eq!(receive(&mut c, &[&payload], MAX).unwrap(), a);
    let empty_finals = [0x03, 0x00].repeat(4096);
    assert_eq!(
        receive(&mut c, &[&empty_finals], MAX),
        Err(InflateError::Invalid)
    );
    // Streams that each carry a kilobyte of payload are fine: stored
    // blocks with BFINAL set, one after the other in one message.
    let mut c = default_codec();
    let mut x = 1u32;
    let noise: Vec<u8> = (0..1500)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (x >> 16) as u8
        })
        .collect();
    let mut payload = Vec::new();
    for _ in 0..4 {
        let mut deflater = Deflater::new(Level::NONE);
        deflater.write(&noise, &mut payload);
        deflater.finish(&mut payload);
    }
    assert_eq!(receive(&mut c, &[&payload], MAX).unwrap(), noise.repeat(4));
    // And so are messages that each end with a final block and the
    // octet of §7.2.3.4, every one a new stream.
    let hello = [0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x00];
    for _ in 0..100 {
        assert_eq!(receive(&mut c, &[&hello], MAX).unwrap(), HELLO);
    }
}

#[test]
fn messages_must_end_between_blocks() {
    // "Hello" cut inside its block: the tail would decode as more of it.
    assert_eq!(
        receive(&mut default_codec(), &[&[0xf2, 0x48, 0xcd]], MAX),
        Err(InflateError::Invalid)
    );
}

#[test]
fn output_held_after_the_last_input_is_taken() {
    // Long matches at the end of a short payload: the inflater can take
    // the last octets of the payload and still hold output, which belongs
    // to the message, before the tail. A 146-octet text repeated 64 times
    // ends so at level 9; the other lengths and runs vary where the
    // payload ends.
    let mut part = "\u{fffd}".repeat(23);
    part.push_str("\x01\0\0\0\0\0\0\x08");
    part.push_str(&"\u{fffd}".repeat(23));
    let mut messages: Vec<Vec<u8>> = (1..=64).map(|n| part.repeat(n).into_bytes()).collect();
    messages.extend((4000..4200).step_by(7).map(|len| b"ab".repeat(len)));
    for message in &messages {
        for level in [6, 9] {
            let config = Config {
                level,
                ..Config::default()
            };
            let mut client = codec(Role::Client, Params::default(), config);
            let payload = send(&mut client, message).unwrap();
            for step in [payload.len(), 5, 1] {
                let mut server = codec(Role::Server, Params::default(), Config::default());
                let pieces: Vec<&[u8]> = payload.chunks(step).collect();
                let received = receive(&mut server, &pieces, MAX);
                let len = message.len();
                assert!(received.as_ref() == Ok(message), "{len} {level} {step}");
            }
        }
    }
}
