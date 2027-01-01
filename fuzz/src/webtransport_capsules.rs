//! `webtransport_capsules`: the capsules and header fields of WebTransport
//! over HTTP/2 (draft-ietf-webtrans-http2-16 §4.3.2, §6;
//! draft-ietf-webtrans-http3-17 §3.3).
//!
//! In one mode the input is a data stream: the decoder must find the same in
//! it whether it comes whole or in pieces, never hands out more data than a
//! capsule has or a datagram over the limit, and what it found encodes to
//! capsules that it reads the same. In the other mode it is field values:
//! what reads writes a value that reads equal.

use whitetext_core::webtransport::{
    Decoder, Event, Limits, SessionError, available_protocols, available_protocols_value,
    encode_datagram, encode_stream, protocol_value, selected_protocol,
};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue};

use crate::input::Input;

/// The `webtransport_capsules` fuzz target.
pub fn webtransport_capsules(data: &[u8]) {
    let mut input = Input::new(data);
    if input.bool() {
        fields(&mut input);
    } else {
        capsules(&mut input);
    }
}

/// What a stream holds: capsules other than `WT_STREAM` encoded again, and
/// the data of each `WT_STREAM` joined.
type Found = (Vec<Vec<u8>>, Result<(), SessionError>);

fn decode(max: usize, pieces: &[&[u8]]) -> Found {
    let mut decoder = Decoder::new(max);
    let mut found = Vec::new();
    // The stream, the rest of its length, and the data so far.
    let mut stream = None;
    for piece in pieces {
        let mut piece = *piece;
        loop {
            let left = piece.len();
            let event = match decoder.decode(&mut piece) {
                Ok(Some(event)) => event,
                Ok(None) => break,
                Err(error) => {
                    // How much of the last capsule came before the error
                    // depends on the pieces: it is left out.
                    return (found, Err(error));
                }
            };
            let mut out = Vec::new();
            match event {
                Event::Stream { id, length, fin } => {
                    assert!(stream.is_none());
                    if length == 0 && !fin {
                        // No data follows.
                        encode_stream(id, &[], false, &mut out);
                        found.push(out);
                    } else {
                        stream = Some((id, length, Vec::new()));
                    }
                }
                Event::Data { id, data, fin } => {
                    let (of, length, mut whole) = stream.take().unwrap();
                    assert!(id == of && data.len() <= left);
                    assert!(!data.is_empty() || length == 0 && fin);
                    whole.extend_from_slice(data);
                    let missing = length.checked_sub(whole.len() as u64).unwrap();
                    assert!(!fin || missing == 0);
                    if missing == 0 {
                        encode_stream(id, &whole, fin, &mut out);
                        found.push(out);
                    } else {
                        stream = Some((of, length, whole));
                    }
                }
                Event::Datagram(payload) => {
                    assert!(payload.len() <= max);
                    encode_datagram(&payload, &mut out);
                    found.push(out);
                }
                Event::DatagramTooLarge { length } => {
                    assert!(length > max as u64);
                    found.push(length.to_be_bytes().to_vec());
                }
                event => {
                    let Event::Capsule(capsule) = event else {
                        panic!("{event:?}");
                    };
                    capsule.encode(&mut out);
                    let mut again = Decoder::new(max);
                    let mut rest = out.as_slice();
                    assert_eq!(again.decode(&mut rest), Ok(Some(Event::Capsule(capsule))));
                    assert!(rest.is_empty());
                    found.push(out);
                }
            }
        }
        assert!(piece.is_empty());
    }
    (found, decoder.finish())
}

fn capsules(input: &mut Input<'_>) {
    let max = usize::from(input.byte());
    let split = usize::from(input.u16());
    let data = input.rest();
    let whole = decode(max, &[data]);
    let (a, b) = data.split_at(split.min(data.len()));
    assert_eq!(decode(max, &[a, b]), whole);
    let bytes: Vec<&[u8]> = data.chunks(1).collect();
    assert_eq!(decode(max, &bytes), whole);

    // All that was found, but for what only counts, again.
    let kept: Vec<Vec<u8>> = decode(usize::MAX, &[data]).0;
    let again = decode(usize::MAX, &[&kept.concat()]);
    assert_eq!(again, (kept, Ok(())));
}

fn fields(input: &mut Input<'_>) {
    let which = input.choose(3);
    let mut headers = HeaderMap::new();
    let name = [
        HeaderName::WEBTRANSPORT_INIT,
        HeaderName::WT_AVAILABLE_PROTOCOLS,
        HeaderName::WT_PROTOCOL,
    ][which]
        .clone();
    for _ in 0..1 + input.choose(3) {
        if let Ok(value) = HeaderValue::from_bytes(input.short_field()) {
            headers.append(name.clone(), value);
        }
    }
    let one = |value| {
        let mut headers = HeaderMap::new();
        headers.append(name.clone(), value);
        headers
    };
    match which {
        0 => {
            if let Ok(limits) = Limits::from_init(&headers) {
                let again = Limits::from_init(&one(limits.to_init_value()));
                assert_eq!(again, Ok(limits));
            }
        }
        1 => {
            let names = available_protocols(&headers);
            if !names.is_empty() {
                let value = available_protocols_value(names.clone()).unwrap();
                assert_eq!(available_protocols(&one(value)), names);
            }
        }
        _ => {
            if let Some(name) = selected_protocol(&headers) {
                let value = protocol_value(&name).unwrap();
                assert_eq!(selected_protocol(&one(value)), Some(name));
            }
        }
    }
}
