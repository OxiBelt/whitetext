use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::{EncodeOptions, Encoder};

fn sample() -> Vec<u8> {
    // Compressible, with enough entropy that the encoded data has some
    // length, and longer than a window of DEFLATE.
    let mut state = 1_u32;
    let mut data = Vec::new();
    while data.len() < 200_000 {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let word = (state >> 16) % 500;
        data.extend_from_slice(alloc::format!("item {word}; ").as_bytes());
    }
    data
}

fn encode(coding: ContentCoding, data: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new(coding, &EncodeOptions::new()).unwrap();
    let mut out = Vec::new();
    encoder.encode(data, &mut out);
    encoder.finish(&mut out);
    out
}

/// Decodes `input` in pieces of `step` bytes into pieces of `room` bytes.
fn decode(
    decoder: &mut Decoder,
    input: &[u8],
    step: usize,
    room: usize,
) -> Result<Vec<u8>, DecodeError> {
    let mut data = Vec::new();
    let mut output = vec![0; room];
    for mut piece in input.chunks(step) {
        loop {
            let progress = decoder.decode(piece, &mut output)?;
            piece = &piece[progress.consumed..];
            data.extend_from_slice(&output[..progress.produced]);
            if progress.status == Status::NeedsInput {
                assert!(piece.is_empty());
                break;
            }
        }
    }
    decoder.finish()?;
    Ok(data)
}

fn decoder(names: &[&str]) -> Decoder {
    Decoder::for_codings(names, &DecodeOptions::new()).unwrap()
}

#[test]
fn round_trips_however_the_data_is_split() {
    let data = sample();
    for coding in ContentCoding::supported() {
        let encoded = encode(coding, &data);
        assert!(encoded.len() < data.len() / 2, "{coding}");
        for (step, room) in [(usize::MAX, 1 << 20), (7, 4096), (4096, 100), (1, 1 << 16)] {
            let mut decoder = decoder(&[coding.name()]);
            let decoded = decode(&mut decoder, &encoded, step, room);
            assert!(decoded.unwrap() == data, "{coding} {step} {room}");
        }
    }
}

#[test]
fn a_flush_makes_the_input_so_far_readable() {
    for coding in ContentCoding::supported() {
        let mut encoder = Encoder::new(coding, &EncodeOptions::new()).unwrap();
        let mut decoder = Decoder::new(coding, &DecodeOptions::new()).unwrap();
        let mut output = [0; 64];
        for message in ["data: one\n\n", "data: two\n\n"] {
            let mut encoded = Vec::new();
            encoder.encode(message.as_bytes(), &mut encoded);
            encoder.flush(&mut encoded);
            let progress = decoder.decode(&encoded, &mut output).unwrap();
            assert_eq!(&output[..progress.produced], message.as_bytes(), "{coding}");
            assert_eq!(decoder.finish(), Err(DecodeError::Truncated), "{coding}");
        }
        assert_eq!(encoder.total_in(), 22);
        let mut encoded = Vec::new();
        encoder.finish(&mut encoded);
        assert_eq!(decoder.decode(&encoded, &mut output).unwrap().produced, 0);
        decoder.finish().unwrap();
    }
}

#[test]
fn empty_content() {
    for coding in ContentCoding::supported() {
        // Encoded emptiness, and not even that.
        let encoded = encode(coding, b"");
        assert!(!encoded.is_empty());
        for input in [&encoded[..], b""] {
            let mut decoder = decoder(&[coding.name()]);
            assert_eq!(decode(&mut decoder, input, 3, 16).unwrap(), b"");
        }
    }
}

#[test]
fn truncated_and_trailing_data() {
    for coding in ContentCoding::supported() {
        let encoded = encode(coding, b"hello, hello, hello");
        for len in 1..encoded.len() {
            let result = decode(&mut decoder(&[coding.name()]), &encoded[..len], 100, 100);
            assert_eq!(result, Err(DecodeError::Truncated), "{coding} {len}");
        }
        let mut long = encoded.clone();
        long.extend_from_slice(b"rest");
        for step in [1, 100] {
            let mut decoder = decoder(&[coding.name()]);
            let result = decode(&mut decoder, &long, step, 100);
            assert_eq!(result, Err(DecodeError::TrailingData), "{coding} {step}");
            // The error stays.
            assert_eq!(
                decoder.decode(b"", &mut [0]),
                Err(DecodeError::TrailingData)
            );
            assert_eq!(decoder.finish(), Err(DecodeError::TrailingData));
        }
    }
}

#[test]
fn malformed_content_names_its_coding() {
    for coding in ContentCoding::supported() {
        let input = [0xff; 32];
        let error = decode(&mut decoder(&[coding.name()]), &input, 32, 100).unwrap_err();
        let DecodeError::Malformed(malformed) = &error else {
            panic!("{coding}: {error:?}");
        };
        assert_eq!(malformed.coding(), coding.name());
        let text = alloc::format!("{error}");
        assert!(text.starts_with(&alloc::format!("invalid {coding} content: ")));
    }
}

#[test]
fn the_output_limit_is_exact() {
    let data = &sample()[..5000];
    let codings = ContentCoding::supported().map(|coding| (vec![coding.name()], coding));
    for (names, coding) in codings {
        let encoded = encode(coding, data);
        for (max, ok) in [(5000, true), (4999, false), (0, false)] {
            let options = DecodeOptions::new().max_output(Some(max));
            let mut decoder = Decoder::for_codings(&names, &options).unwrap();
            let result = decode(&mut decoder, &encoded, 100, 300);
            let expected = ok.then(|| data.to_vec()).ok_or(DecodeError::OutputLimit);
            assert!(result == expected, "{coding} {max}");
        }
    }
}

#[test]
fn content_without_a_coding_passes_through() {
    let options = DecodeOptions::new().max_output(Some(5));
    for (input, expected) in [
        (&b"hello"[..], Ok(b"hello".to_vec())),
        (b"hello!", Err(DecodeError::OutputLimit)),
    ] {
        let mut decoder = Decoder::for_codings::<&str>(&[], &options).unwrap();
        assert_eq!(decode(&mut decoder, input, 4, 3), expected);
    }
}

#[test]
fn unknown_codings() {
    let options = DecodeOptions::new();
    for (names, unknown) in [
        (&["Compress"][..], "compress"),
        #[cfg(feature = "gzip")]
        (&["aes128gcm", "gzip"], "aes128gcm"),
        (&["gzip", "gzip", "gzip", "br"], "br"),
    ] {
        let error = Decoder::for_codings(names, &options).unwrap_err();
        assert_eq!(error.name(), unknown);
    }
}

#[cfg(all(feature = "gzip", feature = "brotli", feature = "zstd"))]
#[test]
fn several_codings() {
    let data = sample();
    let mut encoded = encode(ContentCoding::Gzip, &data);
    encoded = encode(ContentCoding::Zstd, &encoded);
    encoded = encode(ContentCoding::Brotli, &encoded);
    for (step, room) in [(usize::MAX, 1 << 20), (100, 1000), (1, 1 << 16)] {
        let mut decoder = decoder(&["x-gzip", "ZSTD", "br"]);
        assert!(decode(&mut decoder, &encoded, step, room).unwrap() == data);
    }
    // Truncated in the inner coding only: each outer one is complete.
    let gzip = encode(ContentCoding::Gzip, b"hello");
    let short = encode(ContentCoding::Brotli, &gzip[..gzip.len() - 1]);
    let result = decode(&mut decoder(&["gzip", "br"]), &short, 100, 100);
    assert_eq!(result, Err(DecodeError::Truncated));
}

/// Many empty gzip members compress very well, so a few bytes ask for much
/// work without any output. A call does only some of it.
#[cfg(feature = "gzip")]
#[test]
fn a_call_does_bounded_work_without_output() {
    let member = encode(ContentCoding::Gzip, b"");
    let members = member.repeat(100_000);
    let encoded = encode(ContentCoding::Gzip, &members);
    assert!(encoded.len() < members.len() / 200);
    let mut decoder = decoder(&["gzip", "gzip"]);
    let mut output = [0; 100];
    let (mut input, mut calls) = (&encoded[..], 0);
    loop {
        let progress = decoder.decode(input, &mut output).unwrap();
        assert_eq!(progress.produced, 0);
        input = &input[progress.consumed..];
        calls += 1;
        if progress.status == Status::NeedsInput {
            break;
        }
    }
    decoder.finish().unwrap();
    assert!(calls > 1, "{calls}");

    // Nor does it go on for ever.
    let members = member.repeat(500_000);
    let encoded = encode(ContentCoding::Gzip, &members);
    let result = decode(
        &mut Decoder::for_codings(&["gzip", "gzip"], &DecodeOptions::new()).unwrap(),
        &encoded,
        1000,
        100,
    );
    assert_eq!(result, Err(DecodeError::OutputLimit));

    // The limit on the output counts what comes between the codings, too.
    let options = DecodeOptions::new().max_output(Some(100_000));
    let mut decoder = Decoder::for_codings(&["gzip", "gzip"], &options).unwrap();
    let result = decode(&mut decoder, &encoded, 1000, 100);
    assert_eq!(result, Err(DecodeError::OutputLimit));
}

#[cfg(feature = "gzip")]
#[test]
fn gzip_members_are_one_content() {
    let mut encoded = encode(ContentCoding::Gzip, b"hello, ");
    encoded.extend(encode(ContentCoding::Gzip, b"world"));
    let decoded = decode(&mut decoder(&["gzip"]), &encoded, 5, 3).unwrap();
    assert_eq!(decoded, b"hello, world");
    let twice = encode(ContentCoding::Gzip, &encoded);
    let decoded = decode(&mut decoder(&["gzip", "gzip"]), &twice, 5, 3).unwrap();
    assert_eq!(decoded, b"hello, world");
}

#[cfg(feature = "deflate")]
#[test]
fn raw_deflate_only_if_accepted() {
    let data = sample();
    let level = deflate::Level::DEFAULT;
    let raw = deflate::deflate(&data, level);
    let zlib = encode(ContentCoding::Deflate, &data);
    let accepts = DecodeOptions::new().raw_deflate(true);
    for step in [1, 2, 1000] {
        for encoded in [&raw, &zlib] {
            let mut decoder = Decoder::new(ContentCoding::Deflate, &accepts).unwrap();
            assert!(decode(&mut decoder, encoded, step, 999).unwrap() == data);
        }
        let result = decode(&mut decoder(&["deflate"]), &raw, step, 999);
        assert!(matches!(result, Err(DecodeError::Malformed(_))));
    }
    // A stream of a single byte, and of nothing.
    let mut decoder = Decoder::new(ContentCoding::Deflate, &accepts).unwrap();
    let result = decode(&mut decoder, &raw[..1], 1, 10);
    assert_eq!(result, Err(DecodeError::Truncated));
    let mut decoder = Decoder::new(ContentCoding::Deflate, &accepts).unwrap();
    assert_eq!(decode(&mut decoder, b"", 1, 10).unwrap(), b"");
}

/// RFC 9659 §3: a window of 8 MB has to work, a larger one is refused.
#[cfg(feature = "zstd")]
#[test]
fn zstd_windows() {
    // A frame without content: its window (RFC 8878 §3.1.1.1.2) is
    // 2^(10 + exponent) bytes and `mantissa` eighths more, and an empty raw
    // block is the last one.
    let frame = |exponent: u8, mantissa: u8| {
        let window = exponent << 3 | mantissa;
        [0x28, 0xb5, 0x2f, 0xfd, 0x00, window, 0x01, 0x00, 0x00]
    };
    let mut output = [0; 10];
    let result = Decoder::new(ContentCoding::Zstd, &DecodeOptions::new())
        .unwrap()
        .decode(&frame(13, 0), &mut output);
    assert_eq!(result.unwrap().consumed, 9);
    for frame in [frame(13, 1), frame(14, 0)] {
        let result = decode(&mut decoder(&["zstd"]), &frame, 9, 10);
        assert_eq!(result, Err(DecodeError::WindowTooLarge));
    }
}
