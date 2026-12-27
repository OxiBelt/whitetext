//! `compression_encode`: the content encoders of `whitetext-compression`,
//! read back by its decoders.
//!
//! The input is a coding, a level, the piece sizes for the decoder, then
//! operations: data to encode, once or repeated, and flushes.

use whitetext_compression::{
    ContentCoding, DecodeOptions, Decoder, EncodeOptions, Encoder, Status,
};

use crate::compression_decode::run;
use crate::input::Input;
use crate::split;

/// The most bytes to encode.
const MAX: usize = 1 << 18;

/// The `compression_encode` fuzz target.
pub fn compression_encode(data: &[u8]) {
    let mut input = Input::new(data);
    let coding = *input.pick(ContentCoding::ALL);
    let level = i32::from(input.byte().cast_signed());
    // A level that the codec does not have leaves the default.
    let options = EncodeOptions::new();
    let options = options.level(coding, level).unwrap_or(options);
    let sizes = input.short_field();
    let mut encoder = Encoder::new(coding, &options).unwrap();
    assert_eq!(encoder.coding(), coding.name());

    let mut plain = Vec::new();
    let mut content = Vec::new();
    // Follows the encoder, to see what a recipient has after a flush.
    let mut follower = Decoder::new(coding, &DecodeOptions::new()).unwrap();
    let (mut followed, mut seen) = (0, Vec::new());
    let mut flushes = 0;
    while !input.is_empty() {
        let operation = input.byte();
        if operation & 3 == 3 {
            if flushes == 32 {
                continue;
            }
            flushes += 1;
            encoder.flush(&mut content);
            follow(&mut follower, &content[followed..], &mut seen);
            followed = content.len();
            assert!(seen == plain, "a flush holds data back");
        } else {
            let piece = input.short_field();
            let repeat = match operation & 3 {
                0 => 1,
                1 => usize::from(operation),
                _ => usize::from(operation) * 16,
            };
            let piece = piece.repeat(repeat);
            if plain.len() + piece.len() > MAX {
                break;
            }
            encoder.encode(&piece, &mut content);
            plain.extend_from_slice(&piece);
        }
        assert_eq!(encoder.total_in(), plain.len() as u64);
    }
    encoder.finish(&mut content);

    let options = DecodeOptions::new().max_output(Some(plain.len() as u64));
    let decoder = || Decoder::new(coding, &options).unwrap();
    let (decoded, result) = run(decoder(), &split(&content, sizes), sizes);
    assert_eq!(result, Ok(()));
    assert!(decoded == plain, "other data");
    // Without its last byte the content is not complete. (Content of no byte
    // at all is, and empty content in `br` has one.)
    if content.len() > 1 {
        let (_, result) = run(decoder(), &[&content[..content.len() - 1]], &[]);
        assert!(result.is_err(), "complete without its end");
    }
}

fn follow(decoder: &mut Decoder, mut content: &[u8], out: &mut Vec<u8>) {
    let mut buffer = [0; 4096];
    loop {
        let progress = decoder.decode(content, &mut buffer).unwrap();
        content = &content[progress.consumed..];
        out.extend_from_slice(&buffer[..progress.produced]);
        if progress.status == Status::NeedsInput {
            return;
        }
    }
}
