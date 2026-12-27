//! `compression_encode` and `compression_dictionary_encode`: the content
//! encoders of `whitetext-compression`, read back by its decoders.
//!
//! The input is a coding, a level, the piece sizes for the decoder, then
//! operations: data to encode, once or repeated, and flushes. With a
//! dictionary (RFC 9842), that comes before the piece sizes, and operations
//! can also encode a part of it.

use whitetext_compression::dictionary::{Dictionary, DictionaryCoding};
use whitetext_compression::{
    ContentCoding, DecodeError, DecodeOptions, Decoder, EncodeOptions, Encoder, Status,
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
    let encoder = Encoder::new(coding, &options).unwrap();
    assert_eq!(encoder.coding(), coding.name());
    let decoder = |options: &DecodeOptions| Decoder::new(coding, options).unwrap();
    encode(&mut input, sizes, &[], encoder, decoder);
}

/// The `compression_dictionary_encode` fuzz target.
pub fn compression_dictionary_encode(data: &[u8]) {
    let mut input = Input::new(data);
    let coding = *input.pick(DictionaryCoding::ALL);
    let level = i32::from(input.byte().cast_signed());
    let options = EncodeOptions::new();
    let without = match coding {
        DictionaryCoding::Dcb => ContentCoding::Brotli,
        _ => ContentCoding::Zstd,
    };
    let options = options.level(without, level).unwrap_or(options);
    let text = input.short_field();
    // With a few changes, so that not every part of it is like the others.
    let mut text = text.repeat(1 + usize::from(input.byte()));
    for (index, byte) in input.short_field().iter().enumerate() {
        let len = text.len();
        if let Some(changed) = text.get_mut(index * 251 % len.max(1)) {
            *changed = *byte;
        }
    }
    let Ok(dictionary) = Dictionary::new(&text) else {
        return;
    };
    let sizes = input.short_field();
    let encoder = Encoder::with_dictionary(coding, &dictionary.prepare(), &options).unwrap();
    assert_eq!(encoder.coding(), coding.name());
    let names = [coding.name()];
    let decoder =
        |options: &DecodeOptions| Decoder::with_dictionary(&names, options, &dictionary).unwrap();
    let content = encode(&mut input, sizes, &text, encoder, decoder);
    assert!(content.starts_with(&coding.header(dictionary.hash())));

    // Another dictionary, also one that differs in one byte, is not used.
    text[0] ^= 1;
    let other = Dictionary::new(&text).unwrap();
    let decoder = Decoder::with_dictionary(&names, &DecodeOptions::new(), &other).unwrap();
    let (decoded, result) = run(decoder, &[&content], &[]);
    assert!(decoded.is_empty() && result == Err(DecodeError::OtherDictionary));
}

/// Encodes what the operations in `input` say, checks what decoders make of
/// it, and returns the content.
fn encode(
    input: &mut Input<'_>,
    sizes: &[u8],
    dictionary: &[u8],
    mut encoder: Encoder,
    decoder: impl Fn(&DecodeOptions) -> Decoder,
) -> Vec<u8> {
    let mut plain = Vec::new();
    let mut content = Vec::new();
    // Follows the encoder, to see what a recipient has after a flush.
    let mut follower = decoder(&DecodeOptions::new());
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
            let piece = if operation & 0x40 != 0 && !dictionary.is_empty() {
                let start = usize::from(input.u16()) % dictionary.len();
                let len = usize::from(input.u16()).min(dictionary.len() - start);
                &dictionary[start..start + len]
            } else {
                input.short_field()
            };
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
    let (decoded, result) = run(decoder(&options), &split(&content, sizes), sizes);
    assert_eq!(result, Ok(()));
    assert!(decoded == plain, "other data");
    // Without its last byte the content is not complete. (Content of no byte
    // at all is, and empty content in `br` has one.)
    if content.len() > 1 {
        let (_, result) = run(decoder(&options), &[&content[..content.len() - 1]], &[]);
        assert!(result.is_err(), "complete without its end");
    }
    content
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
