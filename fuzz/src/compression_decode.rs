//! `compression_decode`: the content decoders of `whitetext-compression`
//! (RFC 1950, RFC 1951, RFC 1952, RFC 7932, RFC 8878, RFC 9659, and `dcb`
//! and `dcz` of RFC 9842).
//!
//! The input is a coding list selector, a limit, the piece sizes of the
//! input and of the output, then the content. For `dcb` and `dcz` the
//! harness puts the header in front of the content, except for a selector
//! bit.

use whitetext_compression::dictionary::{Dictionary, DictionaryCoding};
use whitetext_compression::{DecodeError, DecodeOptions, Decoder, Status};

use crate::input::Input;
use crate::split;

/// The coding lists that a selector chooses from.
pub(crate) const CODINGS: &[&[&str]] = &[
    &["gzip"],
    &["deflate"],
    &["br"],
    &["zstd"],
    &["dcz"],
    &["gzip", "zstd"],
    &["br", "deflate"],
    &["dcz", "gzip"],
    &["zstd", "br", "gzip"],
    &[],
    &["dcb"],
    &["dcb", "deflate"],
];

/// The dictionary of the harness.
pub(crate) fn dictionary() -> Dictionary {
    let text = b"The quick brown fox jumps over the lazy dog. ".repeat(20);
    Dictionary::new(text).unwrap()
}

/// The `compression_decode` fuzz target.
pub fn compression_decode(data: &[u8]) {
    let mut input = Input::new(data);
    let names = *input.pick(CODINGS);
    let flags = input.byte();
    // Content may decode to a thousand times its size and more.
    let limit = u64::from(input.u16()) * 4;
    let options = DecodeOptions::new()
        .max_output(Some(limit))
        .raw_deflate(flags & 1 != 0);
    let sizes = input.short_field();
    let outputs = input.short_field();
    let dictionary = dictionary();
    let mut content = Vec::new();
    if let [name] = names
        && let Some(coding) = DictionaryCoding::from_name(name)
        && flags & 2 == 0
    {
        content.extend_from_slice(&coding.header(dictionary.hash()));
    }
    content.extend_from_slice(input.rest());

    let decoder = || Decoder::with_dictionary(names, &options, &dictionary).unwrap();
    let (whole, result) = run(decoder(), &[&content], &[]);
    assert!(whole.len() as u64 <= limit, "more than the limit");
    let (pieces, other) = run(decoder(), &split(&content, sizes), outputs);
    assert_eq!(result.is_ok(), other.is_ok(), "{result:?} or {other:?}");
    // Of two invalid codings, either may be the first to be noticed.
    if names.len() < 2 {
        assert_eq!(result, other, "the error depends on the pieces");
    }
    match result {
        Ok(()) => assert!(whole == pieces, "the data depends on the pieces"),
        Err(_) => {
            let len = whole.len().min(pieces.len());
            assert!(whole[..len] == pieces[..len], "different data");
        }
    }

    if content.is_empty() {
        assert!(whole.is_empty() && result.is_ok());
    }
    if names.is_empty() && result.is_ok() {
        assert_eq!(whole, content);
    }
    // Exactly the limit is enough, and one byte less is not.
    if result.is_ok() && names.len() < 2 {
        let len = whole.len() as u64;
        let limited = |max| {
            let options = options.max_output(Some(max));
            let decoder = Decoder::with_dictionary(names, &options, &dictionary).unwrap();
            run(decoder, &[&content], &[])
        };
        assert!(limited(len) == (whole, Ok(())), "refused at the limit");
        if len > 0 {
            assert_eq!(limited(len - 1).1, Err(DecodeError::OutputLimit));
        }
    }
}

/// Decodes `pieces` into buffers whose sizes `outputs` gives, over and over
/// (0 stands for 256, and none for 4096).
pub(crate) fn run(
    mut decoder: Decoder,
    pieces: &[&[u8]],
    outputs: &[u8],
) -> (Vec<u8>, Result<(), DecodeError>) {
    let mut out = Vec::new();
    let mut buffer = [0; 4096];
    let mut sizes = outputs.iter().cycle();
    // Calls that neither take nor give anything.
    let mut idle = 0;
    for piece in pieces {
        let mut piece = *piece;
        loop {
            let size = match sizes.next() {
                Some(0) => 256,
                Some(&size) => usize::from(size),
                None => buffer.len(),
            };
            let progress = match decoder.decode(piece, &mut buffer[..size]) {
                Ok(progress) => progress,
                Err(error) => {
                    // A failed decoder keeps its error.
                    assert_eq!(decoder.decode(b"x", &mut buffer), Err(error.clone()));
                    assert_eq!(decoder.finish(), Err(error.clone()));
                    return (out, Err(error));
                }
            };
            assert!(progress.consumed <= piece.len() && progress.produced <= size);
            piece = &piece[progress.consumed..];
            out.extend_from_slice(&buffer[..progress.produced]);
            if progress.status == Status::NeedsInput {
                assert!(piece.is_empty(), "input left");
                break;
            }
            idle = match progress.consumed + progress.produced {
                0 => idle + 1,
                _ => 0,
            };
            assert!(idle < 1000, "no progress");
        }
    }
    let result = decoder.finish();
    (out, result)
}
