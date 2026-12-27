//! `mime_encoding`: the `quoted-printable` and `base64` content transfer
//! encodings (RFC 2045 §6.7, §6.8).
//!
//! The input is a selector byte, four piece sizes, then data to encode or
//! text to decode.

use whitetext_core::encoding::BASE64;
use whitetext_core::mime::quoted_printable::LineBreaks;
use whitetext_core::mime::{DecodeError, TransferEncoding, base64, quoted_printable};

use crate::input::Input;
use crate::split;

/// The `mime_encoding` fuzz target.
pub fn mime_encoding(data: &[u8]) {
    let mut input = Input::new(data);
    let selector = input.byte();
    let sizes = input.array::<4>();
    let data = input.rest();
    match selector % 5 {
        0 => encode_quoted_printable(data, &sizes, LineBreaks::Text),
        1 => encode_quoted_printable(data, &sizes, LineBreaks::Binary),
        2 => encode_base64(data, &sizes),
        3 => decode_quoted_printable(data, &sizes),
        _ => decode_base64(data, &sizes),
    }
}

/// The lines of encoded text are as RFC 2045 wants them.
fn check_lines(text: &str) {
    for line in text.split("\r\n") {
        assert!(line.len() <= 76, "a long line");
        assert!(line.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~')));
        assert!(!line.ends_with([' ', '\t']), "white space ends a line");
    }
}

fn encode_quoted_printable(data: &[u8], sizes: &[u8], breaks: LineBreaks) {
    let whole = quoted_printable::encode(data, breaks);
    check_lines(&whole);
    let mut encoder = quoted_printable::Encoder::new(breaks);
    let mut text = String::new();
    for piece in split(data, sizes) {
        encoder.encode(piece, &mut text);
    }
    encoder.finish(&mut text);
    assert_eq!(text, whole);
    decode_quoted_printable(whole.as_bytes(), sizes);
    assert_eq!(
        quoted_printable::decode(whole.as_bytes()).as_deref(),
        Ok(data)
    );
}

fn encode_base64(data: &[u8], sizes: &[u8]) {
    let whole = base64::encode(data);
    check_lines(&whole);
    assert_eq!(whole.replace("\r\n", ""), BASE64.encode(data));
    let mut encoder = base64::Encoder::new();
    let mut text = String::new();
    for piece in split(data, sizes) {
        encoder.encode(piece, &mut text);
    }
    encoder.finish(&mut text);
    assert_eq!(text, whole);
    assert_eq!(base64::decode(whole.as_bytes()).as_deref(), Ok(data));
}

/// Decodes `text` in pieces, which gives what `whole` is.
fn in_pieces(
    encoding: &TransferEncoding,
    text: &[u8],
    sizes: &[u8],
    whole: &Result<Vec<u8>, DecodeError>,
) {
    let mut decoder = encoding.decoder();
    let mut out = Vec::new();
    let mut result = Ok(());
    for piece in split(text, sizes) {
        result = result.and_then(|()| decoder.decode(piece, &mut out));
    }
    let result = result.and_then(|()| decoder.finish());
    assert!(out.len() <= text.len());
    assert_eq!(&result.map(|()| out), whole);
}

fn decode_quoted_printable(text: &[u8], sizes: &[u8]) {
    let whole = quoted_printable::decode(text);
    in_pieces(&TransferEncoding::QuotedPrintable, text, sizes, &whole);
    match &whole {
        Ok(data) => assert_eq!(quoted_printable_model(text).as_ref(), Some(data)),
        // The model has no limit for white space.
        Err(DecodeError::WhiteSpaceTooLong) => {}
        Err(_) => assert_eq!(quoted_printable_model(text), None),
    }
}

/// Decodes line by line, which the decoder does not.
fn quoted_printable_model(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = text;
    loop {
        let end = rest.windows(2).position(|pair| pair == b"\r\n");
        let line = &rest[..end.unwrap_or(rest.len())];
        let kept = line.len()
            - line
                .iter()
                .rev()
                .take_while(|b| matches!(b, b' ' | b'\t'))
                .count();
        // White space and a line end after `=` make a soft line break.
        let mut line = &line[..kept];
        let soft = line.ends_with(b"=");
        if soft {
            line = &line[..kept - 1];
        }
        while let Some((&b, after)) = line.split_first() {
            line = after;
            match b {
                b'=' => {
                    let digits = line.get(..2)?;
                    if !digits.iter().all(u8::is_ascii_hexdigit) {
                        return None;
                    }
                    let digits = std::str::from_utf8(digits).ok()?;
                    out.push(u8::from_str_radix(digits, 16).ok()?);
                    line = &line[2..];
                }
                b'\t' | b' '..=b'~' => out.push(b),
                _ => return None,
            }
        }
        let Some(end) = end else {
            // Nothing follows the soft line break.
            return (!soft).then_some(out);
        };
        if !soft {
            out.extend_from_slice(b"\r\n");
        }
        rest = &rest[end + 2..];
    }
}

fn decode_base64(text: &[u8], sizes: &[u8]) {
    let whole = base64::decode(text);
    in_pieces(&TransferEncoding::Base64, text, sizes, &whole);
    // Only the alphabet counts.
    let characters: Vec<u8> = text
        .iter()
        .copied()
        .filter(|&b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        .collect();
    assert_eq!(whole.ok(), BASE64.decode(&characters).ok());
}
