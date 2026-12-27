//! `multipart_body`: `multipart` bodies (RFC 2046 §5.1).
//!
//! The input is a boundary, a byte of limits and four piece sizes, then
//! the body.

use whitetext_core::HeaderMap;
use whitetext_core::media_type::MediaType;
use whitetext_core::mime::parse_headers;
use whitetext_core::multipart::{Boundary, Error, Event, Limits, Parser, Writer};

use crate::input::Input;
use crate::split;

/// Boundaries: short, with the prefix of a closing delimiter, with a colon
/// that makes a field name of it, with spaces, and of the greatest length.
pub(crate) const BOUNDARIES: [&str; 5] = [
    "b",
    "--",
    "a:b",
    "gc0 p4 = (q)",
    "1234567890123456789012345678901234567890123456789012345678901234567890",
];

type Part = (HeaderMap, Vec<u8>);

/// The `multipart_body` fuzz target.
pub fn multipart_body(data: &[u8]) {
    let mut input = Input::new(data);
    let boundary = Boundary::new(input.pick(&BOUNDARIES)).unwrap();
    let limits = limits(input.byte());
    let sizes = input.array::<4>();
    let body = input.rest();

    let whole = parse(&boundary, limits, &[body]);
    let pieces = split(body, &sizes);
    assert_eq!(parse(&boundary, limits, &pieces), whole);
    let (parts, result) = whole;
    match (model(body, &boundary, limits), result) {
        (Some(expected), Ok(())) => assert_eq!(parts, expected),
        (None, Err(_)) => {}
        (expected, result) => panic!("{result:?}, but the model gives {expected:?}"),
    }
    if result.is_ok() {
        round_trip(&parts, &boundary, limits);
    }
}

/// The defaults, or limits that short inputs can reach.
pub(crate) fn limits(selector: u8) -> Limits {
    let mut limits = Limits::default();
    if selector & 0x80 != 0 {
        limits.max_parts = usize::from(selector & 0x03);
        limits.max_head_len = usize::from(selector >> 2 & 0x07) * 8;
        limits.max_fields = usize::from(selector & 0x03);
        limits.max_preamble_len = usize::from(selector >> 5 & 0x03) * 4;
        limits.max_epilogue_len = limits.max_preamble_len;
    }
    limits
}

/// The parts and the outcome of a body that comes in `pieces`.
fn parse(boundary: &Boundary, limits: Limits, pieces: &[&[u8]]) -> (Vec<Part>, Result<(), Error>) {
    let mut parser = Parser::new(boundary, limits);
    let mut parts: Vec<Part> = Vec::new();
    let mut open = false;
    let mut ended = false;
    for piece in pieces {
        parser.push(piece);
        loop {
            match parser.next() {
                Ok(None) => break,
                Err(error) => {
                    assert_eq!(parser.next(), Err(error));
                    assert_eq!(parser.finish(), Err(error));
                    return (parts, Err(error));
                }
                Ok(Some(event)) => {
                    assert!(!ended, "an event after the end");
                    match event {
                        Event::Part(headers) => {
                            assert!(!open && headers.len() <= limits.max_fields);
                            open = true;
                            parts.push((headers, Vec::new()));
                        }
                        Event::Data(data) => {
                            assert!(open && !data.is_empty());
                            parts.last_mut().unwrap().1.extend(data);
                        }
                        Event::PartEnd => assert!(std::mem::take(&mut open)),
                        Event::End => {
                            assert!(!open);
                            ended = true;
                        }
                    }
                }
            }
        }
    }
    let result = parser.finish();
    assert!(ended || result.is_err());
    (parts, result)
}

/// Parses a body that is there as a whole, by searching all of it for
/// delimiters.
fn model(body: &[u8], boundary: &Boundary, limits: Limits) -> Option<Vec<Part>> {
    let text = [b"\r\n", body].concat();
    let delimiter = [b"\r\n--", boundary.as_str().as_bytes()].concat();
    let find = |needle: &[u8], from: usize| {
        let found = text[from..].windows(needle.len()).position(|w| w == needle);
        found.map(|at| from + at)
    };
    // Whether `--` and the boundary follow a line break that is no CRLF.
    let bare = |from: usize, to: usize| {
        let dashes = &delimiter[2..];
        (from.max(1)..to).any(|at| {
            text[at..].starts_with(dashes)
                && matches!(text[at - 1], b'\r' | b'\n')
                && (at < 2 || &text[at - 2..at] != b"\r\n")
        })
    };
    let mut parts = Vec::new();
    let mut at = find(&delimiter, 0)?;
    if at > limits.max_preamble_len + 2 || bare(0, at) {
        return None;
    }
    loop {
        at += delimiter.len();
        let closing = text[at..].starts_with(b"--");
        if closing {
            at += 2;
        }
        let padding = text[at..].iter().take_while(|b| matches!(b, b' ' | b'\t'));
        let padding = padding.count();
        if padding > 1024 {
            return None;
        }
        at += padding;
        if closing && at == text.len() {
            return Some(parts);
        }
        if !text[at..].starts_with(b"\r\n") {
            return None;
        }
        if closing {
            let epilogue = text.len() - at - 2;
            return (epilogue <= limits.max_epilogue_len).then_some(parts);
        }
        // The header section ends with an empty line, and may be empty.
        let end = find(b"\r\n\r\n", at)?;
        let next = find(&delimiter, at);
        if parts.len() == limits.max_parts
            || end - at > limits.max_head_len
            || next.is_some_and(|next| next < end)
        {
            return None;
        }
        let headers = parse_headers(&text[at + 2..end + 2], limits.max_fields).ok()?;
        // The empty line can be the start of the next delimiter.
        let next = next?;
        if bare(end, next) {
            return None;
        }
        let data = text.get(end + 4..next).unwrap_or_default();
        parts.push((headers, data.to_vec()));
        at = next;
    }
}

/// Parts are written so that they parse to the same, with every boundary
/// that they do not hold.
fn round_trip(parts: &[Part], boundary: &Boundary, limits: Limits) {
    let mut limits = limits;
    // Fields are written with a space that may not have been there.
    limits.max_head_len = usize::MAX;
    let media = boundary.multipart_type("mixed").unwrap();
    let media = MediaType::parse(media.as_bytes()).unwrap();
    assert_eq!(Boundary::from_media_type(&media).as_ref(), Ok(boundary));

    let other = Boundary::new("another boundary").unwrap();
    for boundary in [boundary, &other] {
        if parts.iter().any(|(_, data)| boundary.occurs_in(data)) {
            continue;
        }
        let mut writer = Writer::new(boundary.clone());
        let mut body = Vec::new();
        for (headers, data) in parts {
            writer.part(headers, &mut body);
            body.extend_from_slice(data);
        }
        writer.finish(&mut body);
        let (written, result) = parse(boundary, limits, &[&body]);
        assert_eq!(result, Ok(()));
        assert_eq!(written, parts);
    }
}
