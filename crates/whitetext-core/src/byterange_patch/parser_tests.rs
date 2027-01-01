use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::mime::HeadersError;
use crate::multipart;

/// The parts of a patch, each with its target and data, and the error that
/// ended it.
type Parsed = (Vec<(Target, Vec<u8>, bool)>, Result<(), Error>);

fn boundary() -> Format {
    Format::Multipart(Boundary::new("B").unwrap())
}

fn parse_pieces(format: &Format, content: &[u8], size: usize, limits: Limits) -> Parsed {
    let mut parser = Parser::new(format, limits);
    let mut parts = Vec::new();
    let mut ended = false;
    let mut pieces: Vec<Option<&[u8]>> = content.chunks(size).map(Some).collect();
    pieces.push(None);
    for piece in pieces {
        match piece {
            Some(piece) => parser.push(piece),
            None => parser.finish(),
        }
        loop {
            match parser.next() {
                Ok(Some(Event::Part(part))) => parts.push((part.target, Vec::new(), false)),
                Ok(Some(Event::Data(data))) => {
                    assert!(!data.is_empty());
                    parts.last_mut().unwrap().1.extend(data);
                }
                Ok(Some(Event::PartEnd)) => parts.last_mut().unwrap().2 = true,
                Ok(Some(Event::End)) => ended = true,
                Ok(None) => break,
                Err(error) => {
                    assert_eq!(parser.next(), Err(error));
                    return (parts, Err(error));
                }
            }
        }
    }
    assert!(ended);
    assert_eq!(parser.next(), Ok(None));
    (parts, Ok(()))
}

/// Parses `content` in pieces of several sizes, which must not matter.
fn parse(format: &Format, content: &[u8]) -> Parsed {
    let whole = parse_pieces(format, content, content.len().max(1), Limits::default());
    for size in [1, 2, 3, 7] {
        let pieces = parse_pieces(format, content, size, Limits::default());
        assert_eq!(pieces, whole, "in pieces of {size}");
    }
    whole
}

fn range(start: u64, end: u64, complete: Option<u64>) -> Target {
    Target::Range {
        range: start..end,
        complete,
    }
}

fn open(offset: u64) -> Target {
    Target::Offset {
        start: ContentOffset {
            offset,
            complete: None,
        },
        length: None,
    }
}

/// A binary string: its length, below 64, and its bytes.
fn string(text: &[u8]) -> Vec<u8> {
    let mut out = vec![text.len() as u8];
    out.extend_from_slice(text);
    out
}

fn known(name: &str, value: &str, content: &[u8]) -> Vec<u8> {
    let line = [string(name.as_bytes()), string(value.as_bytes())].concat();
    [&[8][..], &string(&line), &string(content)].concat()
}

fn indeterminate(name: &str, value: &str, chunks: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![10];
    out.extend(string(name.as_bytes()));
    out.extend(string(value.as_bytes()));
    out.push(0);
    for chunk in chunks {
        out.extend(string(chunk));
    }
    out.push(0);
    out
}

#[test]
fn message() {
    // §2.
    let content = b"Content-Range: bytes 2-5/12\r\n\r\nwxyz";
    let expected = vec![(range(2, 6, Some(12)), b"wxyz".to_vec(), true)];
    assert_eq!(parse(&Format::Message, content), (expected, Ok(())));

    // Data with line breaks and an unknown length.
    let content = b"content-offset: 3\r\nX: y\r\n\r\n\r\n\r\na";
    let expected = vec![(open(3), b"\r\n\r\na".to_vec(), true)];
    assert_eq!(parse(&Format::Message, content), (expected, Ok(())));

    let content = b"Content-Range: bytes */1000\r\n\r\n";
    let expected = vec![(Target::Length(1000), vec![], true)];
    assert_eq!(parse(&Format::Message, content), (expected, Ok(())));
}

#[test]
fn message_refused() {
    let line = Error::Head(HeadersError::InvalidLine);
    for (content, error) in [
        (&b""[..], Error::Truncated),
        (b"Content-Range: bytes 2-5/12\r\n", Error::Truncated),
        (b"\r\nwxyz", Error::Target(TargetError::Missing)),
        (
            b"Content-Type: a/b\r\n\r\n",
            Error::Target(TargetError::Missing),
        ),
        (b"nothing\r\n\r\n", line),
        (b" Content-Range: bytes 2-5/12\r\n\r\nwxyz", line),
        (b"Content-Range: bytes\r\n 2-5/12\r\n\r\nwxyz", line),
        (b"Content-Range: bytes 2-5/12\n\n\r\n\r\nwxyz", line),
        (b"Content-Range : bytes 2-5/12\r\n\r\nwxyz", line),
    ] {
        assert_eq!(parse(&Format::Message, content), (vec![], Err(error)));
    }
}

#[test]
fn wrong_lengths_are_interruptions() {
    let content = b"Content-Range: bytes 2-5/12\r\n\r\nwx";
    let expected = vec![(range(2, 6, Some(12)), b"wx".to_vec(), false)];
    assert_eq!(
        parse(&Format::Message, content),
        (expected, Err(Error::MissingData))
    );

    let content = b"Content-Range: bytes 2-5/12\r\n\r\nwxyz!";
    let expected = vec![(range(2, 6, Some(12)), b"wxyz".to_vec(), false)];
    assert_eq!(
        parse(&Format::Message, content),
        (expected, Err(Error::TooMuchData))
    );

    // Not beyond the length of the document either.
    let content = b"Content-Offset: 3;complete-length=5\r\n\r\nabc";
    let (parts, result) = parse(&Format::Message, content);
    assert_eq!(
        (&parts[0].1[..], result),
        (&b"ab"[..], Err(Error::TooMuchData))
    );
    for error in [Error::MissingData, Error::TooMuchData, Error::Truncated] {
        assert!(error.is_interruption());
    }

    let content = b"Content-Range: bytes */5\r\n\r\nabc";
    let expected = vec![(Target::Length(5), vec![], false)];
    assert_eq!(
        parse(&Format::Message, content),
        (expected, Err(Error::UnexpectedData))
    );
    assert!(!Error::UnexpectedData.is_interruption());
}

#[test]
fn multipart_parts() {
    // §3.1.
    let content = b"--B\r\nContent-Range: bytes 2-6/25\r\nContent-Type: text/plain\r\n\r\n\
        23456\r\n--B\r\nContent-Range: bytes 17-21/25\r\nContent-Type: text/plain\r\n\r\n\
        78901\r\n--B--\r\n";
    let expected = vec![
        (range(2, 7, Some(25)), b"23456".to_vec(), true),
        (range(17, 22, Some(25)), b"78901".to_vec(), true),
    ];
    assert_eq!(parse(&boundary(), content), (expected.clone(), Ok(())));

    // Without the closing delimiter, the last part is not known to end.
    let (parts, result) = parse(&boundary(), &content[..content.len() - 9]);
    assert_eq!((parts.len(), parts[1].2), (2, false));
    let truncated = Error::Multipart(multipart::Error::Truncated);
    assert_eq!(result, Err(truncated));
    assert!(truncated.is_interruption());

    // The second part has no range.
    let content = b"--B\r\nContent-Offset: 0\r\n\r\nab\r\n--B\r\n\r\ncd\r\n--B--";
    let expected = vec![(open(0), b"ab".to_vec(), true)];
    let missing = Error::Target(TargetError::Missing);
    assert_eq!(parse(&boundary(), content), (expected, Err(missing)));

    assert_eq!(parse(&boundary(), b"--B--"), (vec![], Err(Error::NoParts)));
    assert_eq!(
        parse(&boundary(), b"--B--x").1,
        Err(Error::Multipart(multipart::Error::InvalidDelimiter))
    );
}

#[test]
fn binary_parts() {
    let content = [
        known("content-range", "bytes 2-5/12", b"wxyz"),
        indeterminate("content-offset", "6", &[b"ab", b"c"]),
        indeterminate("content-offset", "9", &[]),
        known("content-range", "bytes */12", b""),
        // A length in more bytes than needed.
        vec![8, 0x40, 17, 14],
    ];
    let mut whole = content[..4].concat();
    let expected = vec![
        (range(2, 6, Some(12)), b"wxyz".to_vec(), true),
        (open(6), b"abc".to_vec(), true),
        (open(9), vec![], true),
        (Target::Length(12), vec![], true),
    ];
    assert_eq!(parse(&Format::Binary, &whole), (expected.clone(), Ok(())));

    whole.extend(&content[4]);
    whole.extend(b"content-offset\x011\x01!");
    let (parts, result) = parse(&Format::Binary, &whole);
    assert_eq!((&parts[4].1[..], result), (&b"!"[..], Ok(())));

    // Cut short anywhere but between parts.
    let ends: Vec<usize> = (1..=4).map(|n| content[..n].concat().len()).collect();
    for len in 1..ends[3] {
        let (_, result) = parse(&Format::Binary, &whole[..len]);
        let expected = if ends.contains(&len) {
            Ok(())
        } else {
            Err(Error::Truncated)
        };
        assert_eq!(result, expected, "{len}");
    }
}

#[test]
fn binary_refused() {
    let name = Error::Binary("invalid field name in a binary part");
    for (content, error) in [
        (vec![], Error::NoParts),
        // The framing indicators of `message/bhttp`, and padding.
        (vec![0], Error::Binary("unknown framing indicator")),
        (vec![2], Error::Binary("unknown framing indicator")),
        (vec![9], Error::Binary("unknown framing indicator")),
        (known("Content-Range", "bytes 0-0/1", b"x"), name),
        (known(":method", "PATCH", b"x"), name),
        (indeterminate("a b", "", &[]), name),
        (
            known("content-range", " bytes 0-0/1", b"x"),
            Error::Binary("field value with surrounding white space"),
        ),
        (
            known("content-range", "bytes\r\n0-0/1", b"x"),
            Error::Binary("invalid field value in a binary part"),
        ),
        (vec![8, 1, 0], Error::Binary("empty field name")),
        (
            vec![8, 2, 5, b'a', b'b', b'c'],
            Error::Binary("a field line ends after its section"),
        ),
        (known("x", "y", b"z"), Error::Target(TargetError::Missing)),
    ] {
        let (parts, result) = parse(&Format::Binary, &content);
        assert_eq!(parts, []);
        assert_eq!(result, Err(error), "{content:?}");
    }
}

#[test]
fn limits() {
    let limits = Limits {
        max_parts: 2,
        max_head_len: 40,
        max_fields: 2,
        ..Limits::default()
    };
    let result = |format: &Format, content: &[u8]| {
        let whole = parse_pieces(format, content, content.len(), limits).1;
        assert_eq!(parse_pieces(format, content, 1, limits).1, whole);
        whole
    };
    let part = "content-offset: 0\r\n\r\n";
    for (parts, multipart, binary) in [
        (2, Ok(()), Ok(())),
        (
            3,
            Err(Error::Multipart(multipart::Error::TooManyParts)),
            Err(Error::TooManyParts),
        ),
    ] {
        let mut content = alloc::format!("--B\r\n{part}").repeat(parts);
        content.push_str("\r\n--B--");
        // A part without data ends at the delimiter that follows it.
        let content = content.replace("\r\n--B\r\n", "\r\n\r\n--B\r\n");
        assert_eq!(result(&boundary(), content.as_bytes()), multipart);
        let content = known("content-offset", "0", b"").repeat(parts);
        assert_eq!(result(&Format::Binary, &content), binary);
        let content = indeterminate("content-offset", "0", &[]).repeat(parts);
        assert_eq!(result(&Format::Binary, &content), binary);
    }

    let long = "123456789 123456789 123456";
    let too_long = Err(Error::HeadTooLong);
    let content = alloc::format!("content-offset: 0;x=\"{long}\"\r\n\r\n");
    assert_eq!(result(&Format::Message, content.as_bytes()), too_long);
    let value = alloc::format!("0;x=\"{long}\"");
    let content = known("content-offset", &value, b"");
    assert_eq!(result(&Format::Binary, &content), too_long);
    let content = indeterminate("content-offset", &value, &[]);
    assert_eq!(result(&Format::Binary, &content), too_long);
    // Refused by the length alone.
    let content = [&[8, 0xff][..], &[0xff; 7]].concat();
    assert_eq!(result(&Format::Binary, &content), too_long);
    let content = [&[10, 0xff][..], &[0xff; 7]].concat();
    assert_eq!(result(&Format::Binary, &content), too_long);

    let too_many = Err(Error::Head(HeadersError::TooManyFields));
    let content = b"a: b\r\na: b\r\ncontent-offset: 0\r\n\r\n";
    assert_eq!(result(&Format::Message, content), too_many);
    let line = b"\x01a\x01b".repeat(3);
    let content = [&[8, 12][..], &line, &[0]].concat();
    assert_eq!(result(&Format::Binary, &content), too_many);
    let content = [&[10][..], &line, &[0, 0]].concat();
    assert_eq!(result(&Format::Binary, &content), too_many);
}
