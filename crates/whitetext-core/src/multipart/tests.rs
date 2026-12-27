use alloc::format;
use alloc::string::ToString;
use alloc::vec::Vec;

use super::*;
use crate::header::{HeaderMap, HeaderName, HeaderValue};
use crate::media_type::MediaType;
use crate::mime::{Entity, HeadersError};

/// A part as the parser gave it: its header fields and data.
type Part = (HeaderMap, Vec<u8>);

fn boundary(text: &str) -> Boundary {
    Boundary::new(text).unwrap()
}

/// Parses `body` in pieces of `size` bytes and checks the order of the
/// events.
fn parse_pieces(
    text: &str,
    body: &[u8],
    size: usize,
    limits: Limits,
) -> (Vec<Part>, Result<(), Error>) {
    let mut parser = Parser::new(&boundary(text), limits);
    let mut parts: Vec<Part> = Vec::new();
    let (mut open, mut ended) = (false, false);
    for piece in body.chunks(size).chain([&b""[..]]) {
        parser.push(piece);
        loop {
            match parser.next() {
                Ok(None) => break,
                Ok(Some(Event::Part(headers))) => {
                    assert!(!open && !ended);
                    open = true;
                    parts.push((headers, Vec::new()));
                }
                Ok(Some(Event::Data(data))) => {
                    assert!(open && !data.is_empty());
                    parts.last_mut().unwrap().1.extend(data);
                }
                Ok(Some(Event::PartEnd)) => {
                    assert!(open);
                    open = false;
                }
                Ok(Some(Event::End)) => {
                    assert!(!open && !ended);
                    ended = true;
                }
                Err(error) => {
                    assert_eq!(parser.next(), Err(error));
                    assert_eq!(parser.finish(), Err(error));
                    return (parts, Err(error));
                }
            }
        }
    }
    let result = parser.finish();
    assert!(ended || result.is_err());
    (parts, result)
}

/// Parses `body` whole and in small pieces, which must agree.
fn parse_with(text: &str, body: &[u8], limits: Limits) -> (Vec<Part>, Result<(), Error>) {
    let whole = parse_pieces(text, body, body.len().max(1), limits);
    for size in [1, 2, 3, 7, 64] {
        assert_eq!(parse_pieces(text, body, size, limits), whole, "{size}");
    }
    whole
}

fn parse(text: &str, body: &[u8]) -> Result<Vec<Part>, Error> {
    let (parts, result) = parse_with(text, body, Limits::default());
    result.map(|()| parts)
}

fn data(parts: &[Part]) -> Vec<&[u8]> {
    parts.iter().map(|(_, data)| data.as_slice()).collect()
}

#[test]
fn rfc_2046_example() {
    let body = b"This is the preamble.  It is to be ignored, though it\r\n\
        is a handy place for composition agents to include an\r\n\
        explanatory note to non-MIME conformant readers.\r\n\
        \r\n\
        --simple boundary\r\n\
        \r\n\
        This is implicitly typed plain US-ASCII text.\r\n\
        It does NOT end with a linebreak.\r\n\
        --simple boundary\r\n\
        Content-type: text/plain; charset=us-ascii\r\n\
        \r\n\
        This is explicitly typed plain US-ASCII text.\r\n\
        It DOES end with a linebreak.\r\n\
        \r\n\
        --simple boundary--\r\n\
        \r\n\
        This is the epilogue.  It is also to be ignored.\r\n";
    let parts = parse("simple boundary", body).unwrap();
    assert_eq!(parts.len(), 2);
    assert!(parts[0].0.is_empty());
    assert!(parts[0].1.ends_with(b"NOT end with a linebreak."));
    assert_eq!(
        parts[1].0.get("content-type").unwrap(),
        "text/plain; charset=us-ascii"
    );
    assert!(parts[1].1.ends_with(b"DOES end with a linebreak.\r\n"));
}

#[test]
fn delimiters() {
    for (body, expected) in [
        (&b"--b\r\n\r\nx\r\n--b--"[..], &[&b"x"[..]][..]),
        (b"\r\n--b\r\n\r\nx\r\n--b--\r\n", &[b"x"]),
        // White space may follow the boundary.
        (b"--b \t\r\n\r\nx\r\n--b-- \t\r\n", &[b"x"]),
        // Empty data, and no body or not even an empty line at all.
        (b"--b\r\n\r\n\r\n--b--", &[b""]),
        (b"--b\r\nA: b\r\n\r\n--b--", &[b""]),
        (b"--b\r\n\r\n--b--", &[b""]),
        // No parts, as browsers send an empty form.
        (b"--b--\r\n", &[]),
        // Data that looks like a delimiter without being one.
        (
            b"--b\r\n\r\n--a\r\n-b\r\r\n\n--a\r--\n--\r\n--b--",
            &[b"--a\r\n-b\r\r\n\n--a\r--\n--"],
        ),
        (b"--b\r\n\r\nx--b\r\n--b--", &[b"x--b"]),
        (
            b"--b\r\n\r\n\r\n\r\n--b\r\n\r\n\r\r\n--b--",
            &[b"\r\n", b"\r"],
        ),
        // A bare CR or LF ends no line.
        (b"x\n\r\n--b\r\n\r\ny\n\r\n--b--", &[b"y\n"]),
        // The epilogue is ignored, delimiters included.
        (b"--b\r\n\r\nx\r\n--b--\r\n--b\r\nbad", &[b"x"]),
    ] {
        let parts = parse("b", body).unwrap();
        assert_eq!(data(&parts), expected, "{}", body.escape_ascii());
    }
}

#[test]
fn white_space_after_delimiters() {
    for (spaces, result) in [(1024, Ok(())), (1025, Err(Error::InvalidDelimiter))] {
        let spaces = " ".repeat(spaces);
        for body in [
            format!("--b{spaces}\r\n\r\nx\r\n--b--"),
            format!("--b\r\n\r\nx\r\n--b--{spaces}\r\n"),
            format!("--b\r\n\r\nx\r\n--b--{spaces}"),
        ] {
            assert_eq!(parse("b", body.as_bytes()).map(|_| ()), result);
        }
    }
}

#[test]
fn refuses_malformed_bodies() {
    for (body, error) in [
        (&b""[..], Error::Truncated),
        (b"no delimiter", Error::Truncated),
        (b"--b", Error::Truncated),
        (b"--b-", Error::Truncated),
        (b"--b\r\n", Error::Truncated),
        (b"--b\r\nA: b\r\n", Error::Truncated),
        (b"--b\r\n\r\n", Error::Truncated),
        (b"--b\r\n\r\nx", Error::Truncated),
        (b"--b\r\n\r\nx\r\n--b", Error::Truncated),
        (b"--b\r\n\r\nx\r\n--b\r\n", Error::Truncated),
        // Some recipients take these for delimiters, others do not.
        (b"\n--b\r\n\r\nx\r\n--b--", Error::InvalidDelimiter),
        (b"x\n--b\r\n--b\r\n\r\ny\r\n--b--", Error::InvalidDelimiter),
        (
            b"--b\r\n\r\nx\n--b\r\n\r\ny\r\n--b--",
            Error::InvalidDelimiter,
        ),
        (b"--b\r\n\r\nx\r--b--\r\n--b--", Error::InvalidDelimiter),
        (b"--b\r\n\r\nx\r\n\r--b\r\n--b--", Error::InvalidDelimiter),
        // A line that starts with a delimiter and goes on.
        (b"--bc\r\n\r\nx\r\n--b--", Error::InvalidDelimiter),
        (
            b"--b\r\n\r\nx\r\n--bc\r\ny\r\n--b--",
            Error::InvalidDelimiter,
        ),
        (b"--b\r\n\r\nx\r\n--b-\r\n", Error::InvalidDelimiter),
        (b"--b\r\n\r\nx\r\n--b--c", Error::InvalidDelimiter),
        (b"--b\r\n\r\nx\r\n--b --\r\n", Error::InvalidDelimiter),
        (b"--b\n\nx\r\n--b--", Error::InvalidDelimiter),
        (b"--b\r\n\r\nx\r\n--b--\r", Error::InvalidDelimiter),
        // No empty line after the header section.
        (b"--b\r\nA: b\r\n--b\r\n\r\n", Error::InvalidDelimiter),
        (
            b"--b\r\nA b\r\n\r\nx\r\n--b--",
            Error::Head(HeadersError::InvalidLine),
        ),
        (
            b"--b\r\nA: b\nC: d\r\n\r\nx\r\n--b--",
            Error::Head(HeadersError::InvalidLine),
        ),
    ] {
        assert_eq!(parse("b", body), Err(error), "{}", body.escape_ascii());
    }
    // `--a:b` would be a field.
    assert_eq!(
        parse("a:b", b"--a:b\r\n--a:b\r\n\r\nx\r\n--a:b--"),
        Err(Error::InvalidDelimiter)
    );
}

#[test]
fn parts_before_an_error_are_given_only_once_complete() {
    let mut parser = Parser::new(&boundary("b"), Limits::default());
    parser.push(b"--b\r\n\r\nx\r\n--bad\r\n");
    assert!(matches!(parser.next(), Ok(Some(Event::Part(_)))));
    assert_eq!(parser.next(), Ok(Some(Event::Data(b"x".to_vec()))));
    // Not `PartEnd`.
    assert_eq!(parser.next(), Err(Error::InvalidDelimiter));
}

#[test]
fn data_is_given_as_it_arrives() {
    let mut parser = Parser::new(&boundary("b"), Limits::default());
    parser.push(b"--b\r\n\r\nabc");
    assert!(matches!(parser.next(), Ok(Some(Event::Part(_)))));
    assert_eq!(parser.next(), Ok(Some(Event::Data(b"abc".to_vec()))));
    assert_eq!(parser.next(), Ok(None));
    // Only what may start a delimiter is held back.
    parser.push(b"d\r\n--");
    assert_eq!(parser.next(), Ok(Some(Event::Data(b"d".to_vec()))));
    assert_eq!(parser.next(), Ok(None));
    parser.push(b"e");
    assert_eq!(parser.next(), Ok(Some(Event::Data(b"\r\n--e".to_vec()))));
    // The end needs no byte after the closing delimiter.
    parser.push(b"\r\n--b--");
    assert_eq!(parser.next(), Ok(Some(Event::PartEnd)));
    assert_eq!(parser.next(), Ok(Some(Event::End)));
    assert_eq!(parser.next(), Ok(None));
    assert_eq!(parser.finish(), Ok(()));
}

#[test]
fn limits() {
    let body = b"12\r\n--b\r\nA: 1\r\nB: 2\r\n\r\nx\r\n--b\r\n\r\ny\r\n--b--\r\nend";
    let exact = Limits {
        max_parts: 2,
        max_head_len: 12,
        max_fields: 2,
        max_preamble_len: 2,
        max_epilogue_len: 3,
    };
    assert_eq!(parse_with("b", body, exact).1, Ok(()));
    for (limits, error) in [
        (
            Limits {
                max_parts: 1,
                ..exact
            },
            Error::TooManyParts,
        ),
        (
            Limits {
                max_head_len: 11,
                ..exact
            },
            Error::HeadTooLong,
        ),
        (
            Limits {
                max_fields: 1,
                ..exact
            },
            Error::Head(HeadersError::TooManyFields),
        ),
        (
            Limits {
                max_preamble_len: 1,
                ..exact
            },
            Error::PreambleTooLong,
        ),
        (
            Limits {
                max_epilogue_len: 2,
                ..exact
            },
            Error::EpilogueTooLong,
        ),
    ] {
        assert_eq!(parse_with("b", body, limits).1, Err(error));
    }
}

/// RFC 2046 §5.1.2: an outer delimiter ends an inner body that is cut
/// short.
#[test]
fn nested_bodies() {
    let inner = b"--in\r\n\r\n1\r\n--in\r\n\r\n2";
    let mut body = Vec::new();
    let mut writer = Writer::new(boundary("out"));
    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::CONTENT_TYPE,
        boundary("in").multipart_type("digest").unwrap(),
    );
    writer.part(&headers, &mut body);
    body.extend_from_slice(inner);
    writer.part(&HeaderMap::new(), &mut body);
    body.extend_from_slice(b"3");
    writer.finish(&mut body);

    let parts = parse("out", &body).unwrap();
    assert_eq!(data(&parts), [&inner[..], b"3"]);
    let entity = Entity::from_headers(&parts[0].0, &Subtype::Mixed.default_media_type()).unwrap();
    let media = entity.media_type();
    let subtype = Subtype::of(&media).unwrap();
    assert_eq!(subtype, Subtype::Digest);
    assert_eq!(subtype.default_media_type().essence(), "message/rfc822");
    let within = Boundary::from_media_type(&media).unwrap();
    let (parts, result) = parse_with(within.as_str(), &parts[0].1, Limits::default());
    assert_eq!(data(&parts), [b"1", b"2"]);
    assert_eq!(result, Err(Error::Truncated));
}

#[test]
fn writes_what_it_parses() {
    let mut headers = HeaderMap::new();
    headers.append(HeaderName::CONTENT_TYPE, HeaderValue::from_static("a/b"));
    let contents: [Part; 4] = [
        (headers, b"\r\n--\r\n".to_vec()),
        (HeaderMap::new(), Vec::new()),
        (HeaderMap::new(), b"\r".to_vec()),
        (HeaderMap::new(), (0..=255).collect()),
    ];
    for count in 0..=contents.len() {
        let mut writer = Writer::new(boundary("a b?"));
        let mut body = Vec::new();
        for (headers, data) in &contents[..count] {
            assert!(!writer.boundary().occurs_in(data));
            writer.part(headers, &mut body);
            body.extend_from_slice(data);
        }
        writer.finish(&mut body);
        assert_eq!(parse("a b?", &body).unwrap(), &contents[..count]);
    }
}

#[test]
fn boundaries() {
    for text in [
        "gc0p4Jq0M2Yt08j34c0p",
        "gc0pJq0M:08jU534c0p",
        "a b'()+_,-./:=?z",
    ] {
        let boundary = boundary(text);
        let value = boundary.multipart_type("mixed").unwrap();
        let media: MediaType = value.to_str().unwrap().parse().unwrap();
        assert_eq!(media.essence(), "multipart/mixed");
        assert_eq!(Boundary::from_media_type(&media), Ok(boundary));
    }
    // RFC 2046 §5.1.1: the colon makes the quotes necessary.
    assert_eq!(
        boundary("gc0pJq0M:08jU534c0p")
            .multipart_type("mixed")
            .unwrap(),
        "multipart/mixed; boundary=\"gc0pJq0M:08jU534c0p\""
    );
    assert!(boundary("a").multipart_type("mi xed").is_err());
    for bad in [
        "",
        " ",
        "a ",
        "a\"",
        "a*",
        "a\r\n",
        "\u{e9}",
        &"a".repeat(71),
    ] {
        assert!(Boundary::new(bad).is_err(), "{bad:?}");
    }
    for bad in [
        "multipart/mixed",
        "text/plain;boundary=a",
        "multipart/mixed;boundary=a;boundary=b",
        "multipart/mixed;boundary=a;Boundary=a",
        "multipart/mixed;boundary*=UTF-8''a",
        "multipart/mixed;boundary=a;boundary*=UTF-8''b",
        "multipart/mixed;boundary*0=a;boundary=b",
        "multipart/mixed;boundary=\"\"",
        "multipart/mixed;boundary=\"a \"",
    ] {
        let media: MediaType = bad.parse().unwrap();
        assert!(Boundary::from_media_type(&media).is_err(), "{bad}");
    }
    assert!(boundary("bc").occurs_in(b"a--bcd"));
    assert!(!boundary("bc").occurs_in(b"a--b\r\nbc"));
}

#[test]
fn subtypes() {
    for (text, subtype) in [
        ("multipart/mixed", Some(Subtype::Mixed)),
        ("multipart/Alternative", Some(Subtype::Alternative)),
        ("multipart/parallel", Some(Subtype::Parallel)),
        ("multipart/byteranges", Some(Subtype::ByteRanges)),
        ("multipart/form-data", Some(Subtype::FormData)),
        ("multipart/related", Some(Subtype::Other)),
        ("text/plain", None),
    ] {
        let media: MediaType = text.parse().unwrap();
        assert_eq!(Subtype::of(&media), subtype);
    }
    assert_eq!(
        Subtype::Other.default_media_type().to_string(),
        "text/plain"
    );
    let parts: Vec<MediaType> = ["text/plain", "text/enriched", "application/x-whatever"]
        .iter()
        .map(|text| text.parse().unwrap())
        .collect();
    assert_eq!(
        best_alternative(&parts, |media| media.type_() == "text"),
        Some(1)
    );
    assert_eq!(best_alternative(&parts, |_| false), None);
}
