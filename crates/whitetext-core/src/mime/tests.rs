use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::quoted_printable::LineBreaks;
use super::*;
use crate::header::{HeaderMap, HeaderName, HeaderValue};

fn text_plain() -> MediaType {
    MediaType::known(MediaType::TEXT_PLAIN)
}

fn entity(section: &str) -> Result<Entity, EntityError> {
    let headers = parse_headers(section.as_bytes(), 16).unwrap();
    Entity::from_headers(&headers, &text_plain())
}

#[test]
fn content_type_with_comments() {
    // RFC 2045 §5.1: these two are equivalent.
    let expected: MediaType = "text/plain;charset=us-ascii".parse().unwrap();
    for text in [
        "text/plain; charset=us-ascii (Plain text)",
        "text/plain; charset=\"us-ascii\"",
        "(a) Text (b (nested)) / (c) Plain (d) ; (e) charset (f) = (g) us-ascii (h)",
        " text/plain ;; charset=us-ascii ; ",
    ] {
        assert_eq!(
            parse_content_type(text.as_bytes()),
            Ok(expected.clone()),
            "{text}"
        );
    }
    let braces = parse_content_type(b"multipart/mixed; boundary={a-b}").unwrap();
    assert_eq!(braces.param("boundary").unwrap().as_bytes(), b"{a-b}");
    assert_eq!(braces.to_string(), "multipart/mixed;boundary=\"{a-b}\"");
    for bad in [
        "",
        "text",
        "text/",
        "/plain",
        "text/plain charset=x",
        "text/plain; charset",
        "text/plain; charset=",
        "text/plain; charset=(x)",
        "text/plain; charset=\"x",
        "text/plain (x",
        "text/plain; a=b:c",
        "text/{x}",
        "text/plain, text/html",
    ] {
        assert!(parse_content_type(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn mime_versions() {
    // RFC 2045 §4.
    for text in [
        "1.0",
        "1.0 (produced by MetaSend Vx.x)",
        "(produced by MetaSend Vx.x) 1.0",
        "1.(produced by MetaSend Vx.x)0",
    ] {
        assert_eq!(parse_mime_version(text.as_bytes()), Ok((1, 0)), "{text}");
    }
    for bad in [
        "",
        "1",
        "1.",
        ".0",
        "1.0.0",
        "1.0 x",
        "99999999.0",
        "1.0 (x",
    ] {
        assert!(parse_mime_version(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn content_ids() {
    let id = ContentId::parse(b" (x) <part1@example.com> (y)").unwrap();
    assert_eq!(id.as_str(), "part1@example.com");
    assert_eq!(id.to_header_value().as_bytes(), b"<part1@example.com>");
    for bad in [
        "part1@example.com",
        "<part1>",
        "<@b>",
        "<a@>",
        "<a@b",
        "<a b@c>",
        "<a@b> c",
        "<<a@b>>",
    ] {
        assert!(ContentId::parse(bad.as_bytes()).is_err(), "{bad}");
    }
    assert!(ContentId::new("a@b\r\nx: y").is_err());
}

#[test]
fn transfer_encodings() {
    for (text, encoding) in [
        ("7bit", TransferEncoding::SevenBit),
        ("8BIT", TransferEncoding::EightBit),
        ("Binary (raw)", TransferEncoding::Binary),
        ("Quoted-Printable", TransferEncoding::QuotedPrintable),
        ("(x) bAsE64", TransferEncoding::Base64),
        ("X-Gzip", TransferEncoding::Unknown(String::from("x-gzip"))),
    ] {
        assert_eq!(TransferEncoding::parse(text.as_bytes()), Ok(encoding));
    }
    for bad in ["", "base64, 7bit", "base 64", "\"base64\"", "(x)"] {
        assert!(TransferEncoding::parse(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn header_sections() {
    let section = b"Content-Type: text/plain;\r\n\t charset=utf-8 \r\nX-Empty:\r\nX-Fold:\r\n a\r\n \r\n b\r\n";
    let headers = parse_headers(section, 3).unwrap();
    assert_eq!(
        headers.get("content-type").unwrap(),
        "text/plain; charset=utf-8"
    );
    assert_eq!(headers.get("x-empty").unwrap(), "");
    assert_eq!(headers.get("x-fold").unwrap(), "a b");
    assert_eq!(parse_headers(section, 2), Err(HeadersError::TooManyFields));
    assert!(parse_headers(b"", 0).unwrap().is_empty());
    for bad in [
        &b"a: b"[..],
        b"a: b\n",
        b"a\r\n",
        b" a: b\r\n",
        b"a : b\r\n",
        b": b\r\n",
        b"a: b\nc: d\r\n",
        b"a: b\rc\r\n",
        b"a: \0\r\n",
        b"a: b\r\n\r\n",
    ] {
        assert_eq!(
            parse_headers(bad, 9),
            Err(HeadersError::InvalidLine),
            "{bad:?}"
        );
    }
}

#[test]
fn writes_header_sections() {
    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    headers.append(HeaderName::CONTENT_ID, HeaderValue::from_static("<a@b>"));
    let mut out = Vec::new();
    write_headers(&headers, &mut out);
    assert_eq!(out, b"Content-Type: text/plain\r\nContent-Id: <a@b>\r\n");
    assert_eq!(parse_headers(&out, 2), Ok(headers));
}

#[test]
fn entities() {
    let plain = entity("").unwrap();
    assert_eq!(plain.media_type(), text_plain());
    assert_eq!(plain.charset(), Some("us-ascii"));
    assert_eq!(plain.transfer_encoding(), &TransferEncoding::SevenBit);
    assert_eq!((plain.id(), plain.description()), (None, None));

    let image = entity(
        "Content-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\
         Content-ID: <1@x>\r\nContent-Description: a dot\r\n",
    )
    .unwrap();
    assert_eq!(image.media_type().essence(), "image/png");
    assert_eq!(image.charset(), None);
    assert_eq!(image.transfer_encoding(), &TransferEncoding::Base64);
    assert_eq!(image.id().unwrap().as_str(), "1@x");
    assert_eq!(image.description(), Some(&b"a dot"[..]));

    // RFC 2045 §5.2: an invalid type is plain text.
    let invalid = entity("Content-Type: ???\r\nContent-ID: x\r\n").unwrap();
    assert_eq!(invalid.media_type(), text_plain());
    assert_eq!(invalid.id(), None);

    // §6.4: an unknown encoding makes the content opaque.
    for encoding in ["x-rot13", "base64 base64"] {
        let unknown = entity(&format!(
            "Content-Type: text/html\r\nContent-Transfer-Encoding: {encoding}\r\n"
        ))
        .unwrap();
        assert_eq!(
            unknown.media_type().essence(),
            MediaType::APPLICATION_OCTET_STREAM
        );
        assert_eq!(unknown.declared_media_type().essence(), "text/html");
    }

    assert_eq!(
        entity("Content-Type: multipart/mixed\r\nContent-Transfer-Encoding: base64\r\n"),
        Err(EntityError::EncodedComposite)
    );
    assert_eq!(
        entity("Content-Type: message/partial\r\nContent-Transfer-Encoding: 8bit\r\n"),
        Err(EntityError::EncodedComposite)
    );
    assert!(entity("Content-Type: message/rfc822\r\nContent-Transfer-Encoding: 8bit\r\n").is_ok());
    assert_eq!(
        entity("Content-Type: text/html\r\nContent-Type: text/plain\r\n"),
        Err(EntityError::Repeated(HeaderName::CONTENT_TYPE))
    );
    let xml = entity("Content-Type: text/xml\r\n").unwrap();
    assert_eq!(xml.charset(), None);
}

/// Feeds `text` to a decoder in pieces of `size` bytes.
fn decode_pieces(
    encoding: &TransferEncoding,
    text: &[u8],
    size: usize,
) -> Result<Vec<u8>, DecodeError> {
    let mut decoder = encoding.decoder();
    let mut out = Vec::new();
    for piece in text.chunks(size) {
        decoder.decode(piece, &mut out)?;
    }
    decoder.finish()?;
    Ok(out)
}

#[test]
fn quoted_printable_decoding() {
    let whole = |text: &[u8]| quoted_printable::decode(text);
    for (text, data) in [
        (&b""[..], &b""[..]),
        (
            b"Now's the time =\r\nfor all folk to come=\r\n to the aid of their country.",
            b"Now's the time for all folk to come to the aid of their country.",
        ),
        (b"a =3D b", b"a = b"),
        (b"=e2=82=AC", "\u{20ac}".as_bytes()),
        // White space at the end of a line is padding.
        (b"a \t\r\nb  ", b"a\r\nb"),
        (b"a=20\r\nb", b"a \r\nb"),
        (b"a= \t\r\nb", b"ab"),
        (b"a  =\r\n  b", b"a    b"),
        (b"a=\r\n", b"a"),
        (b"=0D=0A", b"\r\n"),
    ] {
        assert_eq!(whole(text).as_deref(), Ok(data), "{}", text.escape_ascii());
        for size in 1..4 {
            assert_eq!(
                decode_pieces(&TransferEncoding::QuotedPrintable, text, size).as_deref(),
                Ok(data)
            );
        }
    }
    for (text, error) in [
        (&b"a="[..], DecodeError::Truncated),
        (b"a=4", DecodeError::Truncated),
        (b"a\r", DecodeError::Truncated),
        (b"a=\r", DecodeError::Truncated),
        (b"a= ", DecodeError::Truncated),
        (b"a=x1", DecodeError::InvalidEscape),
        (b"a=1x", DecodeError::InvalidEscape),
        (b"a=\n", DecodeError::InvalidEscape),
        (b"a= b", DecodeError::InvalidEscape),
        (b"a=\rb", DecodeError::InvalidEscape),
        (b"a\nb", DecodeError::InvalidByte),
        (b"a\rb", DecodeError::InvalidByte),
        (b"\0", DecodeError::InvalidByte),
        (b"\x7f", DecodeError::InvalidByte),
        (b"\xe9", DecodeError::InvalidByte),
    ] {
        assert_eq!(whole(text), Err(error), "{}", text.escape_ascii());
    }
    let spaces = " ".repeat(quoted_printable::MAX_WHITE_SPACE);
    assert_eq!(whole(format!("{spaces}\r\n").as_bytes()).unwrap(), b"\r\n");
    assert_eq!(
        whole(format!("{spaces} \r\n").as_bytes()),
        Err(DecodeError::WhiteSpaceTooLong)
    );
}

#[test]
fn quoted_printable_encoding() {
    use quoted_printable::encode;
    for (data, breaks, text) in [
        (&b""[..], LineBreaks::Text, ""),
        (b"a = b\r\n", LineBreaks::Text, "a =3D b\r\n"),
        (b"a = b\r\n", LineBreaks::Binary, "a =3D b=0D=0A"),
        (b"a \r\n\t\r\n ", LineBreaks::Text, "a=20\r\n=09\r\n=20"),
        (b"a \r", LineBreaks::Text, "a =0D"),
        (b"a \r\rb\n", LineBreaks::Text, "a =0D=0Db=0A"),
        (b"a \n", LineBreaks::Binary, "a =0A"),
        ("\u{e9}".as_bytes(), LineBreaks::Text, "=C3=A9"),
    ] {
        assert_eq!(encode(data, breaks), text, "{}", data.escape_ascii());
    }
    // Every length and byte, in one piece and in many.
    let data: Vec<u8> = (0..2000u32).map(|i| (i * 7 % 256) as u8).collect();
    let mixed: Vec<u8> = b"some words, and then \r\n".repeat(40);
    let words: Vec<u8> = b"word ".repeat(200);
    for data in [data, mixed, words] {
        for breaks in [LineBreaks::Text, LineBreaks::Binary] {
            for len in (0..200).chain([data.len()]) {
                let text = encode(&data[..len], breaks);
                for line in text.split("\r\n") {
                    assert!(line.len() <= 76);
                    assert!(!line.ends_with([' ', '\t']));
                }
                assert_eq!(
                    quoted_printable::decode(text.as_bytes()).unwrap(),
                    &data[..len]
                );
                let mut pieces = String::new();
                let mut encoder = quoted_printable::Encoder::new(breaks);
                for piece in data[..len].chunks(3) {
                    encoder.encode(piece, &mut pieces);
                }
                encoder.finish(&mut pieces);
                assert_eq!(pieces, text);
            }
        }
    }
}

#[test]
fn base64_bodies() {
    let data: Vec<u8> = (0..300u32).map(|i| (i * 11 % 256) as u8).collect();
    for len in 0..=data.len() {
        let text = base64::encode(&data[..len]);
        assert!(text.split("\r\n").all(|line| line.len() <= 76));
        assert!(!text.ends_with("\r\n"));
        assert_eq!(base64::decode(text.as_bytes()).unwrap(), &data[..len]);
        let mut pieces = String::new();
        let mut encoder = base64::Encoder::new();
        for piece in data[..len].chunks(10) {
            encoder.encode(piece, &mut pieces);
        }
        encoder.finish(&mut pieces);
        assert_eq!(pieces, text);
        assert_eq!(
            decode_pieces(&TransferEncoding::Base64, text.as_bytes(), 5).unwrap(),
            &data[..len]
        );
    }
    // Characters outside the alphabet are ignored (§6.8).
    let mut decoder = base64::Decoder::new();
    let mut out = Vec::new();
    decoder.decode(b" Zm9\r\n-v!Yg=\n=\r\n", &mut out).unwrap();
    assert_eq!(decoder.ignored(), 2);
    decoder.finish().unwrap();
    assert_eq!(out, b"foob");
    for (text, error) in [
        ("Zg", DecodeError::Truncated),
        ("Zg=", DecodeError::Truncated),
        ("Zm8", DecodeError::Truncated),
        ("Z", DecodeError::Truncated),
        ("=", DecodeError::InvalidPadding),
        ("Z===", DecodeError::InvalidPadding),
        ("Zm9v=", DecodeError::InvalidPadding),
        ("Zg===", DecodeError::InvalidPadding),
        ("Zm8==", DecodeError::InvalidPadding),
        ("Zg==Zg==", DecodeError::InvalidPadding),
        ("Zh==", DecodeError::InvalidPadding),
        ("Zm9=", DecodeError::InvalidPadding),
    ] {
        assert_eq!(base64::decode(text.as_bytes()), Err(error), "{text}");
    }
}

#[test]
fn identity_and_unknown_encodings_pass_data() {
    for encoding in [
        TransferEncoding::Binary,
        TransferEncoding::Unknown(String::from("x")),
    ] {
        assert_eq!(
            decode_pieces(&encoding, b"a=\0\xff", 2).unwrap(),
            b"a=\0\xff"
        );
    }
}
