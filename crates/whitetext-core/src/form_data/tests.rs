use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::header::{HeaderMap, HeaderName, HeaderValue};
use crate::media_type::MediaType;
use crate::mime::{DecodeError, EntityError, parse_headers};
use crate::multipart::{self, Boundary};

fn media(text: &str) -> MediaType {
    text.parse().unwrap()
}

fn form_type(boundary: &str) -> MediaType {
    media("multipart/form-data")
        .with_param("boundary", boundary)
        .unwrap()
}

/// Parses `body` whole and in pieces, which must agree.
fn parse_with(boundary: &str, body: &[u8], limits: Limits) -> Result<Form, Error> {
    let media_type = form_type(boundary);
    let whole = Form::parse(&media_type, body, limits);
    for size in [1, 3, 50] {
        let mut parser = Parser::new(&media_type, limits).unwrap();
        let mut form = Form::new();
        let mut open = false;
        let mut run = || {
            for piece in body.chunks(size) {
                parser.push(piece);
                while let Some(event) = parser.next()? {
                    match event {
                        Event::Field(head) => {
                            assert!(!core::mem::replace(&mut open, true));
                            form.fields.push(Field {
                                head,
                                data: Vec::new(),
                            });
                        }
                        Event::Data(data) => {
                            assert!(open && !data.is_empty());
                            form.fields.last_mut().unwrap().data.extend(data);
                        }
                        Event::FieldEnd => assert!(core::mem::replace(&mut open, false)),
                        Event::End => assert!(!open),
                    }
                }
            }
            parser.finish()
        };
        let result = run();
        if let Err(error) = &result {
            assert_eq!(parser.finish().as_ref(), Err(error));
        }
        assert_eq!(result.map(|()| form), whole, "{size}");
    }
    whole
}

fn parse(body: &str) -> Result<Form, Error> {
    parse_with("AaB03x", body.as_bytes(), Limits::default())
}

fn head(section: &str) -> Result<FieldHead, Error> {
    FieldHead::from_headers(&parse_headers(section.as_bytes(), 16).unwrap())
}

fn disposition(value: &str) -> Result<FieldHead, Error> {
    head(&format!("Content-Disposition: {value}\r\n"))
}

#[test]
fn fields_and_files() {
    let form = parse(
        "--AaB03x\r\n\
         Content-Disposition: form-data; name=\"user\"\r\n\
         \r\n\
         Joe\r\n\
         --AaB03x\r\n\
         content-disposition: Form-Data; Name=file; FileName=\"a b.txt\"\r\n\
         content-type: text/html;charset=utf-8\r\n\
         X-Other: ignored\r\n\
         \r\n\
         one\r\n\r\n\
         --AaB03x\r\n\
         Content-Disposition: form-data; name=\"file\"; filename=\"\"\r\n\
         Content-Type: application/octet-stream\r\n\
         \r\n\
         \r\n\
         --AaB03x--\r\n",
    )
    .unwrap();
    assert_eq!(form.fields.len(), 3);
    let user = form.get("user").unwrap();
    assert!(!user.head.is_file());
    assert_eq!(user.head.media_type().essence(), "text/plain");
    assert_eq!(user.head.declared_media_type(), None);
    assert_eq!(user.to_text().unwrap(), "Joe");
    let files: Vec<_> = form.get_all("file").collect();
    assert_eq!(files[0].head.filename(), Some("a b.txt"));
    assert_eq!(files[0].head.media_type(), media("text/html;charset=utf-8"));
    assert_eq!(files[0].data, b"one\r\n");
    // An empty file name, as browsers send without a selected file.
    assert!(files[1].head.is_file());
    assert_eq!(files[1].head.filename(), Some(""));
    assert_eq!(files[1].head.safe_filename(), None);
    assert!(form.get("other").is_none());
}

/// RFC 7578 §4.5: a transfer encoding that senders should no longer use.
#[test]
fn transfer_encodings() {
    let field = |encoding: &str, data: &str| {
        parse(&format!(
            "--AaB03x\r\n\
             content-disposition: form-data; name=\"field1\"\r\n\
             content-type: text/plain;charset=UTF-8\r\n\
             content-transfer-encoding: {encoding}\r\n\
             \r\n\
             {data}\r\n\
             --AaB03x--"
        ))
        .map(|form| form.fields.into_iter().next().unwrap())
    };
    let euro = field("quoted-printable", "Joe owes =E2=82=AC100.").unwrap();
    assert_eq!(euro.to_text().unwrap(), "Joe owes \u{20ac}100.");
    assert_eq!(field("base64", "Sm9l\r\n").unwrap().data, b"Joe");
    assert_eq!(field("binary", "=E2").unwrap().data, b"=E2");
    let unknown = field("x-uu", "=E2").unwrap();
    assert_eq!(unknown.data, b"=E2");
    assert_eq!(unknown.to_text(), None);
    assert_eq!(
        unknown.head.media_type().essence(),
        MediaType::APPLICATION_OCTET_STREAM
    );
    assert_eq!(
        field("base64", "Sm9"),
        Err(Error::Encoding(DecodeError::Truncated))
    );
    assert_eq!(
        field("quoted-printable", "=zz"),
        Err(Error::Encoding(DecodeError::InvalidEscape))
    );
}

/// RFC 7578 §4.6.
#[test]
fn default_charset() {
    let body = |charset: &str| {
        let mut body = format!(
            "--AaB03x\r\ncontent-disposition: form-data; name=\"_charset_\"\r\n\r\n{charset}\r\n\
             --AaB03x\r\ncontent-disposition: form-data; name=\"a\"\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(
            b"\xe9\r\n--AaB03x\r\ncontent-disposition: form-data; name=\"b\"\r\n\
              content-type: text/plain; charset=utf-8\r\n\r\n\xc3\xa9\r\n--AaB03x--",
        );
        body
    };
    let latin = parse_with("AaB03x", &body("iso-8859-1"), Limits::default()).unwrap();
    assert_eq!(latin.charset(), Some("iso-8859-1"));
    assert_eq!(latin.text_of("a").unwrap(), "\u{e9}");
    // The charset of the field itself counts more.
    assert_eq!(latin.text_of("b").unwrap(), "\u{e9}");
    assert_eq!(latin.get("a").unwrap().to_text(), None);
    let other = parse_with("AaB03x", &body("shift_jis"), Limits::default()).unwrap();
    assert_eq!(other.text_of("a"), None);
    assert_eq!(Form::new().charset(), None);
}

/// RFC 7578 §4.3: several files of one field, the way of RFC 2388.
#[test]
fn mixed_files() {
    let body = "--AaB03x\r\n\
         content-disposition: form-data; name=\"pics\"\r\n\
         Content-type: multipart/mixed; boundary=BbC04y\r\n\
         \r\n\
         --BbC04y\r\n\
         Content-disposition: attachment; filename=\"file1.txt\"\r\n\
         \r\n\
         one\r\n\
         --BbC04y\r\n\
         Content-disposition: file; filename=\"file2.gif\"\r\n\
         Content-type: image/gif\r\n\
         Content-Transfer-Encoding: base64\r\n\
         \r\n\
         dHdv\r\n\
         --BbC04y--\r\n\
         --AaB03x\r\n\
         content-disposition: form-data; name=\"last\"\r\n\
         \r\n\
         x\r\n\
         --AaB03x--";
    let form = parse(body).unwrap();
    let summary: Vec<_> = form
        .fields
        .iter()
        .map(|field| {
            (
                field.head.name().unwrap(),
                field.head.filename(),
                field.data.as_slice(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("pics", Some("file1.txt"), &b"one"[..]),
            ("pics", Some("file2.gif"), b"two"),
            ("last", None, b"x"),
        ]
    );

    let limits = |max_parts, mixed_files| Limits {
        multipart: multipart::Limits {
            max_parts,
            ..multipart::Limits::default()
        },
        mixed_files,
    };
    assert_eq!(
        parse_with("AaB03x", body.as_bytes(), limits(3, true)).as_ref(),
        Ok(&form)
    );
    assert_eq!(
        parse_with("AaB03x", body.as_bytes(), limits(2, true)),
        Err(Error::Multipart(multipart::Error::TooManyParts))
    );
    let whole = parse_with("AaB03x", body.as_bytes(), limits(2, false)).unwrap();
    assert_eq!(whole.fields.len(), 2);
    assert!(whole.fields[0].data.starts_with(b"--BbC04y"));

    // A body inside that is cut short, or without a boundary.
    assert_eq!(
        parse(&body.replace("--BbC04y--\r\n", "")),
        Err(Error::Multipart(multipart::Error::Truncated))
    );
    assert_eq!(
        parse(&body.replace("; boundary=BbC04y", "")),
        Err(Error::InvalidBoundary)
    );
    // Only files, and at least one, belong there.
    for other in [
        "attachment",
        "file; name=\"admin\"; filename=x",
        "form-data; filename=x",
        "form-data; name=\"admin\"",
    ] {
        let body = body.replace("attachment; filename=\"file1.txt\"", other);
        assert_eq!(parse(&body), Err(Error::InvalidDisposition), "{other}");
    }
    let (head, rest) = body.split_once("--BbC04y").unwrap();
    let (_, rest) = rest.split_once("--BbC04y--").unwrap();
    let empty = format!("{head}--BbC04y--{rest}");
    assert_eq!(parse(&empty), Err(Error::NoFiles));
    // A file that is `multipart/mixed` itself is a file.
    let file = parse(&body.replace("name=\"pics\"", "name=\"pics\"; filename=mail")).unwrap();
    assert_eq!(file.fields.len(), 2);
    assert_eq!(file.fields[0].head.filename(), Some("mail"));
}

#[test]
fn dispositions() {
    for (value, name, filename) in [
        ("form-data; name=a", "a", None),
        ("form-data;name=\"a\";;", "a", None),
        ("form-data; name=\"\"", "", None),
        ("form-data; name=\"a;b=c\" ; x=y", "a;b=c", None),
        (r#"form-data; name="a\"b\\c""#, r#"a"b\c"#, None),
        // Old browsers send whole paths, without escapes.
        (
            r#"form-data; name=f; filename="C:\dir\new.txt""#,
            "f",
            Some(r"C:\dir\new.txt"),
        ),
        (
            "form-data; name=f; filename=\"%22.txt\"",
            "f",
            Some("%22.txt"),
        ),
        (
            "form-data; name=\"\u{e9}\"; filename=\"\u{20ac}\"",
            "\u{e9}",
            Some("\u{20ac}"),
        ),
        // `filename*` must not be used; it marks a file all the same.
        (
            "form-data; name=f; filename=a; filename*=UTF-8''b",
            "f",
            Some("a"),
        ),
        (
            "form-data; name=f; filename*=UTF-8''%E2%82%AC",
            "f",
            Some("\u{20ac}"),
        ),
    ] {
        let head = disposition(value).unwrap();
        assert_eq!(
            (head.name(), head.filename()),
            (Some(name), filename),
            "{value}"
        );
    }
    let both = |extended: &str| {
        let value = format!("form-data; name=f; filename=a; filename*={extended}");
        disposition(&value).map(|head| head.extended_filename().map(String::from))
    };
    assert_eq!(both("UTF-8''%E2%82%AC"), Ok(Some("\u{20ac}".into())));
    assert_eq!(both("b"), Err(Error::InvalidDisposition));
    let alone = disposition("form-data; name=f; filename*=UTF-8''b").unwrap();
    assert_eq!(alone.extended_filename(), None);
    for bad in [
        "",
        "form-data",
        "form-data; filename=a",
        "attachment; name=a",
        "form-data; name",
        "form-data; name=",
        "form-data; name=\"a",
        "form-data; name=\"a\\\"",
        "form-data; name=a b",
        "form-data; name=a; name=b",
        "form-data; name=a; NAME=a",
        "form-data; name=a; filename=b; filename=c",
        "form-data; name=a; filename*=b",
        "form-data; name=a; filename*0=b",
        "form-data; name=a; filename=b; filename*1*=c",
        "form-data, name=a",
    ] {
        assert_eq!(disposition(bad), Err(Error::InvalidDisposition), "{bad}");
    }
    assert_eq!(head(""), Err(Error::InvalidDisposition));
    let line = "Content-Disposition: form-data; name=a\r\n";
    assert_eq!(head(&line.repeat(2)), Err(Error::InvalidDisposition));
    assert_eq!(
        head(&format!("{line}Content-Type: a/b\r\nContent-Type: a/b\r\n")),
        Err(Error::Entity(EntityError::Repeated(
            HeaderName::CONTENT_TYPE
        )))
    );
    assert_eq!(
        head(&format!("{line}Content-Type: image/png junk\r\n")),
        Err(Error::InvalidMediaType)
    );
    // Names that are not UTF-8 are kept as bytes.
    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::CONTENT_DISPOSITION,
        HeaderValue::from_bytes(b"form-data; name=\"\xe9\"; filename=\"\xe8\"").unwrap(),
    );
    let latin = FieldHead::from_headers(&headers).unwrap();
    assert_eq!((latin.name(), latin.filename()), (None, None));
    assert_eq!(latin.name_bytes(), b"\xe9");
    assert_eq!(latin.filename_bytes(), Some(&b"\xe8"[..]));
    assert!(latin.is_file());
}

#[test]
fn file_names() {
    let safe = |filename| FieldHead::file("f", filename, media("a/b")).safe_filename();
    assert_eq!(safe("../../etc/passwd").as_deref(), Some("passwd"));
    assert_eq!(safe(r"C:\dir\a.txt").as_deref(), Some("a.txt"));
    assert_eq!(safe(".."), None);
    let decoded = |filename| FieldHead::file("f", filename, media("a/b")).decoded_filename();
    assert_eq!(decoded("a%20%22b%22.txt").as_deref(), Some("a \"b\".txt"));
    assert_eq!(decoded("100%.txt"), None);
    assert_eq!(decoded("%ff"), None);
}

#[test]
fn writes_heads() {
    let written = |head: FieldHead| {
        let headers = head.to_headers();
        String::from(
            headers
                .get(HeaderName::CONTENT_DISPOSITION)
                .unwrap()
                .to_str()
                .unwrap_or("not ASCII"),
        )
    };
    assert_eq!(written(FieldHead::text("a b")), "form-data; name=\"a b\"");
    // Nothing in a name ends the value or the line.
    assert_eq!(
        written(FieldHead::file("a\"b\r\nX: y", "c\\d\0\x7f", media("a/b"))),
        "form-data; name=\"a%22b%0D%0AX: y\"; filename=\"c\\\\d%00%7F\""
    );
    for (name, filename) in [
        ("a", "b"),
        ("", ""),
        ("a\\", "\\\\b"),
        ("\u{e9}", "\t%41;="),
    ] {
        let sent = FieldHead::file(name, filename, media("a/b;c=\"d e\""));
        let received = FieldHead::from_headers(&sent.to_headers()).unwrap();
        assert_eq!(received.name(), Some(name));
        assert_eq!(
            received.decoded_filename().unwrap(),
            filename.replace("%41", "A")
        );
        assert_eq!(received.media_type(), sent.media_type());
    }
}

#[test]
fn forms_round_trip() {
    let boundary = Boundary::new("AaB03x").unwrap();
    let form = Form::new()
        .text("a", "1")
        .text("a", "2\r\n--AaB03")
        .file(
            "f",
            "x.bin",
            media("application/octet-stream"),
            vec![0, 255],
        )
        .field(
            FieldHead::text("j").with_media_type(media("application/json")),
            "{}",
        );
    assert!(!form.contains(&boundary));
    let body = form.encode(&boundary).unwrap();
    assert_eq!(parse_with("AaB03x", &body, Limits::default()), Ok(form));
    assert!(Form::new().text("a", "--AaB03x").contains(&boundary));
    // A form without fields, as browsers send it.
    let inside = Form::new().text("a", "x\r\n--AaB03x--");
    assert_eq!(inside.encode(&boundary), None);
    let empty = Form::new().encode(&boundary).unwrap();
    assert_eq!(empty, b"--AaB03x--\r\n");
    assert_eq!(
        parse_with("AaB03x", &empty, Limits::default()),
        Ok(Form::new())
    );
}

#[test]
fn refuses_other_content() {
    let new = |text: &str| Parser::new(&media(text), Limits::default()).err();
    assert_eq!(new("multipart/mixed;boundary=a"), Some(Error::WrongType));
    assert_eq!(
        new("application/x-www-form-urlencoded"),
        Some(Error::WrongType)
    );
    assert_eq!(new("multipart/form-data"), Some(Error::InvalidBoundary));
    assert_eq!(new("Multipart/Form-Data; boundary=a"), None);
    assert_eq!(
        parse("--AaB03x\r\n\r\nx\r\n--AaB03x--"),
        Err(Error::InvalidDisposition)
    );
    assert_eq!(
        parse("--AaB03x\r\nContent-Disposition: form-data; name=a\r\n\r\nx"),
        Err(Error::Multipart(multipart::Error::Truncated))
    );
}

#[test]
fn decodes_text() {
    assert_eq!(decode_text(b"\xc3\xa9", "UTF-8").unwrap(), "\u{e9}");
    assert_eq!(
        decode_text(b"\xc3\xa9", "ISO-8859-1").unwrap(),
        "\u{c3}\u{a9}"
    );
    assert_eq!(decode_text(b"a", "US-ASCII").unwrap(), "a");
    assert_eq!(decode_text(b"\xc3\xa9", "us-ascii"), None);
    assert_eq!(decode_text(b"\xff", "utf-8"), None);
    assert_eq!(decode_text(b"a", "utf-16"), None);
}
