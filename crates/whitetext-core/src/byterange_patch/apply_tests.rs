use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::{HeaderMap, HeaderName};

const DIGITS: &[u8] = b"0123456789\r\n";

fn formats() -> [Format; 3] {
    [
        Format::Message,
        Format::Multipart(Boundary::new("B").unwrap()),
        Format::Binary,
    ]
}

fn offset_target(offset: u64, complete: Option<u64>, length: Option<u64>) -> Target {
    Target::Offset {
        start: ContentOffset { offset, complete },
        length,
    }
}

fn apply(parts: Vec<PatchPart>, limits: ApplyLimits) -> Result<Vec<u8>, ApplyError> {
    Patch::from(parts).apply(DIGITS, &limits)
}

#[test]
fn patches_round_trip() {
    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    let open = |data: &[u8]| PatchPart {
        headers: HeaderMap::new(),
        target: offset_target(4, Some(400), None),
        data: data.to_vec(),
    };
    let parts = [
        PatchPart::write(2, "wxyz", Some(12)).with_headers(headers),
        PatchPart::write(2, "", None),
        PatchPart::set_length(7),
        open(b"\r\n\r\n--"),
        open(b""),
        PatchPart::write(0, vec![b'x'; 300], None),
    ];
    for format in formats() {
        for part in &parts {
            let patch = Patch::from(vec![part.clone()]);
            let content = patch.encode(format.clone()).unwrap();
            let read = Patch::parse(&format, &content, Limits::default()).unwrap();
            assert_eq!(read.parts.len(), 1);
            assert_eq!(read.parts[0].target, part.target);
            assert_eq!(read.parts[0].data, part.data);
            let content_type = read.parts[0].headers.get("content-type");
            assert_eq!(content_type, part.headers.get("content-type"));
        }
        let patch = Patch::from(parts.to_vec());
        let encoded = patch.encode(format.clone());
        if format == Format::Message {
            assert_eq!(encoded, Err(WriteError::SecondPart));
            continue;
        }
        let read = Patch::parse(&format, &encoded.unwrap(), Limits::default()).unwrap();
        let same = |a: &PatchPart, b: &PatchPart| a.target == b.target && a.data == b.data;
        assert!(read.parts.iter().zip(&parts).all(|(a, b)| same(a, b)));
        assert_eq!(read.parts.len(), parts.len());
    }
}

#[test]
fn writes_the_formats() {
    let patch = Patch::from(vec![PatchPart::write(2, "ab", Some(9))]);
    let [message, multipart, binary] = formats().map(|format| patch.encode(format).unwrap());
    assert_eq!(
        String::from_utf8(message).unwrap(),
        "Content-Range: bytes 2-3/9\r\nContent-Length: 2\r\n\r\nab"
    );
    assert_eq!(
        String::from_utf8(multipart).unwrap(),
        "--B\r\nContent-Range: bytes 2-3/9\r\nContent-Length: 2\r\n\r\nab\r\n--B--\r\n"
    );
    assert_eq!(
        binary,
        b"\x08\x2b\x0dcontent-range\x0bbytes 2-3/9\x0econtent-length\x012\x02ab"
    );

    let mut out = Vec::new();
    let mut writer = Writer::new(Format::Binary);
    let target = offset_target(0, None, None);
    writer.part(&HeaderMap::new(), &target, &mut out).unwrap();
    for data in ["ab", "", "c"] {
        writer.data(data.as_bytes(), &mut out).unwrap();
    }
    writer.finish(&mut out).unwrap();
    assert_eq!(out, b"\x0a\x0econtent-offset\x010\x00\x02ab\x01c\x00");
}

#[test]
fn writer_refuses() {
    let range = |start, end| Target::Range {
        range: start..end,
        complete: None,
    };
    for format in formats() {
        let mut out = Vec::new();
        let mut writer = Writer::new(format.clone());
        assert_eq!(writer.data(b"a", &mut out), Err(WriteError::NoPart));
        assert_eq!(
            writer.clone().finish(&mut out),
            Err(WriteError::NoPart),
            "{format:?}"
        );
        let none = HeaderMap::new();
        assert_eq!(
            writer.part(&none, &range(3, 3), &mut out),
            Err(WriteError::Target)
        );
        assert_eq!(out, b"");

        writer.part(&none, &range(3, 5), &mut out).unwrap();
        writer.data(b"a", &mut out).unwrap();
        let before = out.clone();
        assert_eq!(writer.data(b"bc", &mut out), Err(WriteError::Length));
        assert_eq!(
            writer.clone().finish(&mut out),
            Err(WriteError::Length),
            "{format:?}"
        );
        assert!(writer.part(&none, &range(3, 5), &mut out).is_err());
        assert_eq!(out, before);
        writer.data(b"b", &mut out).unwrap();
        writer.finish(&mut out).unwrap();

        // No more than the document has room for.
        let mut writer = Writer::new(format);
        let target = offset_target(3, Some(5), None);
        writer.part(&none, &target, &mut out).unwrap();
        assert_eq!(writer.data(b"abc", &mut out), Err(WriteError::Length));
        writer.data(b"a", &mut out).unwrap();
        writer.finish(&mut out).unwrap();
    }
    let mut headers = HeaderMap::new();
    headers.append(HeaderName::CONTENT_TYPE, HeaderValue::from_static(" a/b"));
    let part = PatchPart::write(0, "a", None).with_headers(headers);
    assert_eq!(
        Patch::from(vec![part]).encode(Format::Binary),
        Err(WriteError::Field)
    );
    assert_eq!(
        Patch::default().encode(Format::Binary),
        Err(WriteError::NoPart)
    );
}

#[test]
fn applies_parts_in_order() {
    let limits = ApplyLimits::default();
    for (parts, expected) in [
        // §2, §3.1 and an append.
        (
            vec![PatchPart::write(2, "wxyz", Some(12))],
            "01wxyz6789\r\n",
        ),
        (
            vec![
                PatchPart::write(0, "ab", None),
                PatchPart::write(1, "cd", None),
            ],
            "acd3456789\r\n",
        ),
        (vec![PatchPart::write(10, "abc", None)], "0123456789abc"),
        (vec![PatchPart::write(12, "a", None)], "0123456789\r\na"),
        (vec![PatchPart::write(12, "", None)], "0123456789\r\n"),
        (vec![PatchPart::set_length(3)], "012"),
        (vec![PatchPart::set_length(12)], "0123456789\r\n"),
        (
            vec![PatchPart::set_length(3), PatchPart::write(3, "x", Some(4))],
            "012x",
        ),
        // A complete length does not change the document.
        (vec![PatchPart::write(0, "a", Some(2))], "a123456789\r\n"),
        (vec![PatchPart::write(0, "a", Some(99))], "a123456789\r\n"),
        (vec![], "0123456789\r\n"),
    ] {
        let changed = apply(parts, limits).unwrap();
        assert_eq!(core::str::from_utf8(&changed), Ok(expected));
    }
}

#[test]
fn refuses_gaps() {
    let limits = ApplyLimits::default();
    for (part, length) in [
        (PatchPart::write(13, "a", None), 12),
        (PatchPart::write(13, "", None), 12),
        (PatchPart::set_length(13), 12),
    ] {
        let error = ApplyError::Gap { length };
        assert_eq!(apply(vec![part], limits), Err(error));
        assert_eq!(error.status().as_u16(), 409);
    }
    let parts = vec![PatchPart::set_length(3), PatchPart::write(4, "a", None)];
    assert_eq!(apply(parts, limits), Err(ApplyError::Gap { length: 3 }));

    let limits = ApplyLimits {
        max_fill: 3,
        ..limits
    };
    let fill = |parts| apply(parts, limits).map(|changed| changed[12..].to_vec());
    let write = |offset| PatchPart::write(offset, "a", None);
    assert_eq!(fill(vec![write(15)]), Ok(b"\0\0\0a".to_vec()));
    assert_eq!(fill(vec![write(16)]), Err(ApplyError::TooMuchFill));
    assert_eq!(fill(vec![PatchPart::set_length(15)]), Ok(vec![0; 3]));
    assert_eq!(
        fill(vec![PatchPart::write(15, "", None)]),
        Ok(vec![]),
        "nothing to write"
    );
    // The limit is for all parts.
    let parts = |last| vec![PatchPart::set_length(14), write(15), write(last)];
    assert_eq!(fill(parts(16)), Ok(b"\0\0\0aa".to_vec()));
    assert_eq!(fill(parts(17)), Err(ApplyError::TooMuchFill));
    assert_eq!(ApplyError::TooMuchFill.status().as_u16(), 400);
}

#[test]
fn refuses_long_documents() {
    let limits = ApplyLimits {
        max_length: 14,
        max_fill: u64::MAX,
    };
    let open = |offset, complete, data: &str| PatchPart {
        headers: HeaderMap::new(),
        target: offset_target(offset, complete, None),
        data: data.into(),
    };
    assert_eq!(apply(vec![open(12, None, "ab")], limits).unwrap().len(), 14);
    for part in [
        open(12, None, "abc"),
        open(12, Some(15), "a"),
        PatchPart::write(12, "abc", None),
        PatchPart::write(0, "abc", Some(15)),
        PatchPart::set_length(15),
        PatchPart::set_length(u64::MAX),
        open(999_999_999_999_999, None, "a"),
    ] {
        assert_eq!(apply(vec![part], limits), Err(ApplyError::TooLong));
    }
    assert_eq!(ApplyError::TooLong.status().as_u16(), 400);

    // Without a limit, more than memory holds is refused all the same.
    let limits = ApplyLimits {
        max_length: u64::MAX,
        max_fill: u64::MAX,
    };
    let parts = vec![PatchPart::set_length(u64::MAX)];
    assert_eq!(apply(parts, limits), Err(ApplyError::TooLong));
}

#[test]
fn uploads_in_segments() {
    // §6.1, with the end given alone at last (§6).
    let mut upload = Resource::new(0, ApplyLimits::default());
    for start in [0, 200, 400] {
        let target = Target::Range {
            range: start..start + 200,
            complete: Some(600),
        };
        assert_eq!(upload.part(&target), Ok(Step::Write { offset: start }));
        assert!(!upload.is_complete());
        upload.write(150).unwrap();
        assert_eq!(
            (upload.length(), upload.position()),
            (start + 150, start + 150)
        );
        upload.write(50).unwrap();
    }
    assert!(upload.is_complete());
    assert_eq!(upload.complete_length(), Some(600));

    let mut upload = Resource::new(900, ApplyLimits::default());
    let end = Target::Length(1000);
    assert_eq!(upload.part(&end), Err(ApplyError::Gap { length: 900 }));
    upload.part(&offset_target(900, None, None)).unwrap();
    upload.write(100).unwrap();
    assert!(!upload.is_complete());
    assert_eq!(upload.part(&end), Ok(Step::SetLength(1000)));
    assert!(upload.is_complete());
}

#[test]
fn checks_parts_made_by_hand() {
    let limits = ApplyLimits {
        max_fill: u64::MAX,
        ..ApplyLimits::default()
    };
    let part = |range, data: &str| {
        let mut part = PatchPart::write(0, data, None);
        part.target = Target::Range {
            range,
            complete: None,
        };
        Patch::from(vec![part]).apply(b"0123", &limits)
    };
    assert_eq!(part(0..2, "abc"), Err(ApplyError::Length));
    assert_eq!(part(0..2, ""), Err(ApplyError::Length));
    assert_eq!(part(0..2, "ab").unwrap(), b"ab23");
    // More than there is memory for.
    let long = Patch::from(vec![PatchPart::set_length(1 << 62)]);
    assert_eq!(long.apply(b"0123", &limits), Err(ApplyError::TooLong));
}
