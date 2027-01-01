use alloc::vec::Vec;

use super::*;
use crate::prefer::{Prefer, Transaction};
use crate::{HeaderMap, HeaderName, StatusCode};

fn headers(lines: &[(&'static str, &'static str)]) -> HeaderMap {
    lines
        .iter()
        .map(|(name, value)| {
            (
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            )
        })
        .collect()
}

fn offset(offset: u64, complete: Option<u64>) -> ContentOffset {
    ContentOffset { offset, complete }
}

#[test]
fn content_offset_parses() {
    for (value, expected) in [
        ("0", offset(0, None)),
        (" 600 ", offset(600, None)),
        ("5;unit=bytes", offset(5, None)),
        ("5;unit=Bytes;x", offset(5, None)),
        ("5;complete-length=5", offset(5, Some(5))),
        ("5; unit=bytes; complete-length=1000", offset(5, Some(1000))),
        ("999999999999999", offset(999_999_999_999_999, None)),
    ] {
        assert_eq!(
            ContentOffset::parse(value.as_bytes()),
            Ok(expected),
            "{value}"
        );
        let written = expected.to_header_value().unwrap();
        assert_eq!(ContentOffset::parse(written.as_bytes()), Ok(expected));
    }
    assert_eq!(
        offset(5, Some(9)).to_header_value().unwrap(),
        "5;complete-length=9"
    );
    assert_eq!(offset(1_000_000_000_000_000, None).to_header_value(), None);
    assert_eq!(offset(0, Some(u64::MAX)).to_header_value(), None);
}

#[test]
fn content_offset_refuses() {
    for value in [
        "",
        "-1",
        "1.0",
        "a",
        "\"5\"",
        "5, 6",
        "1000000000000000",
        "5;unit=\"bytes\"",
        "5;unit",
        "5;complete-length=4",
        "5;complete-length=-1",
        "5;complete-length=9.5",
        "5;complete-length",
    ] {
        assert_eq!(
            ContentOffset::parse(value.as_bytes()),
            Err(InvalidContentOffset::Syntax),
            "{value}"
        );
    }
    assert_eq!(
        ContentOffset::parse(b"5;unit=lines"),
        Err(InvalidContentOffset::Unit)
    );
}

#[test]
fn targets_from_headers() {
    for (lines, target, length, complete) in [
        (
            &[("content-range", "bytes 2-5/12")][..],
            Target::Range {
                range: 2..6,
                complete: Some(12),
            },
            Some(4),
            Some(12),
        ),
        (
            &[("content-range", "bytes 0-0/*"), ("content-length", "1")],
            Target::Range {
                range: 0..1,
                complete: None,
            },
            Some(1),
            None,
        ),
        (
            &[("content-range", "bytes */1000")],
            Target::Length(1000),
            Some(0),
            Some(1000),
        ),
        (
            &[("content-range", "bytes */0"), ("content-length", "0")],
            Target::Length(0),
            Some(0),
            Some(0),
        ),
        (
            &[("content-offset", "7")],
            Target::Offset {
                start: offset(7, None),
                length: None,
            },
            None,
            None,
        ),
        (
            &[
                ("content-offset", "7;complete-length=9"),
                ("content-length", "2"),
            ],
            Target::Offset {
                start: offset(7, Some(9)),
                length: Some(2),
            },
            Some(2),
            Some(9),
        ),
    ] {
        let mut fields = headers(lines);
        assert_eq!(Target::from_headers(&fields), Ok(target.clone()));
        assert_eq!((target.length(), target.complete()), (length, complete));
        // Written over what is there, and alone.
        target.write_headers(&mut fields).unwrap();
        assert_eq!(Target::from_headers(&fields), Ok(target.clone()));
        let mut fields = headers(&[
            ("content-offset", "99"),
            ("content-type", "text/plain"),
            ("content-length", "99"),
            ("content-range", "bytes 1-1/*"),
        ]);
        target.write_headers(&mut fields).unwrap();
        assert_eq!(Target::from_headers(&fields), Ok(target));
        assert_eq!(fields.get("content-type").unwrap(), "text/plain");
    }
}

#[test]
fn targets_refused() {
    for (lines, error, status) in [
        (&[][..], TargetError::Missing, 422),
        (&[("content-length", "5")], TargetError::Missing, 422),
        (&[("content-range", "lines 2-5/12")], TargetError::Unit, 422),
        (
            &[("content-offset", "1;unit=lines")],
            TargetError::Unit,
            422,
        ),
        (
            &[("content-range", "bytes 5-2/12")],
            TargetError::Invalid,
            400,
        ),
        (
            &[("content-range", "bytes 2-12/12")],
            TargetError::Invalid,
            400,
        ),
        (&[("content-range", "bytes=2-5")], TargetError::Invalid, 400),
        (&[("content-range", "")], TargetError::Invalid, 400),
        (
            &[("content-range", "bytes 0-18446744073709551615/*")],
            TargetError::Invalid,
            400,
        ),
        (&[("content-offset", "x")], TargetError::Invalid, 400),
        (
            &[("content-range", "bytes 2-5/12"), ("content-offset", "2")],
            TargetError::Invalid,
            400,
        ),
        (
            &[
                ("content-range", "bytes 2-5/12"),
                ("content-range", "bytes 2-5/12"),
            ],
            TargetError::Invalid,
            400,
        ),
        (
            &[("content-range", "bytes 2-5/12"), ("content-length", "5")],
            TargetError::LengthMismatch,
            400,
        ),
        (
            &[("content-range", "bytes */12"), ("content-length", "1")],
            TargetError::LengthMismatch,
            400,
        ),
        (
            &[("content-range", "bytes 2-5/12"), ("content-length", "+4")],
            TargetError::Invalid,
            400,
        ),
        (
            &[("content-offset", "2"), ("content-length", "")],
            TargetError::Invalid,
            400,
        ),
        (
            &[
                ("content-offset", "2"),
                ("content-length", "18446744073709551616"),
            ],
            TargetError::Invalid,
            400,
        ),
        (
            &[
                ("content-offset", "2"),
                ("content-length", "18446744073709551615"),
            ],
            TargetError::Invalid,
            400,
        ),
        (
            &[
                ("content-offset", "2;complete-length=5"),
                ("content-length", "4"),
            ],
            TargetError::Invalid,
            400,
        ),
    ] {
        assert_eq!(
            Target::from_headers(&headers(lines)),
            Err(error),
            "{lines:?}"
        );
        assert_eq!(error.status().as_u16(), status);
    }
}

#[test]
fn targets_that_cannot_be_written() {
    let mut fields = headers(&[("content-range", "bytes 1-1/*")]);
    let before = fields.clone();
    #[allow(clippy::reversed_empty_ranges)]
    for target in [
        Target::Range {
            range: 5..5,
            complete: None,
        },
        Target::Range {
            range: 5..2,
            complete: None,
        },
        Target::Range {
            range: 5..9,
            complete: Some(8),
        },
        Target::Offset {
            start: offset(u64::MAX, None),
            length: None,
        },
        Target::Offset {
            start: offset(5, Some(8)),
            length: Some(4),
        },
        Target::Offset {
            start: offset(5, None),
            length: Some(u64::MAX),
        },
    ] {
        assert_eq!(target.write_headers(&mut fields), Err(TargetError::Invalid));
        assert_eq!(fields, before);
    }
}

#[test]
fn formats() {
    let boundary = Boundary::new("THIS STRING SEPARATES").unwrap();
    for (format, content_type) in [
        (Format::Message, "message/byterange"),
        (
            Format::Multipart(boundary),
            "multipart/byteranges; boundary=\"THIS STRING SEPARATES\"",
        ),
        (Format::Binary, "application/byteranges"),
    ] {
        assert_eq!(format.content_type(), content_type);
        let media_type = MediaType::parse(content_type.as_bytes()).unwrap();
        assert_eq!(Format::from_media_type(&media_type), Some(format.clone()));
        let accept = crate::patch::AcceptPatch::parse(ACCEPT_PATCH.as_bytes()).unwrap();
        assert!(accept.accepts(content_type.as_bytes()));
        assert!(content_type.starts_with(format.essence()));
    }
    for other in [
        "multipart/byteranges",
        "multipart/byteranges; boundary=\"a@b\"",
        "multipart/mixed; boundary=a",
        "message/http",
        "application/octet-stream",
    ] {
        let media_type = MediaType::parse(other.as_bytes()).unwrap();
        assert_eq!(Format::from_media_type(&media_type), None, "{other}");
    }
}

#[test]
fn transaction_preference() {
    let transaction = |line: &str| Prefer::parse([line.as_bytes()]).transaction();
    assert_eq!(transaction("transaction=atomic"), Some(Transaction::Atomic));
    assert_eq!(
        transaction("return=minimal, Transaction=\"persist\""),
        Some(Transaction::Persist)
    );
    for other in ["", "transaction", "transaction=Persist", "transaction=x"] {
        assert_eq!(transaction(other), None, "{other}");
    }
    let applied: Vec<u8> = crate::prefer::applied_value(&[(
        crate::prefer::TRANSACTION,
        Some(Transaction::Persist.as_str()),
    )])
    .unwrap();
    assert_eq!(applied, b"transaction=persist");
}

#[test]
fn errors_have_a_status() {
    assert_eq!(Error::NoParts.status(), StatusCode::UNPROCESSABLE_CONTENT);
    assert_eq!(Error::TooManyParts.status(), StatusCode::CONTENT_TOO_LARGE);
    assert_eq!(Error::MissingData.status(), StatusCode::BAD_REQUEST);
}
