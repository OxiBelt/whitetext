//! `form_data`: forms in `multipart/form-data` (RFC 7578).
//!
//! The input is a byte of limits, one of flags and four piece sizes, then
//! the body, whose boundary is `b`.

use whitetext_core::form_data::{Error, Event, Field, FieldHead, Form, Limits, Parser};
use whitetext_core::media_type::MediaType;
use whitetext_core::mime::TransferEncoding;
use whitetext_core::multipart::{self, Boundary};

use crate::input::Input;
use crate::{multipart_body, split};

/// The `form_data` fuzz target.
pub fn form_data(data: &[u8]) {
    let mut input = Input::new(data);
    let mut limits = Limits::default();
    limits.multipart = multipart_body::limits(input.byte());
    limits.mixed_files = !input.bool();
    let sizes = input.array::<4>();
    let body = input.rest();
    let media = MediaType::parse(b"multipart/form-data; boundary=b").unwrap();

    let whole = Form::parse(&media, body, limits);
    assert_eq!(parse(&media, limits, &split(body, &sizes)), whole);
    if !limits.mixed_files {
        flat(body, limits, &whole);
    }
    let Ok(form) = whole else {
        return;
    };
    assert!(form.fields.len() <= limits.multipart.max_parts);
    for field in &form.fields {
        check_field(&form, field);
    }
    round_trip(&form, limits);
}

/// The form that comes in `pieces`.
fn parse(media: &MediaType, limits: Limits, pieces: &[&[u8]]) -> Result<Form, Error> {
    let mut parser = Parser::new(media, limits)?;
    let mut form = Form::new();
    let mut open = false;
    for piece in pieces {
        parser.push(piece);
        loop {
            let event = parser.next();
            if let Err(error) = &event {
                assert_eq!(parser.next().as_ref(), Err(error));
                assert_eq!(parser.finish().as_ref(), Err(error));
            }
            let Some(event) = event? else {
                break;
            };
            match event {
                Event::Field(head) => {
                    assert!(!open);
                    open = true;
                    let data = Vec::new();
                    form.fields.push(Field { head, data });
                }
                Event::Data(data) => {
                    assert!(open && !data.is_empty());
                    form.fields.last_mut().unwrap().data.extend(data);
                }
                Event::FieldEnd => assert!(std::mem::take(&mut open)),
                Event::End => assert!(!open),
            }
        }
    }
    parser.finish()?;
    Ok(form)
}

/// Without files in `multipart/mixed` values, each part of the body is a
/// field.
fn flat(body: &[u8], limits: Limits, form: &Result<Form, Error>) {
    let boundary = Boundary::new("b").unwrap();
    let mut parser = multipart::Parser::new(&boundary, limits.multipart);
    parser.push(body);
    let mut parts = Vec::new();
    let result = loop {
        match parser.next() {
            Ok(Some(multipart::Event::Part(headers))) => parts.push((headers, Vec::new())),
            Ok(Some(multipart::Event::Data(data))) => parts.last_mut().unwrap().1.extend(data),
            Ok(Some(_)) => {}
            Ok(None) => break parser.finish(),
            Err(error) => break Err(error),
        }
    };
    match form {
        Ok(form) => {
            assert_eq!(result, Ok(()));
            assert_eq!(form.fields.len(), parts.len());
            for (field, (headers, data)) in form.fields.iter().zip(&parts) {
                assert_eq!(FieldHead::from_headers(headers).as_ref(), Ok(&field.head));
                let mut decoder = field.head.transfer_encoding().decoder();
                let mut decoded = Vec::new();
                decoder.decode(data, &mut decoded).unwrap();
                decoder.finish().unwrap();
                assert_eq!(field.data, decoded);
            }
        }
        Err(Error::Multipart(error)) => assert_eq!(result, Err(*error)),
        Err(_) => assert!(parts.iter().any(|(headers, data)| {
            FieldHead::from_headers(headers).map_or(true, |head| {
                let mut decoder = head.transfer_encoding().decoder();
                decoder.decode(data, &mut Vec::new()).is_err() || decoder.finish().is_err()
            })
        })),
    }
}

/// What a field says of itself is consistent, and a safe file name is safe.
fn check_field(form: &Form, field: &Field) {
    let head = &field.head;
    assert_eq!(head.is_file(), head.filename_bytes().is_some());
    if let Some(media) = head.declared_media_type() {
        assert_eq!(&head.media_type(), media);
    }
    if matches!(head.transfer_encoding(), TransferEncoding::Unknown(_)) {
        assert!(head.media_type().is("application/octet-stream"));
    }
    if let Some(name) = head.safe_filename() {
        assert!(!name.is_empty() && name != "." && name != "..");
        assert!(!name.contains(['/', '\\', ':', '\0']));
        assert!(!name.chars().any(char::is_control));
    }
    let _ = head.decoded_filename();
    if let Some(name) = head.name() {
        assert!(form.get(name).is_some());
        assert!(form.get_all(name).any(|other| other == field));
        let _ = form.text_of(name);
    }
}

/// A received form can be sent on: the content and types stay, and so do
/// the names but for the characters that are percent-encoded.
fn round_trip(form: &Form, limits: Limits) {
    let mut limits = limits;
    limits.multipart = multipart::Limits::default();
    // Quotes in names grow when they are written.
    limits.multipart.max_head_len = usize::MAX;
    let boundary = Boundary::new("another boundary").unwrap();
    let Some(body) = form.encode(&boundary) else {
        assert!(form.contains(&boundary));
        return;
    };
    let media = boundary.multipart_type("form-data").unwrap();
    let media = MediaType::parse(media.as_bytes()).unwrap();
    let sent = Form::parse(&media, &body, limits);
    // A value that is `multipart/mixed` is only kept as it is by those who
    // do not look for files in it.
    let nested = form
        .fields
        .iter()
        .any(|field| !field.head.is_file() && field.head.media_type().is("multipart/mixed"));
    if nested && limits.mixed_files {
        return;
    }
    let sent = sent.unwrap();
    assert_eq!(sent.fields.len(), form.fields.len());
    let encode = |name: &[u8]| {
        let mut out = Vec::new();
        for &b in name {
            match b {
                b'"' | 0..=0x1f | 0x7f => out.extend(format!("%{b:02X}").into_bytes()),
                _ => out.push(b),
            }
        }
        out
    };
    for (sent, field) in sent.fields.iter().zip(&form.fields) {
        assert_eq!(sent.data, field.data);
        assert_eq!(sent.head.media_type(), field.head.media_type());
        assert_eq!(sent.head.name_bytes(), encode(field.head.name_bytes()));
        assert_eq!(
            sent.head.filename_bytes().map(<[u8]>::to_vec),
            field.head.filename_bytes().map(encode)
        );
    }
}
