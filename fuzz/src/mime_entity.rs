//! `mime_entity`: the header fields of MIME entities and media type names
//! (RFC 2045, RFC 6838, RFC 6839), and the `message` types (RFC 2046
//! §5.2).
//!
//! The input is a selector byte, then a header section, a field value, a
//! message to cut into fragments, or an external body.

use whitetext_core::field::InvalidField;
use whitetext_core::media_type::{MAX_NAME_LEN, MediaType, Syntax, is_restricted_name};
use whitetext_core::mime::message::{ExternalBody, Message, Partial, reassemble};
use whitetext_core::mime::{
    ContentId, Entity, TransferEncoding, parse_content_type, parse_headers, parse_mime_version,
    write_headers,
};
use whitetext_core::{HeaderName, HeaderValue};

use crate::input::Input;

const MAX_FIELDS: usize = 8;

/// The `mime_entity` fuzz target.
pub fn mime_entity(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 5 {
        0 => header_section(input.rest()),
        1 => content_type(input.rest()),
        2 => fields(input.rest()),
        3 => fragments(&mut input),
        _ => external_body(&mut input),
    }
}

/// A section that parses is written so that it parses to the same fields,
/// and its entity keeps the rules of RFC 2045.
fn header_section(section: &[u8]) {
    let Ok(headers) = parse_headers(section, MAX_FIELDS) else {
        return;
    };
    assert!(headers.len() <= MAX_FIELDS);
    let mut written = Vec::new();
    write_headers(&headers, &mut written);
    assert_eq!(parse_headers(&written, MAX_FIELDS).as_ref(), Ok(&headers));

    let default = MediaType::parse(b"message/rfc822").unwrap();
    let Ok(entity) = Entity::from_headers(&headers, &default) else {
        return;
    };
    let encoding = entity.transfer_encoding();
    let declared = entity.declared_media_type();
    assert!(encoding.is_allowed_for(declared));
    // RFC 2045 §6.4. RFC 6532 §3.7 and RFC 6533 let the `message/global`
    // types have any encoding.
    let global = declared.type_() == "message"
        && matches!(
            declared.subtype(),
            "global"
                | "global-headers"
                | "global-delivery-status"
                | "global-disposition-notification"
        );
    if declared.is_composite() && !global {
        assert!(encoding.is_identity());
    }
    match encoding {
        TransferEncoding::Unknown(_) => {
            assert!(entity.media_type().is("application/octet-stream"));
        }
        _ => assert_eq!(&entity.media_type(), declared),
    }
    if !headers.contains(HeaderName::CONTENT_TYPE) {
        assert_eq!(declared, &default);
    }
}

/// A field that parses writes back to one that parses to the same type,
/// also as RFC 9110 has it, which allows less.
fn content_type(value: &[u8]) {
    let strict = MediaType::parse(value);
    let Ok(media) = parse_content_type(value) else {
        assert_eq!(strict, Err(InvalidField));
        return;
    };
    if let Ok(strict) = strict {
        assert_eq!(strict, media);
    }
    let written = media.to_header_value();
    assert_eq!(MediaType::parse(written.as_bytes()).as_ref(), Ok(&media));
    assert_eq!(parse_content_type(written.as_bytes()).as_ref(), Ok(&media));
    names(&media);
}

/// The parts of the names are what the RFCs say of them.
fn names(media: &MediaType) {
    let subtype = media.subtype();
    assert_eq!(media.essence(), format!("{}/{subtype}", media.type_()));
    match media.suffix() {
        Some(suffix) => {
            assert_eq!(subtype, format!("{}+{suffix}", media.subtype_base()));
            assert!(!suffix.contains('+') && !media.subtype_base().is_empty());
            assert_eq!(media.syntax(), Syntax::from_suffix(suffix));
            if let Some(syntax) = media.syntax() {
                assert_eq!(syntax.suffix(), suffix);
            }
        }
        None => assert_eq!(subtype, media.subtype_base()),
    }
    let restricted = |name: &str| {
        let mut bytes = name.bytes();
        name.len() <= MAX_NAME_LEN
            && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
            && bytes.all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
    };
    for name in [media.type_(), subtype] {
        assert_eq!(is_restricted_name(name), restricted(name));
    }
    assert_eq!(
        media.has_restricted_names(),
        restricted(media.type_()) && restricted(subtype)
    );
}

/// The smaller fields parse back from what is written of them.
fn fields(value: &[u8]) {
    if let Ok(id) = ContentId::parse(value) {
        assert_eq!(
            ContentId::parse(id.to_header_value().as_bytes()).as_ref(),
            Ok(&id)
        );
        assert_eq!(ContentId::new(id.as_str()).as_ref(), Ok(&id));
    }
    if let Ok(encoding) = TransferEncoding::parse(value) {
        let written = encoding.to_string();
        assert_eq!(TransferEncoding::parse(written.as_bytes()), Ok(encoding));
    }
    if let Ok((major, minor)) = parse_mime_version(value) {
        let written = format!("{major}.{minor}");
        assert_eq!(parse_mime_version(written.as_bytes()), Ok((major, minor)));
    }
}

/// A message cut into fragments is put together again, in any order, and
/// not if one is missing.
fn fragments(input: &mut Input<'_>) {
    let total = input.choose(5) + 1;
    let turn = input.choose(total);
    let cuts = input.array::<4>();
    let content = input.rest();

    let mut rest = content;
    let mut carriers = Vec::new();
    for number in 1..=total {
        let len = match cuts.get(number - 1) {
            Some(&len) if number < total => usize::from(len),
            _ => rest.len(),
        };
        let (piece, after) = rest.split_at(len.min(rest.len()));
        rest = after;
        // Only the last fragment must give the total.
        let of = if number == total || number % 2 == 0 {
            format!("; total={total}")
        } else {
            String::new()
        };
        let head = format!(
            "X-Carrier: {number}\r\nSubject: carrier\r\n\
             Content-Type: message/partial; id=\"a@b\"; number={number}{of}\r\n\r\n"
        );
        let carrier = [head.as_bytes(), piece].concat();
        carriers.push(Message::parse(&carrier, MAX_FIELDS).unwrap());
    }
    let last = carriers[total - 1].headers.get(HeaderName::CONTENT_TYPE);
    let last = parse_content_type(last.unwrap().as_bytes()).unwrap();
    let partial = Partial::from_media_type(&last).unwrap();
    assert_eq!(partial.total, u32::try_from(total).ok());

    carriers.rotate_left(turn);
    let whole = reassemble(carriers.clone(), MAX_FIELDS);
    match Message::parse(content, MAX_FIELDS) {
        Ok(inner) => {
            let whole = whole.unwrap();
            assert_eq!(whole.body, inner.body);
            assert_eq!(
                whole.headers.get("x-carrier"),
                Some(&HeaderValue::from_static("1"))
            );
            for name in ["subject", "content-type", "message-id"] {
                let name = HeaderName::from_static(name);
                assert!(
                    whole
                        .headers
                        .get_all(name.clone())
                        .eq(inner.headers.get_all(name))
                );
            }
        }
        Err(_) => assert!(whole.is_err()),
    }
    carriers.pop();
    assert!(reassemble(carriers, MAX_FIELDS).is_err());
}

/// What is read of an external body is what its fields say.
fn external_body(input: &mut Input<'_>) {
    let Ok(media) = parse_content_type(input.field()) else {
        return;
    };
    let content = input.rest();
    let _ = Partial::from_media_type(&media);
    let Ok(external) = ExternalBody::parse(&media, content, MAX_FIELDS) else {
        return;
    };
    assert!(media.is("message/external-body"));
    let access_type = external.param("access-type").and_then(|v| v.to_str());
    assert!(access_type.is_some_and(|v| v.eq_ignore_ascii_case(external.access_type())));
    assert_eq!(external.size().is_some(), external.param("size").is_some());
    let message = Message::parse(content, MAX_FIELDS).unwrap();
    assert_eq!(&message.headers, external.headers());
    assert_eq!(message.body, external.phantom_body());
}
