//! `byterange_patch`: byte range patches
//! (draft-ietf-httpapi-patch-byterange-05).
//!
//! The input is a format, a byte of limits, four piece sizes, limits for
//! applying, a document, then the content of a patch.

use whitetext_core::byterange_patch::{
    ApplyError, ApplyLimits, Error, Event, Format, Limits, Parser, Patch, PatchPart, Resource,
    Step, Target, WriteError,
};
use whitetext_core::media_type::MediaType;
use whitetext_core::multipart::Boundary;

use crate::input::Input;
use crate::multipart_body::limits;
use crate::split;

/// The `byterange_patch` fuzz target.
pub fn byterange_patch(data: &[u8]) {
    let mut input = Input::new(data);
    let format = format(input.byte());
    let limits = limits(input.byte());
    let sizes = input.array::<4>();
    let apply = ApplyLimits {
        max_length: u64::from(input.u16()),
        max_fill: u64::from(input.byte()),
    };
    let document = input.short_field();
    let content = input.rest();

    let whole = parse(&format, limits, &[content]);
    let pieces = split(content, &sizes);
    assert_eq!(parse(&format, limits, &pieces), whole);
    let (parts, result) = whole;
    let read = Patch::parse(&format, content, limits);
    assert_eq!(
        read.as_ref().map(|patch| &patch.parts),
        result.as_ref().map(|()| &parts)
    );
    for (at, part) in parts.iter().enumerate() {
        let complete = result.is_ok() || at + 1 < parts.len();
        check_length(part, complete);
    }
    if let Err(error) = result {
        // Either the content was cut short, or it can never be valid.
        assert_eq!(error.status().as_u16() / 100, 4);
        return;
    }
    let patch = Patch { parts };
    round_trip(&patch, limits);

    let applied = patch.apply(document, &apply);
    assert_eq!(applied, model(document, &patch, apply));
    let streamed = stream(&format, limits, &pieces, document, apply);
    assert_eq!(applied, streamed);
}

pub(crate) fn format(selector: u8) -> Format {
    let format = match selector % 3 {
        0 => Format::Message,
        1 => Format::Multipart(Boundary::new("b").unwrap()),
        _ => Format::Binary,
    };
    let content_type = format.content_type();
    let media_type = MediaType::parse(content_type.as_bytes()).unwrap();
    assert_eq!(Format::from_media_type(&media_type).as_ref(), Some(&format));
    format
}

/// The parts, the last one maybe without all its data, and the outcome of a
/// patch that comes in `pieces`.
fn parse(format: &Format, limits: Limits, pieces: &[&[u8]]) -> (Vec<PatchPart>, Result<(), Error>) {
    let mut parser = Parser::new(format, limits);
    let mut parts: Vec<PatchPart> = Vec::new();
    let mut open = false;
    let mut ended = false;
    for piece in pieces.iter().map(Some).chain([None]) {
        match piece {
            Some(piece) => parser.push(piece),
            None => parser.finish(),
        }
        loop {
            match parser.next() {
                Ok(None) => break,
                Err(error) => {
                    assert_eq!(parser.next(), Err(error));
                    assert!(!ended);
                    return (parts, Err(error));
                }
                Ok(Some(event)) => {
                    assert!(!ended, "an event after the end");
                    match event {
                        Event::Part(part) => {
                            assert!(!open && part.headers.len() <= limits.max_fields);
                            assert_eq!(
                                Target::from_headers(&part.headers).as_ref(),
                                Ok(&part.target)
                            );
                            open = true;
                            parts.push(PatchPart {
                                headers: part.headers,
                                target: part.target,
                                data: Vec::new(),
                            });
                        }
                        Event::Data(data) => {
                            assert!(open && !data.is_empty());
                            parts.last_mut().unwrap().data.extend(data);
                        }
                        Event::PartEnd => assert!(std::mem::take(&mut open)),
                        Event::End => {
                            assert!(!open && !parts.is_empty() && piece.is_none());
                            ended = true;
                        }
                    }
                }
            }
        }
    }
    assert!(ended, "neither an end nor an error");
    (parts, Ok(()))
}

/// A part has the data that its target takes, or less if it is not
/// `complete`.
fn check_length(part: &PatchPart, complete: bool) {
    let got = part.data.len() as u64;
    let (start, length) = match &part.target {
        Target::Range { range, .. } => (range.start, Some(range.end - range.start)),
        Target::Offset { start, length } => (start.offset, *length),
        Target::Length(_) => (0, Some(0)),
    };
    assert_eq!(part.target.length(), length);
    if let Some(length) = length {
        assert!(got == length || (got < length && !complete));
    }
    if let Some(intended) = part.target.complete() {
        assert!(start + got <= intended);
    }
}

/// A patch is written so that it parses to the same, in every format that
/// can carry it.
fn round_trip(patch: &Patch, limits: Limits) {
    let mut limits = limits;
    // Fields are written with a space that may not have been there, and
    // with those of the target.
    limits.max_head_len = usize::MAX;
    limits.max_fields = usize::MAX;
    for selector in 0..3 {
        let format = format(selector);
        if let Format::Multipart(boundary) = &format
            && patch
                .parts
                .iter()
                .any(|part| boundary.occurs_in(&part.data))
        {
            continue;
        }
        let content = match patch.encode(format.clone()) {
            Ok(content) => content,
            Err(WriteError::SecondPart) => {
                assert!(format == Format::Message && patch.parts.len() > 1);
                continue;
            }
            Err(error) => panic!("{error:?}"),
        };
        let read = Patch::parse(&format, &content, limits).unwrap();
        assert_eq!(read.parts.len(), patch.parts.len());
        for (read, part) in read.parts.iter().zip(&patch.parts) {
            assert_eq!((&read.target, &read.data), (&part.target, &part.data));
            for (name, value) in part.headers.iter() {
                // The target's own are written again, in one way.
                let own = ["content-range", "content-offset", "content-length"];
                if !own.contains(&name.as_str()) {
                    assert!(read.headers.get_all(name).any(|other| other == value));
                }
            }
        }
    }
}

/// Applies a patch byte by byte.
fn model(document: &[u8], patch: &Patch, limits: ApplyLimits) -> Result<Vec<u8>, ApplyError> {
    let mut document = document.to_vec();
    let mut filled = 0;
    for part in &patch.parts {
        let data = part.data.len() as u64;
        let (start, known) = match &part.target {
            Target::Range { range, .. } => (range.start, data),
            Target::Offset { start, length } => (start.offset, length.unwrap_or(0)),
            Target::Length(length) => (*length, 0),
        };
        let intended = part.target.complete().unwrap_or(0);
        if start.saturating_add(known).max(intended) > limits.max_length {
            return Err(ApplyError::TooLong);
        }
        let length = document.len() as u64;
        let gap = start.saturating_sub(length);
        if gap > 0 && limits.max_fill == 0 {
            return Err(ApplyError::Gap { length });
        }
        if filled + gap > limits.max_fill {
            return Err(ApplyError::TooMuchFill);
        }
        if start.saturating_add(data) > limits.max_length {
            return Err(ApplyError::TooLong);
        }
        let start = usize::try_from(start).unwrap();
        let sets_length = matches!(part.target, Target::Length(_));
        if sets_length || data > 0 {
            filled += gap;
            while document.len() < start {
                document.push(0);
            }
        }
        if sets_length {
            document.truncate(start);
        }
        for (at, byte) in part.data.iter().enumerate() {
            match document.get_mut(start + at) {
                Some(old) => *old = *byte,
                None => document.push(*byte),
            }
        }
    }
    Ok(document)
}

/// Applies a valid patch as its data arrives.
fn stream(
    format: &Format,
    limits: Limits,
    pieces: &[&[u8]],
    document: &[u8],
    apply: ApplyLimits,
) -> Result<Vec<u8>, ApplyError> {
    let mut document = document.to_vec();
    let mut resource = Resource::new(document.len() as u64, apply);
    let mut parser = Parser::new(format, limits);
    for piece in pieces.iter().map(Some).chain([None]) {
        match piece {
            Some(piece) => parser.push(piece),
            None => parser.finish(),
        }
        while let Some(event) = parser.next().unwrap() {
            match event {
                Event::Part(part) => match resource.part(&part.target)? {
                    Step::SetLength(length) => {
                        document.resize(usize::try_from(length).unwrap(), 0);
                    }
                    Step::Write { offset } => assert_eq!(offset, resource.position()),
                },
                Event::Data(data) => {
                    let start = usize::try_from(resource.position()).unwrap();
                    resource.write(data.len() as u64)?;
                    let end = start + data.len();
                    document.resize(document.len().max(end), 0);
                    document[start..end].copy_from_slice(&data);
                }
                Event::PartEnd | Event::End => {}
            }
            assert!(resource.length() <= apply.max_length.max(document.len() as u64));
        }
    }
    assert_eq!(resource.length(), document.len() as u64);
    Ok(document)
}
