//! Parsing `multipart/form-data` bodies.

use alloc::vec::Vec;
use core::fmt;

use super::FieldHead;
use crate::media_type::MediaType;
use crate::mime::{DecodeError, Decoder, EntityError};
use crate::multipart::{self, Boundary};

/// What a [`Parser`] accepts at most. The content of the fields is not
/// limited here: the parser gives it back as it arrives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// The limits of the `multipart` body, whose `max_parts` counts the
    /// files in `multipart/mixed` values too.
    pub multipart: multipart::Limits,
    /// Whether a field whose value is `multipart/mixed` is taken for several
    /// files of the field, as RFC 2388 had it. RFC 7578 §4.3 deprecates
    /// this for senders and asks receivers to support it, so it is on by
    /// default. When off, the value is given as it is.
    pub mixed_files: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            multipart: multipart::Limits::default(),
            mixed_files: true,
        }
    }
}

/// What a [`Parser`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A field starts.
    Field(FieldHead),
    /// Content of the field, decoded and never empty.
    Data(Vec<u8>),
    /// The field ends.
    FieldEnd,
    /// The form ends. What follows is ignored.
    End,
}

/// Parses a `multipart/form-data` body (RFC 7578) from pieces of any size,
/// as [`multipart::Parser`] does, whose rules for delimiters hold here too.
///
/// Several files that an old sender put into one field as `multipart/mixed`
/// are given as fields of the same name ([`Limits::mixed_files`]), and
/// content with a transfer encoding, which senders should no longer use
/// (§4.7), is decoded.
#[derive(Clone, Debug)]
pub struct Parser {
    outer: multipart::Parser,
    limits: Limits,
    /// The parts so far, those of `multipart/mixed` values included.
    parts: usize,
    field: State,
    failed: Option<Error>,
}

#[derive(Clone, Debug)]
enum State {
    /// Between fields.
    None,
    /// In a field.
    Field(Decoder),
    /// In a field with several files.
    Mixed(alloc::boxed::Box<Mixed>),
}

#[derive(Clone, Debug)]
struct Mixed {
    /// The name of the field.
    name: Vec<u8>,
    parser: multipart::Parser,
    /// The decoder of the open file.
    file: Option<Decoder>,
    /// Whether no file came yet.
    empty: bool,
}

impl Parser {
    /// A parser for a body with the `Content-Type` `media_type`, which must
    /// be `multipart/form-data` with a valid boundary.
    pub fn new(media_type: &MediaType, limits: Limits) -> Result<Self, Error> {
        if !media_type.is(MediaType::MULTIPART_FORM_DATA) {
            return Err(Error::WrongType);
        }
        let boundary = Boundary::from_media_type(media_type).map_err(|_| Error::InvalidBoundary)?;
        Ok(Self {
            outer: multipart::Parser::new(&boundary, limits.multipart),
            limits,
            parts: 0,
            field: State::None,
            failed: None,
        })
    }

    /// Adds the next piece of the body.
    pub fn push(&mut self, data: &[u8]) {
        if self.failed.is_none() {
            self.outer.push(data);
        }
    }

    /// The next event, or `None` if it takes more of the body. After an
    /// error, every call returns that error.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<Event>, Error> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let result = self.advance();
        if let Err(error) = &result {
            self.failed = Some(error.clone());
        }
        result
    }

    /// Checks at the end of the body, once [`next`](Self::next) returned
    /// `None`, that the form is complete.
    pub fn finish(&self) -> Result<(), Error> {
        match &self.failed {
            Some(error) => Err(error.clone()),
            None => self.outer.finish().map_err(Error::Multipart),
        }
    }

    fn advance(&mut self) -> Result<Option<Event>, Error> {
        loop {
            // The files of a field come before the rest of the body.
            if let State::Mixed(mixed) = &mut self.field
                && let Some(event) = mixed.next(&mut self.parts, &self.limits)?
            {
                return Ok(Some(event));
            }
            let Some(event) = self.outer.next().map_err(Error::Multipart)? else {
                return Ok(None);
            };
            match event {
                multipart::Event::Part(headers) => {
                    let head = FieldHead::from_headers(&headers)?;
                    let media_type = head.media_type();
                    if self.limits.mixed_files
                        && !head.is_file()
                        && media_type.essence() == "multipart/mixed"
                    {
                        // Its files count instead of the field.
                        let boundary = Boundary::from_media_type(&media_type)
                            .map_err(|_| Error::InvalidBoundary)?;
                        self.field = State::Mixed(alloc::boxed::Box::new(Mixed {
                            name: head.name_bytes().to_vec(),
                            parser: multipart::Parser::new(&boundary, self.limits.multipart),
                            file: None,
                            empty: true,
                        }));
                        continue;
                    }
                    count_part(&mut self.parts, &self.limits)?;
                    self.field = State::Field(head.transfer_encoding().decoder());
                    return Ok(Some(Event::Field(head)));
                }
                multipart::Event::Data(data) => match &mut self.field {
                    State::Field(decoder) => {
                        if let Some(event) = decode(decoder, &data)? {
                            return Ok(Some(event));
                        }
                    }
                    State::Mixed(mixed) => mixed.parser.push(&data),
                    State::None => {}
                },
                multipart::Event::PartEnd => {
                    match core::mem::replace(&mut self.field, State::None) {
                        State::Field(decoder) => {
                            decoder.finish().map_err(Error::Encoding)?;
                            return Ok(Some(Event::FieldEnd));
                        }
                        State::Mixed(mixed) => {
                            mixed.parser.finish().map_err(Error::Multipart)?;
                            if mixed.empty {
                                return Err(Error::NoFiles);
                            }
                        }
                        State::None => {}
                    }
                }
                multipart::Event::End => return Ok(Some(Event::End)),
            }
        }
    }
}

impl Mixed {
    fn next(&mut self, parts: &mut usize, limits: &Limits) -> Result<Option<Event>, Error> {
        while let Some(event) = self.parser.next().map_err(Error::Multipart)? {
            match event {
                multipart::Event::Part(headers) => {
                    count_part(parts, limits)?;
                    self.empty = false;
                    let head = FieldHead::of_nested_file(&self.name, &headers)?;
                    self.file = Some(head.transfer_encoding().decoder());
                    return Ok(Some(Event::Field(head)));
                }
                multipart::Event::Data(data) => {
                    if let Some(decoder) = &mut self.file
                        && let Some(event) = decode(decoder, &data)?
                    {
                        return Ok(Some(event));
                    }
                }
                multipart::Event::PartEnd => {
                    if let Some(decoder) = self.file.take() {
                        decoder.finish().map_err(Error::Encoding)?;
                    }
                    return Ok(Some(Event::FieldEnd));
                }
                multipart::Event::End => {}
            }
        }
        Ok(None)
    }
}

fn count_part(parts: &mut usize, limits: &Limits) -> Result<(), Error> {
    if *parts >= limits.multipart.max_parts {
        return Err(Error::Multipart(multipart::Error::TooManyParts));
    }
    *parts += 1;
    Ok(())
}

fn decode(decoder: &mut Decoder, data: &[u8]) -> Result<Option<Event>, Error> {
    let mut out = Vec::new();
    decoder.decode(data, &mut out).map_err(Error::Encoding)?;
    Ok((!out.is_empty()).then_some(Event::Data(out)))
}

/// Why a body is not a form.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The media type is not `multipart/form-data`.
    WrongType,
    /// The `boundary` parameter of the form or of a `multipart/mixed` value
    /// is missing, repeated or invalid.
    InvalidBoundary,
    /// The body does not parse, or is over a limit.
    Multipart(multipart::Error),
    /// A part has no valid `Content-Disposition` with a `name`, or one in a
    /// `multipart/mixed` value has none with a `filename`.
    InvalidDisposition,
    /// The `Content-Type` of a part does not parse.
    InvalidMediaType,
    /// A `multipart/mixed` value is empty.
    NoFiles,
    /// The other header fields of a part contradict each other.
    Entity(EntityError),
    /// The content of a field does not decode.
    Encoding(DecodeError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongType => f.write_str("content is not multipart/form-data"),
            Self::InvalidBoundary => f.write_str("missing or invalid multipart boundary"),
            Self::Multipart(error) => error.fmt(f),
            Self::InvalidDisposition => {
                f.write_str("form field without a valid Content-Disposition")
            }
            Self::InvalidMediaType => f.write_str("invalid Content-Type of a form field"),
            Self::NoFiles => f.write_str("multipart/mixed form field without files"),
            Self::Entity(error) => error.fmt(f),
            Self::Encoding(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for Error {}
