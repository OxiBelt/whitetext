//! Forms in memory.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

use super::{CHARSET_FIELD, Error, Event, FieldHead, Limits, Parser, decode_text};
use crate::media_type::MediaType;
use crate::mime::TransferEncoding;
use crate::multipart::{Boundary, Writer};

/// A field of a [`Form`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// The name, file name and type.
    pub head: FieldHead,
    /// The content, decoded.
    pub data: Vec<u8>,
}

impl Field {
    /// The value as text: in the `charset` of its `Content-Type`, or else
    /// in UTF-8. `None` if it is not text in it, or if [`decode_text`] does
    /// not know the charset, or if the content is still in a transfer
    /// encoding that is not known.
    ///
    /// [`Form::text_of`] uses the default charset of the form.
    pub fn to_text(&self) -> Option<Cow<'_, str>> {
        self.to_text_or("utf-8")
    }

    /// The value as text in `charset`, unless its `Content-Type` has one.
    pub fn to_text_or(&self, charset: &str) -> Option<Cow<'_, str>> {
        if let TransferEncoding::Unknown(_) = self.head.transfer_encoding() {
            return None;
        }
        let media_type = self.head.declared_media_type();
        let charset = match media_type.and_then(|media| media.param("charset")) {
            Some(charset) => charset.to_str()?,
            None => charset,
        };
        decode_text(&self.data, charset)
    }
}

/// A form in memory (RFC 7578): its fields, in order. Names may repeat, for
/// example for several files of one field (§4.3), and are never merged
/// (§5.2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Form {
    /// The fields.
    pub fields: Vec<Field>,
}

impl Form {
    /// A form without fields.
    pub fn new() -> Self {
        Self::default()
    }

    /// This form with a text field after the others.
    pub fn text(self, name: &str, value: impl Into<String>) -> Self {
        self.field(FieldHead::text(name), value.into().into_bytes())
    }

    /// This form with the content of a file after the other fields.
    pub fn file(
        self,
        name: &str,
        filename: &str,
        media_type: MediaType,
        data: impl Into<Vec<u8>>,
    ) -> Self {
        self.field(FieldHead::file(name, filename, media_type), data)
    }

    /// This form with a field after the others.
    pub fn field(mut self, head: FieldHead, data: impl Into<Vec<u8>>) -> Self {
        self.fields.push(Field {
            head,
            data: data.into(),
        });
        self
    }

    /// The first field called `name`.
    pub fn get(&self, name: &str) -> Option<&Field> {
        self.fields
            .iter()
            .find(|field| field.head.name_bytes() == name.as_bytes())
    }

    /// The fields called `name`, in order.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Field> {
        self.fields
            .iter()
            .filter(move |field| field.head.name_bytes() == name.as_bytes())
    }

    /// The default `charset` that the form gives in its
    /// [`_charset_`](CHARSET_FIELD) field (§4.6), if it has one.
    pub fn charset(&self) -> Option<&str> {
        let field = self
            .get(CHARSET_FIELD)
            .filter(|field| !field.head.is_file())?;
        core::str::from_utf8(&field.data).ok()
    }

    /// The value of the first field called `name`, as text in the charset of
    /// the field, or else of the form, or else in UTF-8.
    pub fn text_of(&self, name: &str) -> Option<Cow<'_, str>> {
        self.get(name)?
            .to_text_or(self.charset().unwrap_or("utf-8"))
    }

    /// Whether the content of a field holds `boundary`, so that
    /// [`encode`](Self::encode) takes another.
    pub fn contains(&self, boundary: &Boundary) -> bool {
        self.fields
            .iter()
            .any(|field| boundary.occurs_in(&field.data))
    }

    /// The body with `boundary`, whose `Content-Type` is
    /// [`Boundary::multipart_type`] of `form-data`. `None` if the form
    /// [contains](Self::contains) the boundary: the content of a field could
    /// then pass for fields of its own.
    pub fn encode(&self, boundary: &Boundary) -> Option<Vec<u8>> {
        if self.contains(boundary) {
            return None;
        }
        let data: usize = self.fields.iter().map(|field| field.data.len() + 256).sum();
        let mut body = Vec::with_capacity(data);
        let mut writer = Writer::new(boundary.clone());
        for field in &self.fields {
            writer.part(&field.head.to_headers(), &mut body);
            body.extend_from_slice(&field.data);
        }
        writer.finish(&mut body);
        Some(body)
    }

    /// Parses a whole body with the `Content-Type` `media_type`. Its size is
    /// for the caller to limit.
    pub fn parse(media_type: &MediaType, body: &[u8], limits: Limits) -> Result<Self, Error> {
        let mut parser = Parser::new(media_type, limits)?;
        let mut form = Self::new();
        parser.push(body);
        while let Some(event) = parser.next()? {
            match event {
                Event::Field(head) => form.fields.push(Field {
                    head,
                    data: Vec::new(),
                }),
                Event::Data(data) => {
                    if let Some(field) = form.fields.last_mut() {
                        field.data.extend_from_slice(&data);
                    }
                }
                Event::FieldEnd | Event::End => {}
            }
        }
        parser.finish()?;
        Ok(form)
    }
}
