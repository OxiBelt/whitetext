//! The header section of a form field.

use alloc::string::String;
use alloc::vec::Vec;

use super::Error;
use crate::content_disposition::sanitize_filename;
use crate::ext_value::ExtValue;
use crate::field::{Cursor, InvalidField, is_qdtext};
use crate::header::{HeaderMap, HeaderName, HeaderValue};
use crate::media_type::MediaType;
use crate::mime::{Entity, TransferEncoding, parse_content_type};
use crate::uri::percent;

/// What the header section of a part says about a form field (RFC 7578 §4):
/// its name, the file name if it is the content of a file, and the type of
/// its content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldHead {
    name: Vec<u8>,
    filename: Option<Vec<u8>>,
    /// The value of a `filename*` next to the file name.
    extended_filename: Option<String>,
    /// The media type of the content, if it is not the default.
    media_type: Option<MediaType>,
    transfer_encoding: TransferEncoding,
}

impl FieldHead {
    /// The head of a field with a text value, in UTF-8.
    pub fn text(name: &str) -> Self {
        Self {
            name: name.into(),
            filename: None,
            extended_filename: None,
            media_type: None,
            transfer_encoding: TransferEncoding::default(),
        }
    }

    /// The head of a field with the content of a file.
    pub fn file(name: &str, filename: &str, media_type: MediaType) -> Self {
        Self {
            filename: Some(filename.into()),
            media_type: Some(media_type),
            ..Self::text(name)
        }
    }

    /// The same head with `media_type` as the type of the content.
    pub fn with_media_type(mut self, media_type: MediaType) -> Self {
        self.media_type = Some(media_type);
        self
    }

    /// Reads the header section of a part.
    ///
    /// `Content-Disposition` must be there once, of type `form-data`, with
    /// one `name` and at most one `filename` (§4.2). Of the other fields,
    /// only `Content-Type`, which must be valid, and
    /// `Content-Transfer-Encoding` count; the rest is ignored (§4.8).
    ///
    /// In quoted values, only `\"` and `\\` are escapes: browsers do not escape
    /// a backslash, and some old ones send whole Windows paths. A `filename*`
    /// parameter, which senders must not use (§4.2), counts only without a
    /// `filename`, so that the content of a file is not taken for text. Some
    /// clients send both, and then the other is the
    /// [`extended_filename`](Self::extended_filename). The `filename*0` of RFC
    /// 2231, which some recipients read as a file name and others ignore, is
    /// refused.
    pub fn from_headers(headers: &HeaderMap) -> Result<Self, Error> {
        let disposition = Disposition::from_headers(headers)?;
        if disposition.kind != "form-data" {
            return Err(Error::InvalidDisposition);
        }
        let name = disposition.name.ok_or(Error::InvalidDisposition)?;
        Self::new(name, disposition.filename, disposition.extended, headers)
    }

    /// Reads the header section of a file in the `multipart/mixed` value of
    /// the field `name`, as RFC 2388 had it (RFC 7578 §4.3).
    pub(super) fn of_nested_file(name: &[u8], headers: &HeaderMap) -> Result<Self, Error> {
        let disposition = Disposition::from_headers(headers)?;
        // `attachment` and `file` are both in use. A field with a name of
        // its own, or without a file name, is not a file of this field.
        if disposition.kind == "form-data"
            || disposition.name.is_some()
            || disposition.filename.is_none()
        {
            return Err(Error::InvalidDisposition);
        }
        Self::new(
            name.to_vec(),
            disposition.filename,
            disposition.extended,
            headers,
        )
    }

    fn new(
        name: Vec<u8>,
        filename: Option<Vec<u8>>,
        extended_filename: Option<String>,
        headers: &HeaderMap,
    ) -> Result<Self, Error> {
        // An entity would fall back to `text/plain` (RFC 2045 §5.2), which
        // the sender did not say.
        if let Some(value) = headers.get(HeaderName::CONTENT_TYPE)
            && parse_content_type(value.as_bytes()).is_err()
        {
            return Err(Error::InvalidMediaType);
        }
        let default = MediaType::known(MediaType::TEXT_PLAIN);
        let entity = Entity::from_headers(headers, &default).map_err(Error::Entity)?;
        let transfer_encoding = entity.transfer_encoding().clone();
        // Content in an unknown encoding is opaque whatever its type.
        let has_type = headers.contains(HeaderName::CONTENT_TYPE)
            || matches!(transfer_encoding, TransferEncoding::Unknown(_));
        Ok(Self {
            name,
            filename,
            extended_filename,
            media_type: has_type.then(|| entity.media_type()),
            transfer_encoding,
        })
    }

    /// The name of the field, or `None` if it is not UTF-8.
    ///
    /// The name is as the sender wrote it: browsers and
    /// [`to_headers`](Self::to_headers) write a quote as `%22`.
    pub fn name(&self) -> Option<&str> {
        core::str::from_utf8(&self.name).ok()
    }

    /// The name of the field, as sent.
    pub fn name_bytes(&self) -> &[u8] {
        &self.name
    }

    /// Whether the field holds the content of a file: whether it has a file
    /// name, even an empty one, as browsers send without a selected file.
    pub fn is_file(&self) -> bool {
        self.filename.is_some()
    }

    /// The file name, or `None` if there is none or it is not UTF-8.
    ///
    /// The name is as the sender wrote it. Browsers write a quote as `%22`
    /// and line breaks as `%0D` and `%0A`, but do not encode `%` itself, so
    /// what `%22` stands for is not certain;
    /// [`decoded_filename`](Self::decoded_filename) decodes it.
    ///
    /// Some clients send another name along with it, the
    /// [`extended_filename`](Self::extended_filename): check both.
    pub fn filename(&self) -> Option<&str> {
        core::str::from_utf8(self.filename.as_deref()?).ok()
    }

    /// The file name, as sent.
    pub fn filename_bytes(&self) -> Option<&[u8]> {
        self.filename.as_deref()
    }

    /// The value of a `filename*` parameter (RFC 8187) sent along with a
    /// `filename`. Senders must not use it in forms (RFC 7578 §4.2), but
    /// some do, with the real name here and a substitute in the other.
    ///
    /// Other recipients may take this one for the name, so a check of file
    /// names has to cover both. [`to_headers`](Self::to_headers) does not
    /// write it.
    pub fn extended_filename(&self) -> Option<&str> {
        self.extended_filename.as_deref()
    }

    /// The file name with its percent-encoding (RFC 7578 §2) decoded.
    /// `None` if there is no file name, or if it is not valid
    /// percent-encoding of UTF-8.
    ///
    /// The result can hold path separators and control characters that the
    /// sender encoded: reduce it with [`sanitize_filename`] before it names
    /// a file.
    pub fn decoded_filename(&self) -> Option<String> {
        String::from_utf8(percent::decode(self.filename.as_deref()?).ok()?).ok()
    }

    /// The [`filename`](Self::filename) reduced to what is harmless on every
    /// platform: only the last path segment, without control characters and
    /// the others that [`sanitize_filename`] removes. `None` if nothing is
    /// left.
    ///
    /// The result can still be the name of an existing file, or a special
    /// name on the platform. It says nothing about an
    /// [`extended_filename`](Self::extended_filename).
    pub fn safe_filename(&self) -> Option<String> {
        sanitize_filename(self.filename()?)
    }

    /// The media type of the content, `text/plain` by default (§4.4), and
    /// `application/octet-stream` if the transfer encoding is unknown.
    pub fn media_type(&self) -> MediaType {
        self.media_type
            .clone()
            .unwrap_or_else(|| MediaType::known(MediaType::TEXT_PLAIN))
    }

    /// The [media type](Self::media_type), if it is not the default for want
    /// of a `Content-Type`.
    pub fn declared_media_type(&self) -> Option<&MediaType> {
        self.media_type.as_ref()
    }

    /// The transfer encoding of a received field. [`Parser`](super::Parser)
    /// decodes the content. Senders should not use one (§4.7), so
    /// [`to_headers`](Self::to_headers) leaves it out.
    pub fn transfer_encoding(&self) -> &TransferEncoding {
        &self.transfer_encoding
    }

    /// The header section to send: `Content-Disposition`, and `Content-Type`
    /// if there is a media type.
    ///
    /// Names are written as browsers do: in UTF-8, with `"` as `%22` and
    /// control characters percent-encoded too, so that no name can end the
    /// value or the line. Unlike in browsers, a backslash is escaped with
    /// another, so that one at the end does not escape the quote.
    pub fn to_headers(&self) -> HeaderMap {
        let mut value = Vec::from(&b"form-data; name="[..]);
        write_quoted(&self.name, &mut value);
        if let Some(filename) = &self.filename {
            value.extend_from_slice(b"; filename=");
            write_quoted(filename, &mut value);
        }
        let mut headers = HeaderMap::new();
        // Control characters are encoded, so this is a field value.
        if let Ok(value) = HeaderValue::from_vec(value) {
            headers.append(HeaderName::CONTENT_DISPOSITION, value);
        }
        if let Some(media_type) = &self.media_type {
            headers.append(HeaderName::CONTENT_TYPE, media_type.to_header_value());
        }
        headers
    }
}

fn write_quoted(text: &[u8], out: &mut Vec<u8>) {
    out.push(b'"');
    for &b in text {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'"' | 0..=0x1f | 0x7f => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.extend_from_slice(&[b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 0xf)]]);
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

/// The parts of a `Content-Disposition` field that forms use.
struct Disposition {
    /// The type, in lowercase.
    kind: String,
    name: Option<Vec<u8>>,
    filename: Option<Vec<u8>>,
    /// `filename*`, if there is a `filename` too.
    extended: Option<String>,
}

impl Disposition {
    fn from_headers(headers: &HeaderMap) -> Result<Self, Error> {
        let mut values = headers.get_all(HeaderName::CONTENT_DISPOSITION);
        match (values.next(), values.next()) {
            (Some(value), None) => {
                Self::parse(value.as_bytes()).map_err(|_| Error::InvalidDisposition)
            }
            _ => Err(Error::InvalidDisposition),
        }
    }

    fn parse(value: &[u8]) -> Result<Self, InvalidField> {
        let mut cursor = Cursor::new(value);
        cursor.skip_ows();
        let kind = cursor.token().ok_or(InvalidField)?.to_ascii_lowercase();
        let (mut name, mut filename, mut extended) = (None, None, None);
        loop {
            cursor.skip_ows();
            if cursor.is_empty() {
                break;
            }
            if !cursor.eat(b';') {
                return Err(InvalidField);
            }
            cursor.skip_ows();
            let Some(parameter) = cursor.token() else {
                continue;
            };
            cursor.skip_ows();
            if !cursor.eat(b'=') {
                return Err(InvalidField);
            }
            cursor.skip_ows();
            let value = match cursor.token() {
                Some(token) => token.into(),
                None => quoted(&mut cursor)?,
            };
            let slot = match parameter.to_ascii_lowercase().as_str() {
                "name" => &mut name,
                "filename" => &mut filename,
                "filename*" => &mut extended,
                other if other.starts_with("filename*") => return Err(InvalidField),
                _ => continue,
            };
            if slot.replace(value).is_some() {
                return Err(InvalidField);
            }
        }
        let mut extended = extended
            .map(|value| ExtValue::parse(&value).map(ExtValue::into_value))
            .transpose()
            .map_err(|_| InvalidField)?;
        if filename.is_none() {
            filename = extended.take().map(String::into_bytes);
        }
        Ok(Self {
            kind,
            name,
            filename,
            extended,
        })
    }
}

/// A quoted string in which only `\"` and `\\` are escapes.
fn quoted(cursor: &mut Cursor<'_>) -> Result<Vec<u8>, InvalidField> {
    if !cursor.eat(b'"') {
        return Err(InvalidField);
    }
    let mut value = Vec::new();
    loop {
        let b = cursor.peek().ok_or(InvalidField)?;
        cursor.eat(b);
        match b {
            b'"' => return Ok(value),
            b'\\' => {
                let next = cursor.peek().filter(|b| matches!(b, b'"' | b'\\'));
                if let Some(next) = next {
                    cursor.eat(next);
                }
                value.push(next.unwrap_or(b));
            }
            b if is_qdtext(b) => value.push(b),
            _ => return Err(InvalidField),
        }
    }
}
