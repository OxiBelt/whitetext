//! `multipart` bodies (RFC 2046 §5.1), without I/O.
//!
//! A `multipart` body holds parts, each a MIME entity with a header section
//! of its own, separated by lines of `--` and the [`Boundary`] that the
//! `Content-Type` gives. Every subtype has the same syntax ([`Subtype`]):
//! `multipart/byteranges` responses (RFC 9110 §14.6) and
//! `multipart/form-data` requests (RFC 7578) are the common ones in HTTP.
//!
//! [`Parser`] takes the body in pieces of any size and gives the parts back
//! as [`Event`]s, without holding their data; [`Writer`] writes the lines
//! around the data of the parts.
//!
//! ```
//! use whitetext_core::HeaderMap;
//! use whitetext_core::media_type::MediaType;
//! use whitetext_core::multipart::{Boundary, Event, Limits, Parser, Writer};
//!
//! let boundary = Boundary::new("simple boundary")?;
//! let content_type = boundary.multipart_type("mixed")?;
//! assert_eq!(content_type, "multipart/mixed; boundary=\"simple boundary\"");
//!
//! let mut body = Vec::new();
//! let mut writer = Writer::new(boundary);
//! writer.part(&HeaderMap::new(), &mut body);
//! body.extend_from_slice(b"text");
//! writer.finish(&mut body);
//! assert_eq!(body, b"--simple boundary\r\n\r\ntext\r\n--simple boundary--\r\n");
//!
//! let boundary = Boundary::from_media_type(&MediaType::try_from(&content_type)?)?;
//! let mut parser = Parser::new(&boundary, Limits::default());
//! parser.push(&body);
//! assert_eq!(parser.next()?, Some(Event::Part(HeaderMap::new())));
//! assert_eq!(parser.next()?, Some(Event::Data(b"text".to_vec())));
//! assert_eq!(parser.next()?, Some(Event::PartEnd));
//! assert_eq!(parser.next()?, Some(Event::End));
//! assert_eq!(parser.next()?, None);
//! parser.finish()?; // nothing truncated
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod parser;
mod subtype;
mod writer;

#[cfg(test)]
mod tests;

pub use crate::boundary::Boundary;
pub use parser::{Error, Event, Limits, Parser};
pub use subtype::{Subtype, best_alternative};
pub use writer::Writer;
