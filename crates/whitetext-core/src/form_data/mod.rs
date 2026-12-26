//! Forms in `multipart/form-data` (RFC 7578, which obsoletes RFC 2388),
//! without I/O.
//!
//! Each part of the body is a field of the form: its `Content-Disposition`
//! gives the name of the field and, for the content of a file, a file name.
//! [`FieldHead`] is what the header section of a part says. [`Parser`]
//! reads a body in pieces of any size, without holding the content of the
//! fields; [`Form`] is a form in memory, to send or to look fields up in.
//!
//! ```
//! use whitetext_core::form_data::{Form, Limits};
//! use whitetext_core::media_type::MediaType;
//! use whitetext_core::multipart::Boundary;
//!
//! let form = Form::new()
//!     .text("user", "Zo\u{eb}")
//!     .file("photo", "me.png", MediaType::new("image", "png")?, b"\x89PNG".to_vec());
//! let boundary = Boundary::new("a-random-boundary")?;
//! let content_type = boundary.multipart_type("form-data")?;
//! let body = form.encode(&boundary).expect("the form does not hold the boundary");
//!
//! let received = Form::parse(&MediaType::try_from(&content_type)?, &body, Limits::default())?;
//! assert_eq!(received.get("user").unwrap().to_text().unwrap(), "Zo\u{eb}");
//! let photo = received.get("photo").unwrap();
//! assert_eq!(photo.head.filename(), Some("me.png"));
//! assert_eq!(photo.head.media_type().essence(), "image/png");
//! assert_eq!(photo.data, b"\x89PNG");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Names, file names and content come from the peer. A file name is not a
//! path: use [`FieldHead::safe_filename`] at most as a suggestion for a
//! name in a directory that the application chooses (RFC 7578 §4.2, §7).
//!
//! `application/x-www-form-urlencoded`, the other format of forms (§5.3), is
//! not part of RFC 7578 and not supported here.

mod form;
mod head;
mod parser;

#[cfg(test)]
mod tests;

use alloc::borrow::Cow;
use alloc::string::String;

pub use form::{Field, Form};
pub use head::FieldHead;
pub use parser::{Error, Event, Limits, Parser};

/// The name of the field whose value is the default `charset` of the text
/// fields (RFC 7578 §4.6).
pub const CHARSET_FIELD: &str = "_charset_";

/// Decodes text in `charset`, compared without regard to case: `utf-8`,
/// `us-ascii` or `iso-8859-1`. `None` for any other, and for bytes that are
/// not text in it.
pub fn decode_text<'a>(data: &'a [u8], charset: &str) -> Option<Cow<'a, str>> {
    let is = |names: &[&str]| names.iter().any(|name| name.eq_ignore_ascii_case(charset));
    if is(&["utf-8", "utf8"]) {
        core::str::from_utf8(data).ok().map(Cow::Borrowed)
    } else if is(&["us-ascii", "ascii"]) {
        core::str::from_utf8(data)
            .ok()
            .filter(|text| text.is_ascii())
            .map(Cow::Borrowed)
    } else if is(&["iso-8859-1", "latin1"]) {
        Some(Cow::Owned(
            data.iter().copied().map(char::from).collect::<String>(),
        ))
    } else {
        None
    }
}
