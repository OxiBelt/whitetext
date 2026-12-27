//! The boundary of `multipart` bodies (RFC 2046 §5.1.1), which the `range`
//! and `multipart` features share.

use alloc::string::String;
use alloc::vec::Vec;

use crate::field::{InvalidField, write_token_or_quoted};
use crate::header::HeaderValue;

/// A `multipart` boundary (RFC 2046 §5.1.1): 1 to 70 letters, digits,
/// spaces and characters of `'()+_,-./:=?`, not ending with a space.
///
/// The boundary must not occur in the parts at the start of a line, after
/// `--`. Senders pick a random one, long enough that content cannot hold it
/// by chance or by design.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Boundary(String);

impl Boundary {
    /// `boundary`, if valid.
    pub fn new(boundary: &str) -> Result<Self, InvalidField> {
        let valid = (1..=70).contains(&boundary.len())
            && !boundary.ends_with(' ')
            && boundary
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" '()+_,-./:=?".contains(&b));
        if valid {
            Ok(Self(String::from(boundary)))
        } else {
            Err(InvalidField)
        }
    }

    /// The boundary.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The `Content-Type` of a `multipart/byteranges` body with this
    /// boundary.
    pub fn content_type(&self) -> HeaderValue {
        self.content_type_of("byteranges")
    }

    /// The boundary of a body whose `Content-Type` is `media`: a
    /// `multipart` type with one valid `boundary` parameter. The extended
    /// forms of RFC 2231 (`boundary*`, `boundary*0`) are refused: only some
    /// recipients read them, and would find other parts.
    #[cfg(feature = "multipart")]
    pub fn from_media_type(media: &crate::media_type::MediaType) -> Result<Self, InvalidField> {
        let mut boundaries = media
            .params()
            .iter()
            .filter(|(name, _)| *name == "boundary" || name.starts_with("boundary*"));
        match (boundaries.next(), boundaries.next()) {
            (Some(("boundary", boundary)), None) if media.type_() == "multipart" => {
                Self::new(boundary.to_str().ok_or(InvalidField)?)
            }
            _ => Err(InvalidField),
        }
    }

    /// The `Content-Type` of a `multipart` body of `subtype`, such as
    /// `mixed`, with this boundary. Fails if `subtype` is not a token.
    #[cfg(feature = "multipart")]
    pub fn multipart_type(&self, subtype: &str) -> Result<HeaderValue, InvalidField> {
        if !crate::field::is_token(subtype.as_bytes()) {
            return Err(InvalidField);
        }
        Ok(self.content_type_of(subtype))
    }

    /// Whether `data` holds `--` and this boundary, so that it cannot be
    /// sent as it is in a body with this boundary.
    #[cfg(feature = "multipart")]
    pub fn occurs_in(&self, data: &[u8]) -> bool {
        let needle = [b"--", self.0.as_bytes()].concat();
        data.windows(needle.len()).any(|window| window == needle)
    }

    fn content_type_of(&self, subtype: &str) -> HeaderValue {
        let mut value = Vec::from(&b"multipart/"[..]);
        value.extend_from_slice(subtype.as_bytes());
        value.extend_from_slice(b"; boundary=");
        // Boundary characters are visible ASCII or spaces, which a quoted
        // string can carry.
        let _ = write_token_or_quoted(self.0.as_bytes(), &mut value);
        HeaderValue::from_vec(value).unwrap_or_else(|_| HeaderValue::from_static(""))
    }
}
