//! Writing patches in each format.

use alloc::vec::Vec;
use core::fmt;

use super::binary::{INDETERMINATE_LENGTH, KNOWN_LENGTH, has_surrounding_whitespace};
use super::{Format, Target, varint};
use crate::mime::write_headers;
use crate::{HeaderMap, multipart};

/// Writes a byte range patch: what comes before, between and after the data
/// of its parts, appending to a buffer of the caller.
///
/// Call [`part`](Self::part) for each part, [`data`](Self::data) for each
/// piece of its data, and [`finish`](Self::finish) at the end. The data has
/// to be as long as the target says.
///
/// ```
/// use whitetext_core::HeaderMap;
/// use whitetext_core::byterange_patch::{Format, Target, Writer};
///
/// let mut content = Vec::new();
/// let mut writer = Writer::new(Format::Message);
/// let target = Target::Range { range: 2..6, complete: Some(12) };
/// writer.part(&HeaderMap::new(), &target, &mut content)?;
/// writer.data(b"wxyz", &mut content)?;
/// writer.finish(&mut content)?;
/// assert_eq!(content, b"Content-Range: bytes 2-5/12\r\nContent-Length: 4\r\n\r\nwxyz");
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
///
/// In `multipart/byteranges`, the data must not hold the boundary
/// ([`Boundary::occurs_in`](multipart::Boundary::occurs_in)), which the
/// writer does not check.
#[derive(Clone, Debug)]
pub struct Writer {
    format: Format,
    multipart: Option<multipart::Writer>,
    /// The current part, if one was started.
    part: Option<Open>,
}

/// A part that was started.
#[derive(Clone, Copy, Debug)]
struct Open {
    /// How much data is still to come, or at most if `exact` is not set.
    left: Option<u64>,
    /// Whether the length is known.
    exact: bool,
}

/// Why a patch cannot be written. Nothing was appended then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WriteError {
    /// The target cannot be written, as [`Target::write_headers`] says.
    Target,
    /// `message/byterange` has only one part.
    SecondPart,
    /// There is no part yet, but there must be one.
    NoPart,
    /// The data is longer or shorter than the target of the part says.
    Length,
    /// `application/byteranges` cannot carry the header field: its value
    /// starts or ends with white space.
    Field,
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Target => "a part with a target that cannot be written",
            Self::SecondPart => "a second part in message/byterange",
            Self::NoPart => "a byte range patch without a part",
            Self::Length => "data of another length than its part says",
            Self::Field => "field value with surrounding white space in a binary part",
        })
    }
}

impl core::error::Error for WriteError {}

impl Writer {
    /// A writer at the start of a patch in `format`.
    pub fn new(format: Format) -> Self {
        let multipart = match &format {
            Format::Multipart(boundary) => Some(multipart::Writer::new(boundary.clone())),
            _ => None,
        };
        Self {
            format,
            multipart,
            part: None,
        }
    }

    /// The format of the patch.
    pub fn format(&self) -> &Format {
        &self.format
    }

    /// Ends the part before, if any, and starts one whose data goes to
    /// `target`. `headers` are its other fields, such as `Content-Type`
    /// when the patch creates the resource; fields that the target sets are
    /// replaced.
    pub fn part(
        &mut self,
        headers: &HeaderMap,
        target: &Target,
        out: &mut Vec<u8>,
    ) -> Result<(), WriteError> {
        if self.part.is_some() && self.format == Format::Message {
            return Err(WriteError::SecondPart);
        }
        self.check_complete()?;
        let mut headers = headers.clone();
        target
            .write_headers(&mut headers)
            .map_err(|_| WriteError::Target)?;
        let length = target.length();
        match (&self.format, &mut self.multipart) {
            (Format::Binary, _) => {
                let mut fields = Vec::new();
                for (name, value) in headers.iter() {
                    if has_surrounding_whitespace(value.as_bytes()) {
                        return Err(WriteError::Field);
                    }
                    string(name.as_str().as_bytes(), &mut fields)?;
                    string(value.as_bytes(), &mut fields)?;
                }
                let mut head = Vec::new();
                match length {
                    Some(length) => {
                        number(KNOWN_LENGTH, &mut head)?;
                        string(&fields, &mut head)?;
                        number(length, &mut head)?;
                    }
                    None => {
                        number(INDETERMINATE_LENGTH, &mut head)?;
                        head.extend_from_slice(&fields);
                        head.push(0);
                    }
                }
                self.end_part(out);
                out.extend_from_slice(&head);
            }
            (_, Some(multipart)) => multipart.part(&headers, out),
            _ => {
                write_headers(&headers, out);
                out.extend_from_slice(b"\r\n");
            }
        }
        self.part = Some(Open {
            left: target.max_length(),
            exact: length.is_some(),
        });
        Ok(())
    }

    /// Appends a piece of the data of the current part.
    pub fn data(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), WriteError> {
        let part = self.part.as_mut().ok_or(WriteError::NoPart)?;
        let len = data.len() as u64;
        let left = match part.left {
            Some(left) => Some(left.checked_sub(len).ok_or(WriteError::Length)?),
            None => None,
        };
        if data.is_empty() {
            return Ok(());
        }
        if self.format == Format::Binary && !part.exact {
            string(data, out)?;
        } else {
            out.extend_from_slice(data);
        }
        part.left = left;
        Ok(())
    }

    /// Counts `len` bytes of the data of the current part that the caller
    /// sends without this writer. Its length must be known.
    pub fn skip(&mut self, len: u64) -> Result<(), WriteError> {
        let part = self.part.as_mut().ok_or(WriteError::NoPart)?;
        let left = part.left.and_then(|left| left.checked_sub(len));
        part.left = Some(left.filter(|_| part.exact).ok_or(WriteError::Length)?);
        Ok(())
    }

    /// Ends the patch.
    pub fn finish(self, out: &mut Vec<u8>) -> Result<(), WriteError> {
        if self.part.is_none() {
            return Err(WriteError::NoPart);
        }
        self.check_complete()?;
        self.end_part(out);
        if let Some(multipart) = self.multipart {
            multipart.finish(out);
        }
        Ok(())
    }

    /// Checks that the current part, if any, has all its data.
    fn check_complete(&self) -> Result<(), WriteError> {
        match self.part {
            Some(Open {
                left: Some(1..),
                exact: true,
            }) => Err(WriteError::Length),
            _ => Ok(()),
        }
    }

    /// Ends the chunks of the current part, if it has any.
    fn end_part(&self, out: &mut Vec<u8>) {
        let open = self.part.is_some_and(|part| !part.exact);
        if open && self.format == Format::Binary {
            out.push(0);
        }
    }
}

fn number(value: u64, out: &mut Vec<u8>) -> Result<(), WriteError> {
    if varint::encode(value, out) {
        Ok(())
    } else {
        Err(WriteError::Length)
    }
}

/// Appends `bytes` with their length before them.
fn string(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), WriteError> {
    number(bytes.len() as u64, out)?;
    out.extend_from_slice(bytes);
    Ok(())
}
