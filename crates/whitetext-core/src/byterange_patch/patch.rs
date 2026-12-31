//! A whole patch in memory.

use alloc::vec::Vec;

use super::{
    ApplyError, ApplyLimits, ContentOffset, Error, Event, Format, Limits, Parser, Resource, Step,
    Target, WriteError, Writer,
};
use crate::HeaderMap;

/// A part of a patch with its data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchPart {
    /// The other header fields, such as `Content-Type`; those that give the
    /// target are replaced when the patch is written.
    pub headers: HeaderMap,
    /// Where the data goes.
    pub target: Target,
    /// The data.
    pub data: Vec<u8>,
}

impl PatchPart {
    /// A part that writes `data` at `offset`. `complete` is the intended
    /// length of the whole document, if known.
    pub fn write(offset: u64, data: impl Into<Vec<u8>>, complete: Option<u64>) -> Self {
        let data = data.into();
        let length = data.len() as u64;
        let target = match offset.checked_add(length) {
            // A `Content-Range` cannot be empty.
            Some(end) if length > 0 => Target::Range {
                range: offset..end,
                complete,
            },
            _ => Target::Offset {
                start: ContentOffset { offset, complete },
                length: Some(length),
            },
        };
        Self {
            headers: HeaderMap::new(),
            target,
            data,
        }
    }

    /// A part that sets the length of the document, or says that an upload
    /// of this length is complete.
    pub fn set_length(length: u64) -> Self {
        Self {
            headers: HeaderMap::new(),
            target: Target::Length(length),
            data: Vec::new(),
        }
    }

    /// The part with these other header fields.
    pub fn with_headers(mut self, headers: HeaderMap) -> Self {
        self.headers = headers;
        self
    }
}

/// A byte range patch in memory.
///
/// ```
/// use whitetext_core::byterange_patch::{ApplyLimits, Format, Limits, Patch, PatchPart};
///
/// let patch = Patch::from(vec![PatchPart::write(2, "wxyz", Some(12))]);
/// let content = patch.encode(Format::Binary)?;
/// let patch = Patch::parse(&Format::Binary, &content, Limits::default())?;
/// let changed = patch.apply(b"0123456789\r\n", &ApplyLimits::default())?;
/// assert_eq!(changed, b"01wxyz6789\r\n");
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Patch {
    /// The parts, in the order in which they apply.
    pub parts: Vec<PatchPart>,
}

impl From<Vec<PatchPart>> for Patch {
    fn from(parts: Vec<PatchPart>) -> Self {
        Self { parts }
    }
}

impl Patch {
    /// Reads a whole patch, which is in memory twice then.
    pub fn parse(format: &Format, content: &[u8], limits: Limits) -> Result<Self, Error> {
        let mut parser = Parser::new(format, limits);
        parser.push(content);
        parser.finish();
        let mut parts: Vec<PatchPart> = Vec::new();
        while let Some(event) = parser.next()? {
            match event {
                Event::Part(part) => parts.push(PatchPart {
                    headers: part.headers,
                    target: part.target,
                    data: Vec::new(),
                }),
                Event::Data(data) => {
                    if let Some(part) = parts.last_mut() {
                        if part.data.is_empty() {
                            part.data = data;
                        } else {
                            part.data.extend_from_slice(&data);
                        }
                    }
                }
                Event::PartEnd | Event::End => {}
            }
        }
        Ok(Self { parts })
    }

    /// The content of a request with this patch in `format`. The caller
    /// checks that the data does not hold the boundary of
    /// `multipart/byteranges`, which a random one makes sure of.
    pub fn encode(&self, format: Format) -> Result<Vec<u8>, WriteError> {
        let mut out = Vec::new();
        let mut writer = Writer::new(format);
        for part in &self.parts {
            writer.part(&part.headers, &part.target, &mut out)?;
            writer.data(&part.data, &mut out)?;
        }
        writer.finish(&mut out)?;
        Ok(out)
    }

    /// The document that the patch makes of `document`, all parts or none.
    pub fn apply(&self, document: &[u8], limits: &ApplyLimits) -> Result<Vec<u8>, ApplyError> {
        let mut resource = Resource::new(document.len() as u64, *limits);
        let mut changed = document.to_vec();
        for part in &self.parts {
            let length = part.data.len() as u64;
            if part.target.length().is_some_and(|target| target != length) {
                return Err(ApplyError::Length);
            }
            match resource.part(&part.target)? {
                Step::SetLength(length) => resize(&mut changed, in_memory(length)?)?,
                // An empty write changes nothing, wherever it is.
                Step::Write { .. } if part.data.is_empty() => {}
                Step::Write { offset } => {
                    resource.write(length)?;
                    let start = in_memory(offset)?;
                    let end = in_memory(offset.saturating_add(length))?;
                    if changed.len() < end {
                        resize(&mut changed, end)?;
                    }
                    changed[start..end].copy_from_slice(&part.data);
                }
            }
        }
        Ok(changed)
    }
}

/// Cuts `document` off, or extends it with zeros if there is memory.
fn resize(document: &mut Vec<u8>, length: usize) -> Result<(), ApplyError> {
    let more = length.saturating_sub(document.len());
    document
        .try_reserve(more)
        .map_err(|_| ApplyError::TooLong)?;
    document.resize(length, 0);
    Ok(())
}

/// A length that memory can hold.
fn in_memory(length: u64) -> Result<usize, ApplyError> {
    usize::try_from(length)
        .ok()
        .filter(|length| *length <= isize::MAX as usize)
        .ok_or(ApplyError::TooLong)
}
