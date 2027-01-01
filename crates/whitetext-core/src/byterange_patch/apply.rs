//! What a server does with the parts of a patch (§2.1, §2.6, §8).

use core::fmt;

use super::Target;
use crate::StatusCode;

/// How far a patch may extend a document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApplyLimits {
    /// The longest document. A `complete-length` above it is refused from
    /// the start, since the upload could not be completed. No limit by
    /// default, but a server should have one.
    pub max_length: u64,
    /// The most bytes that the parts of a patch, together, may add without
    /// giving their content, which become zeros: before a write that starts
    /// after the end of the document, or by a longer length. None by
    /// default, as §2.6 recommends; a client can then rely on the length of
    /// the document to resume an upload.
    pub max_fill: u64,
}

impl Default for ApplyLimits {
    fn default() -> Self {
        Self {
            max_length: u64::MAX,
            max_fill: 0,
        }
    }
}

/// What to do for a part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Write the data of the part from this position on, over what is
    /// there. If there is data and the document is shorter than `offset`,
    /// fill it up to there with zeros first.
    Write {
        /// Where the data starts.
        offset: u64,
    },
    /// Cut the document off at this length, or fill it up with zeros.
    SetLength(u64),
}

/// Why a part does not apply to the document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApplyError {
    /// The part starts after the end of the document, or gives a length
    /// that the document does not have yet, so bytes would be undefined.
    Gap {
        /// The length of the document.
        length: u64,
    },
    /// More bytes without content than [`ApplyLimits::max_fill`], which is
    /// not 0.
    TooMuchFill,
    /// The document would be longer than [`ApplyLimits::max_length`], or
    /// than memory allows for one that is changed there.
    TooLong,
    /// A part of a [`Patch`](super::Patch) has data of another length than
    /// its target says.
    Length,
}

impl ApplyError {
    /// The status code that answers the patch: 409 (Conflict) if the
    /// document has not the length that the patch needs, and 400 (Bad
    /// Request) for a document that would be too long. 413 (Content Too
    /// Large) would say that the patch is, and make clients send smaller
    /// ones (§8.2).
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Gap { .. } => StatusCode::CONFLICT,
            Self::TooMuchFill | Self::TooLong | Self::Length => StatusCode::BAD_REQUEST,
        }
    }
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gap { length } => {
                write!(f, "a part goes beyond the end of the document, at {length}")
            }
            Self::TooMuchFill => f.write_str("a part leaves too many bytes undefined"),
            Self::TooLong => f.write_str("the document would be too long"),
            Self::Length => f.write_str("data of another length than its part says"),
        }
    }
}

impl core::error::Error for ApplyError {}

/// The length of a document while a patch is applied to it, which decides
/// what the parts may do.
///
/// Call [`part`](Self::part) for each part, do the [`Step`] that it
/// returns, and call [`write`](Self::write) before each piece of data is
/// written.
///
/// ```
/// use whitetext_core::byterange_patch::{ApplyError, ApplyLimits, Resource, Step, Target};
///
/// let mut upload = Resource::new(0, ApplyLimits::default());
/// let first = Target::Range { range: 0..200, complete: Some(600) };
/// assert_eq!(upload.part(&first)?, Step::Write { offset: 0 });
/// upload.write(200)?;
/// assert_eq!((upload.length(), upload.is_complete()), (200, false));
///
/// // The bytes from 200 on are missing.
/// let last = Target::Range { range: 400..600, complete: Some(600) };
/// assert_eq!(upload.part(&last), Err(ApplyError::Gap { length: 200 }));
/// # Ok::<(), ApplyError>(())
/// ```
#[derive(Clone, Copy, Debug)]
pub struct Resource {
    limits: ApplyLimits,
    length: u64,
    filled: u64,
    complete: Option<u64>,
    /// Where the next data goes.
    position: u64,
}

impl Resource {
    /// A document of `length` bytes, 0 for one that does not exist yet.
    pub fn new(length: u64, limits: ApplyLimits) -> Self {
        Self {
            limits,
            length,
            filled: 0,
            complete: None,
            position: length,
        }
    }

    /// Starts a part: whether it applies, and what it does. After an error,
    /// the patch as a whole does not apply.
    pub fn part(&mut self, target: &Target) -> Result<Step, ApplyError> {
        // The end, as far as it is known.
        let (start, end) = match target {
            Target::Range { range, .. } => (range.start, range.end),
            Target::Offset { start, length } => {
                let end = start.offset.saturating_add(length.unwrap_or(0));
                (start.offset, end)
            }
            Target::Length(length) => (*length, *length),
        };
        let complete = target.complete().unwrap_or(0);
        if end.max(complete) > self.limits.max_length {
            return Err(ApplyError::TooLong);
        }
        let gap = start.saturating_sub(self.length);
        if gap > 0 && self.limits.max_fill == 0 {
            return Err(ApplyError::Gap {
                length: self.length,
            });
        }
        if gap > self.limits.max_fill - self.filled {
            return Err(ApplyError::TooMuchFill);
        }
        if target.complete().is_some() {
            self.complete = target.complete();
        }
        self.position = start;
        if let Target::Length(length) = target {
            self.filled += gap;
            self.length = *length;
            return Ok(Step::SetLength(*length));
        }
        Ok(Step::Write { offset: start })
    }

    /// Goes on by `len` bytes of the data of the part, which the caller
    /// writes next. An empty piece changes nothing.
    pub fn write(&mut self, len: u64) -> Result<(), ApplyError> {
        if len == 0 {
            return Ok(());
        }
        let end = self.position.checked_add(len).ok_or(ApplyError::TooLong)?;
        if end > self.limits.max_length {
            return Err(ApplyError::TooLong);
        }
        self.filled += self.position.saturating_sub(self.length);
        self.position = end;
        self.length = self.length.max(end);
        Ok(())
    }

    /// The length of the document so far.
    pub fn length(&self) -> u64 {
        self.length
    }

    /// Where the next data of the part goes.
    pub fn position(&self) -> u64 {
        self.position
    }

    /// The last `complete-length` that a part gave: the length that the
    /// client intends the document to have. It does not change the document
    /// (§2.1).
    pub fn complete_length(&self) -> Option<u64> {
        self.complete
    }

    /// Whether the document has the length that the client intends, so that
    /// an upload is complete (§6).
    pub fn is_complete(&self) -> bool {
        self.complete == Some(self.length)
    }
}
