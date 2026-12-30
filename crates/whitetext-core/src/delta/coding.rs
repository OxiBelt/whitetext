//! The delta codings of RFC 3229 §10.1 as one type.

use alloc::vec::Vec;
use core::fmt;

use super::{DIFFE, GDIFF, VCDIFF, diffe, gdiff, vcdiff};

/// A delta coding: a format in which a server sends the difference between
/// a base instance and the current one (RFC 3229 §10.1).
///
/// ```
/// use whitetext_core::delta::DeltaCoding;
///
/// let base = b"one line\nand another\nand a third one\n";
/// let current = b"one line\nand another\nand the third one\n";
/// for &coding in DeltaCoding::ALL {
///     let delta = coding.encode(base, current).unwrap();
///     assert_eq!(coding.apply(base, &delta, 1 << 20).unwrap(), current);
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DeltaCoding {
    /// `vcdiff` (RFC 3284): any content, and the smallest deltas.
    Vcdiff,
    /// `gdiff` (the W3C Note on the Generic Diff Format): any content.
    Gdiff,
    /// `diffe`, the output of `diff -e`: only text of whole lines.
    Diffe,
}

impl DeltaCoding {
    /// Every coding, those that make smaller deltas first.
    pub const ALL: &'static [Self] = &[Self::Vcdiff, Self::Gdiff, Self::Diffe];

    /// The name of the coding as an instance manipulation.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Vcdiff => VCDIFF,
            Self::Gdiff => GDIFF,
            Self::Diffe => DIFFE,
        }
    }

    /// The coding of this name, without regard to case.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|coding| coding.name().eq_ignore_ascii_case(name))
    }

    /// The delta that makes `target` of `base`. `None` if the coding cannot
    /// express it, which only happens to [`Diffe`](Self::Diffe)
    /// ([`diffe::encode`]). The delta may be longer than `target`.
    pub fn encode(self, base: &[u8], target: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Vcdiff => Some(vcdiff::encode(base, target)),
            Self::Gdiff => Some(gdiff::encode(base, target)),
            Self::Diffe => diffe::encode(base, target),
        }
    }

    /// Applies `delta` to `base`. The result has at most `max_output` bytes:
    /// a short delta can stand for very long content.
    pub fn apply(
        self,
        base: &[u8],
        delta: &[u8],
        max_output: usize,
    ) -> Result<Vec<u8>, ApplyError> {
        match self {
            Self::Vcdiff => vcdiff::apply(base, delta, max_output),
            Self::Gdiff => gdiff::apply(base, delta, max_output),
            Self::Diffe => diffe::apply(base, delta, max_output),
        }
    }
}

impl fmt::Display for DeltaCoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Why a delta cannot be applied to a base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApplyError {
    /// The delta is not valid in its format or cut short, or it is not one
    /// for this base.
    Invalid,
    /// The delta uses a part of its format that this crate does not have,
    /// such as a secondary compressor of VCDIFF.
    Unsupported,
    /// The result would be longer than the limit.
    TooLarge,
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid delta",
            Self::Unsupported => "unsupported delta format",
            Self::TooLarge => "the result of the delta is too large",
        })
    }
}

impl core::error::Error for ApplyError {}

/// Appends `data` to `out`, within `max_output` bytes.
pub(super) fn append(out: &mut Vec<u8>, data: &[u8], max_output: usize) -> Result<(), ApplyError> {
    if data.len() > max_output.saturating_sub(out.len()) {
        return Err(ApplyError::TooLarge);
    }
    out.extend_from_slice(data);
    Ok(())
}

/// The rest of a binary delta.
pub(super) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(super) fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The next `N` bytes.
    pub(super) fn array<const N: usize>(&mut self) -> Result<[u8; N], ApplyError> {
        let (bytes, rest) = self.rest.split_first_chunk().ok_or(ApplyError::Invalid)?;
        self.rest = rest;
        Ok(*bytes)
    }

    pub(super) fn byte(&mut self) -> Result<u8, ApplyError> {
        self.array::<1>().map(|[byte]| byte)
    }

    /// The next `length` bytes.
    pub(super) fn take(&mut self, length: u64) -> Result<&'a [u8], ApplyError> {
        let (bytes, rest) = usize::try_from(length)
            .ok()
            .and_then(|length| self.rest.split_at_checked(length))
            .ok_or(ApplyError::Invalid)?;
        self.rest = rest;
        Ok(bytes)
    }
}
