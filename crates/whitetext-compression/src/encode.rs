//! The encoder.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use titanium_press::stream::Encode;
use titanium_press::{brotli, deflate, zstd};

use crate::{ContentCoding, UnsupportedCoding};

/// The highest Zstandard level whose window is at most 8 MB, which RFC 9659
/// §3 demands of the `zstd` coding.
const ZSTD_MAX_LEVEL: i32 = 19;

/// The level of each coding.
///
/// The defaults suit content that is compressed while it is sent. Levels of
/// 10 and 11 for `br` and above 12 for `zstd` are for content that is
/// compressed once and sent often: they are slow, need up to hundreds of
/// megabytes of memory, and hold input back until they have a megabyte or
/// more of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeOptions {
    deflate: deflate::Level,
    gzip: deflate::Level,
    pub(crate) brotli: brotli::Level,
    pub(crate) zstd: zstd::Level,
}

/// The level of `br` for content that is compressed while it is sent.
const BROTLI_LEVEL: brotli::Level = match brotli::Level::new(5) {
    Some(level) => level,
    None => brotli::Level::DEFAULT,
};

impl EncodeOptions {
    /// Level 6 for `gzip` and `deflate`, 5 for `br` and 3 for `zstd`.
    pub const fn new() -> Self {
        Self {
            deflate: deflate::Level::DEFAULT,
            gzip: deflate::Level::DEFAULT,
            brotli: BROTLI_LEVEL,
            zstd: zstd::Level::DEFAULT,
        }
    }

    /// These options with `level` for `coding`: from 0 to 9 for `gzip` and
    /// `deflate`, from 0 to 11 for `br`, and up to 19 for `zstd`, below 0
    /// for faster levels than 1, but not 0. The Zstandard levels above 19
    /// use windows of more than the 8 MB that RFC 9659 allows.
    ///
    /// The codings with a dictionary (RFC 9842) have the levels of the ones
    /// without: `dcb` that of `br`, and `dcz` that of `zstd`.
    pub fn level(mut self, coding: ContentCoding, level: i32) -> Result<Self, InvalidLevel> {
        let invalid = InvalidLevel { coding, level };
        let small = u8::try_from(level);
        match coding {
            ContentCoding::Gzip | ContentCoding::Deflate => {
                let level = small.ok().and_then(deflate::Level::new).ok_or(invalid)?;
                if coding == ContentCoding::Gzip {
                    self.gzip = level;
                } else {
                    self.deflate = level;
                }
            }
            ContentCoding::Brotli => {
                self.brotli = small.ok().and_then(brotli::Level::new).ok_or(invalid)?;
            }
            ContentCoding::Zstd => {
                self.zstd = Some(level)
                    .filter(|&level| level <= ZSTD_MAX_LEVEL)
                    .and_then(zstd::Level::new)
                    .ok_or(invalid)?;
            }
        }
        Ok(self)
    }
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// A level that a coding does not have ([`EncodeOptions::level`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidLevel {
    coding: ContentCoding,
    level: i32,
}

impl fmt::Display for InvalidLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} has no level {}", self.coding, self.level)
    }
}

impl core::error::Error for InvalidLevel {}

/// A streaming encoder of the formats, whose last call takes a box.
pub(crate) trait Codec: Encode + Send + Sync {
    fn finish_boxed(self: Box<Self>, output: &mut Vec<u8>);
}

impl<E: Encode + Send + Sync> Codec for E {
    fn finish_boxed(self: Box<Self>, output: &mut Vec<u8>) {
        (*self).finish(output);
    }
}

/// Encodes content in one coding.
///
/// The output does not depend on how the input is split between calls, only
/// on the [`flush`](Self::flush) calls between them.
pub struct Encoder {
    name: &'static str,
    codec: Box<dyn Codec>,
}

impl Encoder {
    /// An encoder of `coding`. Fails if the build does not have its
    /// feature.
    #[cfg_attr(
        not(any(
            feature = "gzip",
            feature = "deflate",
            feature = "brotli",
            feature = "zstd"
        )),
        allow(unreachable_code, unused_variables, reason = "no coding")
    )]
    pub fn new(coding: ContentCoding, options: &EncodeOptions) -> Result<Self, UnsupportedCoding> {
        #[allow(unreachable_patterns, reason = "a build may have every coding")]
        let codec: Box<dyn Codec> = match coding {
            #[cfg(feature = "gzip")]
            ContentCoding::Gzip => Box::new(titanium_press::gzip::Encoder::new(options.gzip)),
            #[cfg(feature = "deflate")]
            ContentCoding::Deflate => Box::new(titanium_press::zlib::Encoder::new(options.deflate)),
            #[cfg(feature = "brotli")]
            ContentCoding::Brotli => Box::new(brotli::Encoder::new(options.brotli)),
            #[cfg(feature = "zstd")]
            ContentCoding::Zstd => Box::new(zstd::Encoder::new(options.zstd)),
            _ => return Err(UnsupportedCoding::new(coding.name())),
        };
        Ok(Self {
            name: coding.name(),
            codec,
        })
    }

    /// An encoder of `coding` with `dictionary` (RFC 9842), which the
    /// recipient must have too. Fails if the build does not have the coding.
    #[cfg(feature = "dictionary")]
    pub fn with_dictionary(
        coding: crate::dictionary::DictionaryCoding,
        dictionary: &crate::dictionary::PreparedDictionary,
        options: &EncodeOptions,
    ) -> Result<Self, UnsupportedCoding> {
        let name = coding.name();
        match coding.encoder(dictionary, options) {
            Some(codec) => Ok(Self { name, codec }),
            None => Err(UnsupportedCoding::new(name)),
        }
    }

    /// The name of the coding.
    pub fn coding(&self) -> &'static str {
        self.name
    }

    /// Encodes `input`, appending what is complete to `output`. The encoder
    /// may hold input back until a later call.
    pub fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) {
        self.codec.write(input, output);
    }

    /// Appends all that a decoder needs to decode the input so far. Each
    /// call costs a few bytes, and makes what follows compress less.
    pub fn flush(&mut self, output: &mut Vec<u8>) {
        self.codec.flush(output);
    }

    /// Ends the content, appending the rest of it to `output`. Without any
    /// input this is the encoding of empty content, which is not empty.
    pub fn finish(self, output: &mut Vec<u8>) {
        self.codec.finish_boxed(output);
    }

    /// The bytes of input so far.
    pub fn total_in(&self) -> u64 {
        self.codec.total_in()
    }
}

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encoder")
            .field("coding", &self.name)
            .field("total_in", &self.total_in())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "encode_tests.rs"]
pub(crate) mod tests;
