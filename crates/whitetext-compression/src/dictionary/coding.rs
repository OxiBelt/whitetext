//! The content codings that need a dictionary (RFC 9842 §4, §5).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

#[cfg(feature = "brotli")]
use titanium_press::dcb;
use titanium_press::dcz;
use whitetext_core::HeaderValue;
use whitetext_core::negotiation::same_coding;

use super::{Dictionary, DictionaryHash, PreparedDictionary};
use crate::decode::{Codec, ZSTD_MAX_WINDOW};
use crate::encode::{self, EncodeOptions};

/// The largest `dcz` window whatever the dictionary is: 128 MB.
const MAX_WINDOW: u64 = 128 << 20;

/// A content coding that compresses with a dictionary.
///
/// The values exist whatever the features of the build;
/// [`is_supported`](Self::is_supported) tells whether the build has the
/// codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DictionaryCoding {
    /// `dcb`, Dictionary-Compressed Brotli (§4): Shared Brotli (RFC 9841)
    /// with a window of at most 16 MB, and the dictionary as a prefix.
    Dcb,
    /// `dcz`, Dictionary-Compressed Zstandard (§5): Zstandard (RFC 8878)
    /// with a raw dictionary, and a window of at most [`max_window`].
    Dcz,
}

impl DictionaryCoding {
    /// Both codings, the one that compresses better first.
    pub const ALL: &'static [Self] = &[Self::Dcb, Self::Dcz];

    /// The codings that this build has, in the order of [`ALL`](Self::ALL).
    pub fn supported() -> impl Iterator<Item = Self> {
        Self::ALL.iter().copied().filter(|c| c.is_supported())
    }

    /// The name of the coding in the HTTP Content Coding Registry.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Dcb => "dcb",
            Self::Dcz => "dcz",
        }
    }

    /// The coding of this name, without regard to case.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|coding| same_coding(coding.name(), name))
    }

    /// Whether this build has the codec: `dcb` needs the feature `brotli`,
    /// and `dcz` only that of dictionaries.
    pub const fn is_supported(self) -> bool {
        match self {
            Self::Dcb => cfg!(feature = "brotli"),
            Self::Dcz => true,
        }
    }

    /// The value of a `Content-Encoding` of this coding alone.
    pub const fn to_header_value(self) -> HeaderValue {
        HeaderValue::from_static(self.name())
    }

    /// The start of content in this coding, 36 bytes for `dcb` and 40 for
    /// `dcz`: a fixed number, then the hash of the dictionary.
    ///
    /// What follows is a Shared Brotli or a Zstandard stream that was
    /// compressed with the dictionary as a raw one. This is for content that
    /// another tool compressed, such as `brotli -D` or `zstd --patch-from`.
    pub fn header(self, hash: DictionaryHash) -> Vec<u8> {
        let magic: &[u8] = match self {
            Self::Dcb => &[0xff, 0x44, 0x43, 0x42],
            // The header of a Zstandard frame that decoders skip, with 32
            // bytes, which are the hash.
            Self::Dcz => &[0x5e, 0x2a, 0x4d, 0x18, 0x20, 0, 0, 0],
        };
        [magic, hash.as_bytes()].concat()
    }

    /// The decoder of the coding; `None` if the build does not have it.
    pub(crate) fn decoder(
        self,
        dictionary: &Dictionary,
        max_output: Option<u64>,
    ) -> Option<Box<dyn Codec>> {
        let dictionary = dictionary.0.clone();
        // The codecs only refuse dictionaries that are shorter than a
        // `Dictionary` can be.
        match self {
            #[cfg(feature = "brotli")]
            Self::Dcb => {
                let options = dcb::DecodeOptions { max_output };
                let decoder = dcb::Decoder::new(dictionary, options).ok()?;
                Some(Box::new(decoder))
            }
            #[cfg(not(feature = "brotli"))]
            Self::Dcb => None,
            Self::Dcz => {
                let options = dcz::DecodeOptions {
                    max_output,
                    max_window: max_window(dictionary.bytes().len()),
                };
                let decoder = dcz::Decoder::new(dictionary, options).ok()?;
                Some(Box::new(decoder))
            }
        }
    }

    /// The encoder of the coding; `None` if the build does not have it.
    pub(crate) fn encoder(
        self,
        dictionary: &PreparedDictionary,
        options: &EncodeOptions,
    ) -> Option<Box<dyn encode::Codec>> {
        let dictionary = dictionary.index.clone();
        match self {
            #[cfg(feature = "brotli")]
            Self::Dcb => {
                let options = dcb::EncodeOptions {
                    level: options.brotli,
                };
                let encoder = dcb::Encoder::new(dictionary, options).ok()?;
                Some(Box::new(encoder))
            }
            #[cfg(not(feature = "brotli"))]
            Self::Dcb => None,
            Self::Dcz => {
                // The window is that of §5 without a limit of our own.
                let options = dcz::EncodeOptions {
                    level: options.zstd,
                    ..dcz::EncodeOptions::default()
                };
                let encoder = dcz::Encoder::new(dictionary, options).ok()?;
                Some(Box::new(encoder))
            }
        }
    }
}

impl fmt::Display for DictionaryCoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The largest window of `dcz` content with a dictionary of `len` bytes: 8
/// MB or 1.25 times the length, whichever is greater, up to 128 MB (§5).
pub fn max_window(len: usize) -> u64 {
    let len = len as u64;
    len.saturating_add(len / 4)
        .clamp(ZSTD_MAX_WINDOW, MAX_WINDOW)
}
