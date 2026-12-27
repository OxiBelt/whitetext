//! `deflate` content that may lack the zlib format around its DEFLATE data
//! (RFC 9110 §8.4.1.2).

use titanium_press::deflate::{DecodeError, InflateOptions, Inflater, Progress, Status};
use titanium_press::zlib;

use crate::decode::Codec;

/// A decoder that looks at the first two bytes to tell which one it is.
pub(crate) enum Decoder {
    /// Nothing or the first byte was read.
    Start(InflateOptions, Option<u8>),
    Zlib(zlib::Decoder),
    Raw(Inflater),
}

impl Decoder {
    pub(crate) fn new(options: InflateOptions) -> Self {
        Self::Start(options, None)
    }

    /// Goes on with the decoder of the format, after `first` and before
    /// `second`. The two are a zlib header if the method is DEFLATE, the
    /// window is one that exists and the check bits fit (RFC 1950 §2.2).
    fn choose(options: InflateOptions, first: u8, second: u8) -> Result<Self, DecodeError> {
        let check = u16::from_be_bytes([first, second]) % 31 == 0;
        let mut decoder = if first & 0x0f == 8 && first >> 4 <= 7 && check {
            Self::Zlib(zlib::Decoder::with_options(options))
        } else {
            Self::Raw(Inflater::with_options(options))
        };
        // One byte holds no output yet: the shortest code of a literal
        // comes after the three bits of a block header, and a fixed code
        // has seven bits at least.
        let progress = decoder.decompress(&[first], &mut [])?;
        debug_assert_eq!(progress.consumed, 1);
        Ok(decoder)
    }
}

impl Codec for Decoder {
    fn decompress(&mut self, mut input: &[u8], output: &mut [u8]) -> Result<Progress, DecodeError> {
        let mut held = 0;
        if let Self::Start(options, first) = self {
            let options = *options;
            if first.is_none()
                && let Some((&byte, rest)) = input.split_first()
            {
                *first = Some(byte);
                input = rest;
                held = 1;
            }
            match (*first, input.first()) {
                (Some(first), Some(&second)) => *self = Self::choose(options, first, second)?,
                _ => {
                    return Ok(Progress {
                        consumed: held,
                        produced: 0,
                        status: Status::NeedsInput,
                    });
                }
            }
        }
        let mut progress = match self {
            Self::Zlib(decoder) => decoder.decompress(input, output)?,
            Self::Raw(decoder) => decoder.decompress(input, output)?,
            Self::Start(..) => unreachable!("a format was chosen"),
        };
        progress.consumed += held;
        Ok(progress)
    }

    fn is_done(&self) -> bool {
        match self {
            Self::Start(..) => false,
            Self::Zlib(decoder) => decoder.is_done(),
            Self::Raw(decoder) => decoder.is_done(),
        }
    }

    fn accepts_input(&self) -> bool {
        !self.is_done()
    }
}
