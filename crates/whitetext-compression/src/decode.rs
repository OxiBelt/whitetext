//! The decoder.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

#[cfg(feature = "zstd")]
use titanium_press::zstd;
use titanium_press::{deflate, stream};

use crate::{ContentCoding, UnsupportedCoding};

/// The largest Zstandard window that the `zstd` coding allows: 8 MB, which
/// a decoder must support and an encoder must not exceed (RFC 9659 §3).
pub const ZSTD_MAX_WINDOW: u64 = 8 << 20;

/// The most codings that a [`Decoder`] takes on top of each other. Each one
/// multiplies how much work a few bytes can ask for, and senders have no
/// use for more than one.
pub const MAX_CODINGS: usize = 3;

/// The encoded data between two codings.
const BETWEEN: usize = 16 * 1024;

/// How often the decoder of a coding runs in one call of
/// [`Decoder::decode`] while it only feeds the next one.
const MAX_ROUNDS: usize = 64;

/// How much of the encoded data between two codings a decoder reads at
/// least, and for each byte that it decodes to. More only comes from content
/// that is made to keep the decoder busy, such as empty `gzip` members.
const MAX_UNPRODUCTIVE: (u64, u64) = (8 << 20, 16);

/// The settings of a [`Decoder`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeOptions {
    max_output: Option<u64>,
    raw_deflate: bool,
}

impl DecodeOptions {
    /// No limit on the output, and `deflate` as its specification says.
    pub const fn new() -> Self {
        Self {
            max_output: None,
            raw_deflate: false,
        }
    }

    /// The most bytes that the content may decode to; more is
    /// [`DecodeError::OutputLimit`]. `None`, the default, is unlimited,
    /// for callers that bound what they keep of the output.
    ///
    /// With several codings, the encoded data between them may have twice as
    /// many bytes and 64 KiB more, which is enough unless the content was
    /// flushed very often. Without a limit, it may still not be out of all
    /// proportion to the output: that is `OutputLimit` too.
    pub const fn max_output(mut self, max: Option<u64>) -> Self {
        self.max_output = max;
        self
    }

    /// Whether `deflate` content may also be DEFLATE data without the zlib
    /// format around it (default no). Some senders get this wrong (RFC 9110
    /// §8.4.1.2). Content that starts like a zlib header is still zlib.
    pub const fn raw_deflate(mut self, accept: bool) -> Self {
        self.raw_deflate = accept;
        self
    }
}

/// Why content could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// The content is not valid in its coding.
    Malformed(Malformed),
    /// The content decodes to more than [`DecodeOptions::max_output`].
    OutputLimit,
    /// A Zstandard frame needs a larger window than its coding allows
    /// ([`ZSTD_MAX_WINDOW`]).
    WindowTooLarge,
    /// The content ended before its encoded data did.
    Truncated,
    /// Data follows the end of the encoded data.
    TrailingData,
    /// The content was compressed with another dictionary than the one that
    /// the decoder has.
    #[cfg(feature = "dictionary")]
    OtherDictionary,
    /// The build cannot decode a coding of the content.
    Unsupported(UnsupportedCoding),
}

impl From<UnsupportedCoding> for DecodeError {
    fn from(coding: UnsupportedCoding) -> Self {
        Self::Unsupported(coding)
    }
}

impl DecodeError {
    fn new(coding: &'static str, error: CodecError) -> Self {
        use deflate::DecodeError as Format;
        match error {
            CodecError::Format(Format::OutputLimit) => Self::OutputLimit,
            CodecError::Format(Format::Truncated) => Self::Truncated,
            CodecError::Format(Format::TrailingData) => Self::TrailingData,
            #[cfg(feature = "zstd")]
            CodecError::Format(Format::Zstd(zstd::FormatError::WindowTooLarge)) => {
                Self::WindowTooLarge
            }
            CodecError::Format(error) => Self::Malformed(Malformed { coding, error }),
            #[cfg(feature = "dictionary")]
            CodecError::Dictionary => Self::OtherDictionary,
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed(malformed) => return malformed.fmt(f),
            Self::Unsupported(coding) => return coding.fmt(f),
            Self::OutputLimit => "decoded content exceeds the limit",
            Self::WindowTooLarge => "zstd content needs a window over the limit",
            Self::Truncated => "encoded content is truncated",
            Self::TrailingData => "data after the end of the encoded content",
            #[cfg(feature = "dictionary")]
            Self::OtherDictionary => "content needs another dictionary",
        })
    }
}

impl core::error::Error for DecodeError {}

/// What is wrong with malformed content; the text says more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Malformed {
    coding: &'static str,
    error: deflate::DecodeError,
}

impl Malformed {
    /// The name of the coding whose data is malformed.
    pub fn coding(&self) -> &str {
        self.coding
    }
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid {} content: {}", self.coding, self.error)
    }
}

/// What a [`Decoder`] did in a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// The bytes taken from the input.
    pub consumed: usize,
    /// The bytes written to the output, from its start.
    pub produced: usize,
    /// What the decoder needs next.
    pub status: Status,
}

/// What a [`Decoder`] needs next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// More input: all of it was taken, and nothing is left to write.
    NeedsInput,
    /// Another call, with the input that is left (perhaps none) and room
    /// for output.
    Continue,
}

/// Why a [`Codec`] failed.
pub(crate) enum CodecError {
    Format(deflate::DecodeError),
    /// The data is for another dictionary.
    #[cfg(feature = "dictionary")]
    Dictionary,
}

impl From<deflate::DecodeError> for CodecError {
    fn from(error: deflate::DecodeError) -> Self {
        Self::Format(error)
    }
}

/// A streaming decoder of a format. Its methods are those of
/// `titanium_press::stream::Decode`, which only the types of that crate
/// have.
pub(crate) trait Codec: Send + Sync {
    fn decompress(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<deflate::Progress, CodecError>;
    fn is_done(&self) -> bool;
    fn accepts_input(&self) -> bool;
}

impl<D: stream::Decode + Send + Sync> Codec for D {
    fn decompress(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<deflate::Progress, CodecError> {
        stream::Decode::decompress(self, input, output).map_err(CodecError::Format)
    }

    fn is_done(&self) -> bool {
        stream::Decode::is_done(self)
    }

    fn accepts_input(&self) -> bool {
        stream::Decode::accepts_input(self)
    }
}

/// One coding, and the data encoded in it that is not decoded yet when
/// another coding is on top.
struct Layer {
    name: &'static str,
    codec: Box<dyn Codec>,
    /// `buffer[taken..filled]` is that data; the buffer keeps its length.
    buffer: Vec<u8>,
    taken: usize,
    filled: usize,
    /// The bytes that the codec took and gave, for data between codings.
    consumed: u64,
    produced: u64,
}

impl Layer {
    #[cfg_attr(
        not(any(
            feature = "gzip",
            feature = "deflate",
            feature = "brotli",
            feature = "zstd"
        )),
        allow(unreachable_code, reason = "no coding")
    )]
    fn new(
        coding: ContentCoding,
        max_output: Option<u64>,
        options: &DecodeOptions,
    ) -> Result<Self, UnsupportedCoding> {
        #[cfg(any(feature = "gzip", feature = "deflate"))]
        let inflate = deflate::InflateOptions {
            max_output,
            ..deflate::InflateOptions::default()
        };
        let _ = (max_output, options);
        #[allow(unreachable_patterns, reason = "a build may have every coding")]
        let codec: Box<dyn Codec> = match coding {
            #[cfg(feature = "gzip")]
            ContentCoding::Gzip => Box::new(titanium_press::gzip::Decoder::with_options(inflate)),
            #[cfg(feature = "deflate")]
            ContentCoding::Deflate if options.raw_deflate => {
                Box::new(crate::raw_deflate::Decoder::new(inflate))
            }
            #[cfg(feature = "deflate")]
            ContentCoding::Deflate => {
                Box::new(titanium_press::zlib::Decoder::with_options(inflate))
            }
            #[cfg(feature = "brotli")]
            ContentCoding::Brotli => Box::new(titanium_press::brotli::Decoder::with_options(
                titanium_press::brotli::DecodeOptions { max_output },
            )),
            #[cfg(feature = "zstd")]
            ContentCoding::Zstd => Box::new(zstd::Decoder::with_options(zstd::DecodeOptions {
                max_output,
                max_window: ZSTD_MAX_WINDOW,
                ..zstd::DecodeOptions::default()
            })),
            _ => return Err(UnsupportedCoding::new(coding.name())),
        };
        Ok(Self::with_codec(coding.name(), codec))
    }

    fn with_codec(name: &'static str, codec: Box<dyn Codec>) -> Self {
        Self {
            name,
            codec,
            buffer: Vec::new(),
            taken: 0,
            filled: 0,
            consumed: 0,
            produced: 0,
        }
    }

    fn decompress(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<deflate::Progress, DecodeError> {
        let progress = self
            .codec
            .decompress(input, output)
            .map_err(|error| DecodeError::new(self.name, error))?;
        if progress.consumed < input.len() && self.codec.is_done() && !self.codec.accepts_input() {
            return Err(DecodeError::TrailingData);
        }
        Ok(progress)
    }
}

/// Decodes content in one coding, or in several on top of each other.
///
/// Any split of the input and output gives the same data and the same
/// result, with two exceptions for several codings: if more than one is
/// invalid, which of them the error names can differ, and so can the point
/// from which data between them is out of proportion to the output
/// ([`DecodeOptions::max_output`]). Once a call fails, every later one returns
/// the same error. Content is complete only once [`finish`](Self::finish) says
/// so.
pub struct Decoder {
    /// In the order in which they are decoded.
    layers: Vec<Layer>,
    /// The bytes that content without a coding may still have.
    plain: Option<u64>,
    started: bool,
    error: Option<DecodeError>,
}

impl Decoder {
    /// A decoder of `coding`. Fails if the build does not have its feature.
    pub fn new(coding: ContentCoding, options: &DecodeOptions) -> Result<Self, UnsupportedCoding> {
        let layer = Layer::new(coding, options.max_output, options)?;
        Ok(Self::with_layers(Vec::from([layer]), options))
    }

    /// A decoder of content whose `Content-Encoding` lists `names`: the
    /// codings in the order in which they were applied (RFC 9110 §8.4), as
    /// [`content_codings`](crate::content_codings) returns them. Without
    /// any name, the content passes through.
    ///
    /// Fails with the first name that the build has no codec for, and with
    /// the first one that is more than [`MAX_CODINGS`].
    pub fn for_codings<S: AsRef<str>>(
        names: &[S],
        options: &DecodeOptions,
    ) -> Result<Self, UnsupportedCoding> {
        Self::build(names, options, |_, _| None)
    }

    /// A decoder like that of [`for_codings`](Self::for_codings), which
    /// also decodes `dcz` content (RFC 9842 §5) that was compressed with
    /// `dictionary`. Content for another dictionary is
    /// [`DecodeError::OtherDictionary`].
    ///
    /// The decoder has a copy of the dictionary, and a window of up to
    /// [`max_window`](crate::dictionary::max_window).
    #[cfg(feature = "dictionary")]
    pub fn with_dictionary<S: AsRef<str>>(
        names: &[S],
        options: &DecodeOptions,
        dictionary: &crate::dictionary::Dictionary,
    ) -> Result<Self, UnsupportedCoding> {
        use crate::dictionary::{DCZ, Decoder};
        Self::build(names, options, |name, max_output| {
            name.eq_ignore_ascii_case(DCZ).then(|| {
                let codec = Decoder::new(dictionary, max_output);
                Layer::with_codec(DCZ, Box::new(codec))
            })
        })
    }

    /// Makes the layers of `names`: `special` those that have no
    /// [`ContentCoding`], given the name and the limit on the output.
    fn build<S: AsRef<str>>(
        names: &[S],
        options: &DecodeOptions,
        special: impl Fn(&str, Option<u64>) -> Option<Layer>,
    ) -> Result<Self, UnsupportedCoding> {
        if let Some(name) = names.get(MAX_CODINGS) {
            return Err(UnsupportedCoding::new(name.as_ref().to_ascii_lowercase()));
        }
        let mut layers = Vec::with_capacity(names.len());
        for (index, name) in names.iter().enumerate().rev() {
            let name = name.as_ref();
            // What a coding on top decodes to is encoded once more, which
            // can make it a little longer than the content.
            let max = options.max_output.map(|max| match index {
                0 => max,
                _ => max.saturating_mul(2).saturating_add(64 << 10),
            });
            if let Some(layer) = special(name, max) {
                layers.push(layer);
                continue;
            }
            let coding = ContentCoding::from_name(name)
                .ok_or_else(|| UnsupportedCoding::new(name.to_ascii_lowercase()))?;
            layers.push(Layer::new(coding, max, options)?);
        }
        Ok(Self::with_layers(layers, options))
    }

    fn with_layers(layers: Vec<Layer>, options: &DecodeOptions) -> Self {
        Self {
            layers,
            plain: options.max_output,
            started: false,
            error: None,
        }
    }

    /// Decodes from `input` into `output`, which must not be empty.
    ///
    /// The call returns when the input is used up or the output is full,
    /// and with several codings also after some work without any output.
    pub fn decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<Progress, DecodeError> {
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        self.started |= !input.is_empty();
        let mut rest = input;
        let mut rounds = MAX_ROUNDS;
        let result = if self.layers.is_empty() {
            let len = input.len().min(output.len());
            output[..len].copy_from_slice(&input[..len]);
            rest = &input[len..];
            match &mut self.plain {
                Some(max) if len as u64 > *max => Err(DecodeError::OutputLimit),
                Some(max) => {
                    *max -= len as u64;
                    Ok((len, false))
                }
                None => Ok((len, false)),
            }
        } else {
            pull(&mut self.layers, &mut rest, output, &mut rounds)
        };
        match result {
            Ok((produced, more)) => Ok(Progress {
                consumed: input.len() - rest.len(),
                produced,
                status: if more || !rest.is_empty() {
                    Status::Continue
                } else {
                    Status::NeedsInput
                },
            }),
            Err(error) => {
                self.error = Some(error.clone());
                Err(error)
            }
        }
    }

    /// Checks that the content was complete, once all of it was decoded:
    /// [`DecodeError::Truncated`] otherwise. Content without a single byte
    /// is complete, since senders name a coding for empty content too.
    pub fn finish(&self) -> Result<(), DecodeError> {
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        let complete = |layer: &Layer| layer.codec.is_done() && layer.taken == layer.filled;
        if self.started && !self.layers.iter().all(complete) {
            return Err(DecodeError::Truncated);
        }
        Ok(())
    }
}

impl fmt::Debug for Decoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<_> = self.layers.iter().map(|layer| layer.name).collect();
        f.debug_struct("Decoder")
            .field("layers", &names)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// Decodes from the last of `layers`, which reads what the ones before it
/// decode, and the first one `input`. Returns the bytes written, and
/// whether there may be more without more input.
fn pull(
    layers: &mut [Layer],
    input: &mut &[u8],
    output: &mut [u8],
    rounds: &mut usize,
) -> Result<(usize, bool), DecodeError> {
    let Some((layer, before)) = layers.split_last_mut() else {
        return Ok((0, false));
    };
    if before.is_empty() {
        let progress = layer.decompress(input, output)?;
        *input = &input[progress.consumed..];
        let more = progress.status == deflate::Status::NeedsOutput;
        return Ok((progress.produced, more));
    }
    let mut buffer = core::mem::take(&mut layer.buffer);
    buffer.resize(BETWEEN, 0);
    let result = relay(layer, before, &mut buffer, input, output, rounds);
    layer.buffer = buffer;
    result
}

/// Decodes from `layer`, whose buffer is `buffer`, and fills that from the
/// layers `before` it.
fn relay(
    layer: &mut Layer,
    before: &mut [Layer],
    buffer: &mut [u8],
    input: &mut &[u8],
    output: &mut [u8],
    rounds: &mut usize,
) -> Result<(usize, bool), DecodeError> {
    let mut more = true;
    loop {
        // The codec comes first: it may have output that needs no input.
        let encoded = &buffer[layer.taken..layer.filled];
        let progress = layer.decompress(encoded, output)?;
        layer.taken += progress.consumed;
        layer.consumed += progress.consumed as u64;
        layer.produced += progress.produced as u64;
        let (least, factor) = MAX_UNPRODUCTIVE;
        if layer.consumed > least.saturating_add(layer.produced.saturating_mul(factor)) {
            return Err(DecodeError::OutputLimit);
        }
        if progress.produced > 0 || progress.status == deflate::Status::NeedsOutput {
            return Ok((progress.produced, true));
        }
        let left = layer.taken < layer.filled;
        if *rounds == 0 || !(more || left) {
            return Ok((0, more || left));
        }
        *rounds -= 1;
        // Otherwise the next gzip member or Zstandard frame follows.
        if !left {
            let (len, again) = pull(before, input, buffer, rounds)?;
            (layer.taken, layer.filled) = (0, len);
            more = again || !input.is_empty();
        }
    }
}

#[cfg(test)]
#[path = "decode_tests.rs"]
mod tests;
