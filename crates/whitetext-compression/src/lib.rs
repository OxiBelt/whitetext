//! The HTTP content codings (RFC 9110 §8.4.1) of whitetext, without I/O.
//!
//! The formats come from
//! [`titanium-press`](https://crates.io/crates/titanium-press); this crate
//! is what HTTP adds to them: which format a coding's name stands for, the
//! limits of the coding, several codings on top of each other, and which
//! coding a response gets.
//!
//! | Feature | Coding | Format |
//! |---|---|---|
//! | `gzip` | `gzip`, `x-gzip` | RFC 1952, one or more members |
//! | `deflate` | `deflate` | zlib (RFC 1950) around DEFLATE (RFC 1951) |
//! | `brotli` | `br` | RFC 7932 |
//! | `zstd` | `zstd` | RFC 8878, windows of at most 8 MB (RFC 9659) |
//!
//! All are on by default. The feature `dictionary`, which is not, adds
//! `dictionary`: compression dictionaries and the decoders of the codings
//! `dcz` and, with `brotli`, `dcb` (RFC 9842). The `compress` coding (LZW,
//! RFC 9110 §8.4.1.1) is not supported.
//!
//! - [`ContentCoding`]: the codings, and those of a message
//!   ([`content_codings`]);
//! - [`Decoder`]: decodes one coding, or all of a `Content-Encoding`;
//! - [`Encoder`]: encodes one coding;
//! - [`negotiate`]: chooses the coding of a response from its request's
//!   `Accept-Encoding`, and changes the response's fields to match.
//!
//! The caller moves the bytes. The high-level API of the `whitetext` crate
//! builds on this crate.
//!
//! ```
//! # #[cfg(feature = "gzip")] {
//! use whitetext_compression::{ContentCoding, DecodeOptions, Decoder, EncodeOptions, Encoder};
//!
//! let mut encoder = Encoder::new(ContentCoding::Gzip, &EncodeOptions::new()).unwrap();
//! let mut encoded = Vec::new();
//! encoder.encode(b"hello, ", &mut encoded);
//! encoder.encode(b"world", &mut encoded);
//! encoder.finish(&mut encoded);
//!
//! let options = DecodeOptions::new().max_output(Some(1 << 20));
//! let mut decoder = Decoder::new(ContentCoding::Gzip, &options).unwrap();
//! let mut data = [0; 64];
//! let progress = decoder.decode(&encoded, &mut data).unwrap();
//! decoder.finish().unwrap();
//! assert_eq!(&data[..progress.produced], b"hello, world");
//! # }
//! ```
//!
//! # Untrusted input
//!
//! Every decoder returns an error for malformed input and never panics on it. A
//! few encoded bytes can stand for many megabytes, so a decoder writes into the
//! caller's buffer and keeps no more than the window of the format: 32 KiB for
//! `gzip` and `deflate`, 16 MiB for `br` and `dcb`, 8 MiB for `zstd` and up
//! to 128 MiB for `dcz`, depending on the dictionary. Whoever collects the
//! output has to bound it, with [`DecodeOptions::max_output`] for instance.
//!
//! Compressing a secret together with data that an attacker chooses can
//! give the secret away through the length of the result, over TLS too
//! (the BREACH attack). Do not compress such responses, or keep the
//! attacker's data out of them.
#![no_std]

extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod coding;
mod decode;
#[cfg(feature = "dictionary")]
pub mod dictionary;
mod encode;
pub mod negotiate;
#[cfg(feature = "deflate")]
mod raw_deflate;

pub use coding::{ContentCoding, UnsupportedCoding, content_codings};
pub use decode::{
    DecodeError, DecodeOptions, Decoder, MAX_CODINGS, Malformed, Progress, Status, ZSTD_MAX_WINDOW,
};
pub use encode::{EncodeOptions, Encoder, InvalidLevel};
