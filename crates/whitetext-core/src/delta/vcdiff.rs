//! VCDIFF (RFC 3284), the delta coding `vcdiff`.
//!
//! A delta is a header and a sequence of windows, each of which makes the
//! next part of the target from a segment of the base, or of the target so
//! far, with three instructions: `ADD` new data, `COPY` from the segment or
//! from the window itself, and `RUN`, one byte repeated.
//!
//! [`apply`] reads all that RFC 3284 defines, application-defined code
//! tables (§7) included. It has no secondary compressor, since none is
//! registered (§15), and refuses the extensions of other programs, such as
//! the checksums and application headers of xdelta3 (its options `-n` and
//! `-A` leave them out, and `-S none` its compressors).
//!
//! [`encode`] writes windows of up to 1 MiB with the default code table,
//! each with the whole base as its segment.

mod decode;
mod encode;
mod table;

pub use decode::apply;
pub use encode::encode;

/// The start of every delta: `VCD` with the high bits set, and the version.
const MAGIC: [u8; 4] = [0xd6, 0xc3, 0xc4, 0];

/// `Hdr_Indicator`: a secondary compressor is named (§4.1).
const VCD_DECOMPRESS: u8 = 1;
/// `Hdr_Indicator`: a code table follows.
const VCD_CODETABLE: u8 = 2;

/// `Win_Indicator`: the segment is one of the base (§4.2).
const VCD_SOURCE: u8 = 1;
/// `Win_Indicator`: the segment is one of the target.
const VCD_TARGET: u8 = 2;

/// The address modes that do not use a cache (§5.3).
const VCD_SELF: u8 = 0;
const VCD_HERE: u8 = 1;

#[cfg(test)]
mod tests;
