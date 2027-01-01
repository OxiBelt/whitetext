//! Byte range patches (draft-ietf-httpapi-patch-byterange-05), without
//! I/O: `PATCH` requests that write at given positions of a resource.
//!
//! A patch has one or more parts, each with the header fields that say
//! where its data goes ([`Target`]): `Content-Range`, or `Content-Offset`
//! ([`ContentOffset`]) when the sender does not know the end yet. The three
//! media types ([`Format`]) say the same in different ways:
//!
//! - `message/byterange`, one part as in an HTTP message (§3.2);
//! - `multipart/byteranges`, the format of partial responses (§3.1);
//! - `application/byteranges`, a binary format with a length before each
//!   string (§3.3).
//!
//! [`Parser`] takes a patch in pieces of any size and gives its parts back
//! as [`Event`]s, without holding their data, and [`Writer`] writes what
//! goes around the data. [`Resource`] says what a server does with each
//! part, within [`ApplyLimits`]. [`Patch`] does all of this for a patch and
//! a document in memory.
//!
//! [`SegmentedUpload`] is the client of an upload in segments, which can go
//! on after an interruption (§6).
//!
//! ```
//! use whitetext_core::byterange_patch::{Event, Format, Limits, Parser, Target};
//!
//! let mut parser = Parser::new(&Format::Message, Limits::default());
//! parser.push(b"Content-Range: bytes 2-5/12\r\n\r\nwxyz");
//! parser.finish();
//! let Some(Event::Part(part)) = parser.next()? else { panic!() };
//! assert_eq!(part.target, Target::Range { range: 2..6, complete: Some(12) });
//! assert_eq!(parser.next()?, Some(Event::Data(b"wxyz".to_vec())));
//! assert_eq!(parser.next()?, Some(Event::PartEnd));
//! assert_eq!(parser.next()?, Some(Event::End));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! The `transaction` preference (§4) is
//! [`Prefer::transaction`](crate::prefer::Prefer::transaction), and
//! [`AcceptPatch`](crate::patch::AcceptPatch) announces the formats (§5),
//! [`ACCEPT_PATCH`] all of them.
//!
//! This is an Internet-Draft: the formats can still change.

mod apply;
mod binary;
mod message;
mod parser;
mod patch;
mod target;
mod upload;
mod writer;

#[cfg(test)]
mod apply_tests;
#[cfg(test)]
mod parser_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod upload_tests;

// The capsule module's varint code, shared without the capsule feature.
#[cfg(not(feature = "capsule"))]
#[allow(dead_code, unreachable_pub)]
#[path = "../capsule/varint.rs"]
mod varint;

#[cfg(feature = "capsule")]
use crate::capsule::varint;

use crate::HeaderValue;
use crate::media_type::MediaType;
use crate::multipart::Boundary;

pub use crate::multipart::Limits;
pub use apply::{ApplyError, ApplyLimits, Resource, Step};
pub use parser::{Error, Event, Parser, Part};
pub use patch::{Patch, PatchPart};
pub use target::{ContentOffset, InvalidContentOffset, Target, TargetError};
pub use upload::{SegmentedUpload, UploadFailure, UploadRequest};
pub use writer::{WriteError, Writer};

/// The media type of a patch with one part (§3.2).
pub const MESSAGE_BYTERANGE: &str = "message/byterange";
/// The media type of a patch in the format of partial responses (§3.1).
pub const MULTIPART_BYTERANGES: &str = "multipart/byteranges";
/// The media type of a patch in the binary format (§3.3).
pub const APPLICATION_BYTERANGES: &str = "application/byteranges";

/// An `Accept-Patch` value with the media types of all formats (§5).
pub const ACCEPT_PATCH: &str = "message/byterange, multipart/byteranges, application/byteranges";

/// The format of a patch, which its `Content-Type` gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Format {
    /// `message/byterange`: one part.
    Message,
    /// `multipart/byteranges` with this boundary.
    Multipart(Boundary),
    /// `application/byteranges`.
    Binary,
}

impl Format {
    /// The format of content with this media type; `None` for another
    /// media type and for `multipart/byteranges` without a valid boundary.
    pub fn from_media_type(media_type: &MediaType) -> Option<Self> {
        match media_type.essence() {
            MESSAGE_BYTERANGE => Some(Self::Message),
            APPLICATION_BYTERANGES => Some(Self::Binary),
            MULTIPART_BYTERANGES => Boundary::from_media_type(media_type)
                .ok()
                .map(Self::Multipart),
            _ => None,
        }
    }

    /// The media type, without the boundary.
    pub fn essence(&self) -> &'static str {
        match self {
            Self::Message => MESSAGE_BYTERANGE,
            Self::Multipart(_) => MULTIPART_BYTERANGES,
            Self::Binary => APPLICATION_BYTERANGES,
        }
    }

    /// The `Content-Type` of a patch in this format.
    pub fn content_type(&self) -> HeaderValue {
        match self {
            Self::Multipart(boundary) => boundary.content_type(),
            _ => HeaderValue::from_static(self.essence()),
        }
    }
}
