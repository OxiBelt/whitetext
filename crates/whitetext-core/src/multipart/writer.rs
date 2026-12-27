//! Writing `multipart` bodies.

use alloc::vec::Vec;

use super::Boundary;
use crate::header::HeaderMap;
use crate::mime::write_headers;

/// Writes the delimiters and header sections of a `multipart` body (RFC
/// 2046 §5.1.1). The caller writes the data of each part after its
/// [`part`](Self::part).
///
/// The data must not hold the boundary ([`Boundary::occurs_in`]).
#[derive(Clone, Debug)]
pub struct Writer {
    boundary: Boundary,
    started: bool,
}

impl Writer {
    /// A writer at the start of a body.
    pub fn new(boundary: Boundary) -> Self {
        Self {
            boundary,
            started: false,
        }
    }

    /// The boundary.
    pub fn boundary(&self) -> &Boundary {
        &self.boundary
    }

    /// Ends the part before, if any, and starts one with `headers`,
    /// appending to `out`.
    pub fn part(&mut self, headers: &HeaderMap, out: &mut Vec<u8>) {
        self.delimiter(out);
        out.extend_from_slice(b"\r\n");
        write_headers(headers, out);
        out.extend_from_slice(b"\r\n");
    }

    /// Ends the last part and the body, appending to `out`.
    ///
    /// RFC 2046 asks for at least one part; a body without any, as browsers
    /// send for an empty form, is only the closing delimiter.
    pub fn finish(mut self, out: &mut Vec<u8>) {
        self.delimiter(out);
        out.extend_from_slice(b"--\r\n");
    }

    fn delimiter(&mut self, out: &mut Vec<u8>) {
        if self.started {
            out.extend_from_slice(b"\r\n");
        }
        self.started = true;
        out.extend_from_slice(b"--");
        out.extend_from_slice(self.boundary.as_str().as_bytes());
    }
}
