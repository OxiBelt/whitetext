//! The `SERVER_CERTIFICATE` frame of
//! draft-ietf-httpbis-secondary-server-certs-03 (§5.1).
//!
//! It is an extension frame, which the decoder returns as
//! [`Frame::Unknown`](super::Frame::Unknown):
//! [`ServerCertificateFrame::decode`] reads its payload.

use super::encode::{check_len, put_header};
use super::{EncodeError, ErrorCode, FrameError, FrameType, StreamId, Unknown};

/// A `SERVER_CERTIFICATE` frame: a server proves that it has the key of
/// another certificate than that of the TLS handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerCertificateFrame<'a> {
    /// The exported authenticator (RFC 9261), which is opaque to HTTP/2
    /// and not checked here.
    pub authenticator: &'a [u8],
}

impl<'a> ServerCertificateFrame<'a> {
    /// Reads a `SERVER_CERTIFICATE` frame that the decoder returned as
    /// unknown, or `None` if `frame` has another type. One on a stream
    /// other than 0 is a connection error. The frame has no flags.
    pub fn decode(frame: &Unknown<'a>) -> Option<Result<Self, FrameError>> {
        if frame.header.frame_type != FrameType::SERVER_CERTIFICATE {
            return None;
        }
        if !frame.header.stream_id.is_zero() {
            return Some(Err(FrameError::connection(
                ErrorCode::PROTOCOL_ERROR,
                "SERVER_CERTIFICATE on a stream other than 0",
            )));
        }
        Some(Ok(Self {
            authenticator: frame.payload,
        }))
    }
}

/// Appends a `SERVER_CERTIFICATE` frame on stream 0 with `authenticator`.
/// The caller keeps it within the peer's `SETTINGS_MAX_FRAME_SIZE`. Fails
/// for an oversized one.
pub fn encode_server_certificate(
    out: &mut Vec<u8>,
    authenticator: &[u8],
) -> Result<(), EncodeError> {
    check_len(authenticator.len())?;
    put_header(
        out,
        authenticator.len(),
        FrameType::SERVER_CERTIFICATE,
        0,
        StreamId::ZERO,
    );
    out.extend_from_slice(authenticator);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{DEFAULT_MAX_FRAME_SIZE, Frame, MAX_MAX_FRAME_SIZE, decode_frame};
    use super::*;

    fn unknown(bytes: &[u8]) -> Unknown<'_> {
        match decode_frame(bytes, DEFAULT_MAX_FRAME_SIZE) {
            Some((len, Ok(Frame::Unknown(u)))) if len == bytes.len() => u,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn frames_read_back() {
        for authenticator in [&b""[..], b"\x0b\x00\x00\x00"] {
            let mut out = Vec::new();
            encode_server_certificate(&mut out, authenticator).unwrap();
            assert_eq!(out[3..9], [0xf5, 0, 0, 0, 0, 0]);
            let frame = ServerCertificateFrame::decode(&unknown(&out));
            assert_eq!(frame, Some(Ok(ServerCertificateFrame { authenticator })));
        }
    }

    #[test]
    fn only_stream_zero_carries_it() {
        let frame = unknown(b"\0\0\x01\xf5\0\0\0\0\x01x");
        let error = ServerCertificateFrame::decode(&frame).unwrap().unwrap_err();
        assert_eq!(error.code(), ErrorCode::PROTOCOL_ERROR);
        let other = unknown(b"\0\0\x01\xf6\0\0\0\0\0x");
        assert_eq!(ServerCertificateFrame::decode(&other), None);
    }

    #[test]
    fn oversized_authenticators_are_refused() {
        let mut out = Vec::new();
        let authenticator = vec![0; MAX_MAX_FRAME_SIZE as usize + 1];
        encode_server_certificate(&mut out, &authenticator).unwrap_err();
        assert!(out.is_empty());
    }
}
