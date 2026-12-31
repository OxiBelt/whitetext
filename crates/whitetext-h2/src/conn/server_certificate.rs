//! Secondary certificates of servers
//! (draft-ietf-httpbis-secondary-server-certs-03): the setting with which
//! both ends agree on them, and `SERVER_CERTIFICATE` frames.
//!
//! What a frame carries, an exported authenticator (RFC 9261), belongs to
//! the TLS connection: the application makes and validates it. The code
//! points are experimental, so they mean nothing to an endpoint that did
//! not turn the extension on.

use super::{Connection, ConnectionError, Event, Role, SendError, State};
use crate::frame::{self, ErrorCode, FrameError, ServerCertificateFrame, Unknown};

impl Connection {
    /// Handles the peer's `SETTINGS_HTTP_SERVER_CERT_AUTH`, which is 0 or 1
    /// (§4.1) and stays 1 once it was (§3.1).
    pub(super) fn on_server_cert_auth(&mut self, value: u32) -> Result<(), ConnectionError> {
        if !self.config.server_certificates {
            return Ok(());
        }
        let reason = match (value, self.peer.server_certificates) {
            (0, false) => return Ok(()),
            (1, _) => {
                self.peer.server_certificates = true;
                return Ok(());
            }
            (0, true) => "SETTINGS_HTTP_SERVER_CERT_AUTH turned off",
            _ => "SETTINGS_HTTP_SERVER_CERT_AUTH other than 0 or 1",
        };
        Err(self.fail(ErrorCode::PROTOCOL_ERROR, reason))
    }

    /// Handles a `SERVER_CERTIFICATE` frame. A client MUST NOT send one
    /// (§3.2). One of a server that did not announce it is not used.
    pub(super) fn on_server_certificate(&mut self, u: Unknown<'_>) -> Result<(), ConnectionError> {
        if !self.config.server_certificates {
            return Ok(());
        }
        if self.role == Role::Server {
            return Err(self.fail(
                ErrorCode::PROTOCOL_ERROR,
                "SERVER_CERTIFICATE from a client",
            ));
        }
        let authenticator = match ServerCertificateFrame::decode(&u) {
            Some(Ok(frame)) => frame.authenticator,
            Some(Err(FrameError::Connection { code, reason })) => {
                return Err(self.fail(code, reason));
            }
            // `decode` reports no stream errors.
            Some(Err(_)) | None => return Ok(()),
        };
        if !self.peer.server_certificates {
            return Ok(());
        }
        if self.server_certificates >= self.config.max_server_certificates {
            return Err(self.fail(
                ErrorCode::ENHANCE_YOUR_CALM,
                "too many SERVER_CERTIFICATE frames",
            ));
        }
        self.server_certificates += 1;
        self.push_event(Event::ServerCertificate {
            authenticator: authenticator.to_vec(),
        });
        Ok(())
    }

    /// Whether both ends agreed on `SERVER_CERTIFICATE` frames
    /// ([`Config::server_certificates`](super::Config::server_certificates)):
    /// a server can send them from then on. The peer's settings tell, so it
    /// becomes `true` with an [`Event::SettingsChanged`], if at all, and
    /// stays it.
    pub fn takes_server_certificates(&self) -> bool {
        self.config.server_certificates && self.peer.server_certificates
    }

    /// Sends a `SERVER_CERTIFICATE` frame (server only, §5.1) with
    /// `authenticator`, which the TLS connection made for a certificate. The
    /// client may then send requests for its hosts, so it should be one for
    /// origins that the server answers for on this connection (§3.2).
    ///
    /// Fails with [`SendError::ServerCertificatesDisabled`] unless
    /// [`takes_server_certificates`](Self::takes_server_certificates), and
    /// with [`SendError::ServerCertificateTooLarge`] if it exceeds the
    /// client's `SETTINGS_MAX_FRAME_SIZE`, 16,384 octets unless the client
    /// says more.
    pub fn send_server_certificate(&mut self, authenticator: &[u8]) -> Result<(), SendError> {
        if self.role != Role::Server {
            return Err(SendError::WrongRole);
        }
        if self.error.is_some() || self.state == State::Closed {
            return Err(SendError::Closed);
        }
        if !self.takes_server_certificates() {
            return Err(SendError::ServerCertificatesDisabled);
        }
        if authenticator.len() > self.peer.max_frame_size as usize {
            return Err(SendError::ServerCertificateTooLarge);
        }
        frame::encode_server_certificate(&mut self.send_buf, authenticator)
            .map_err(|_| SendError::ServerCertificateTooLarge)
    }
}
