//! Errors of the high-level API.

use std::fmt;
use std::io;

/// An error of the high-level client or server.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    /// Whether the body of the request failed, not the exchange.
    #[cfg(all(feature = "h1", feature = "tls", feature = "alt-svc"))]
    of_request_body: bool,
}

/// What went wrong.
#[derive(Debug)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The transport failed.
    Io(io::Error),
    /// The HTTP/1.1 layer refused the peer's input or the caller's
    /// message.
    #[cfg(feature = "h1")]
    Http1(whitetext_h1::Error),
    /// The HTTP/2 connection failed: the peer broke the protocol, or ended
    /// the connection with an error.
    #[cfg(feature = "h2")]
    Http2(whitetext_h2::ConnectionError),
    /// The HTTP/2 stream of the exchange was reset with this error code,
    /// by the peer or because it broke the protocol on the stream. A
    /// request refused with `REFUSED_STREAM` was not processed.
    #[cfg(feature = "h2")]
    Http2Stream(whitetext_h2::frame::ErrorCode),
    /// The HTTP/2 layer refused to send the caller's message.
    #[cfg(feature = "h2")]
    Http2Send(whitetext_h2::SendError),
    /// The TLS handshake or connection failed, or the TLS connection
    /// cannot carry HTTP.
    #[cfg(feature = "tls")]
    Tls(crate::tls::TlsError),
    /// The target URI is invalid or has no authority, or the host of an
    /// `https` URI is one that no certificate can name.
    InvalidUri,
    /// The URI scheme is not supported: `http` is, `https` with the `tls`
    /// feature and `client::Builder::tls`, and for WebSocket `ws` and `wss`
    /// alike.
    UnsupportedScheme,
    /// The client did not send the request, since it would have carried
    /// credentials in cleartext (RFC 10095 §3): an `http` or `ws` request
    /// with `Authorization`, `Proxy-Authorization` or a value marked
    /// sensitive. Use `https`, or say with
    /// `client::Builder::allow_insecure_credentials` that this is meant.
    InsecureCredentials,
    /// A configured time limit passed.
    Timeout,
    /// A body ended before it was complete: its sender was dropped without
    /// finishing it, or the connection carrying it failed.
    BodyIncomplete,
    /// A body is larger than the limit given to collect it.
    BodyTooLarge,
    /// The connection closed before the response was received, or a
    /// WebSocket connection closed without the closing handshake (status
    /// 1006, RFC 6455 §7.1.5).
    ConnectionClosed,
    /// An interim response could not be sent: its status is not 1xx or is
    /// 100 (Continue) or 101 (Switching Protocols), which the server sends
    /// itself, or the final response was already sent.
    Informational,
    /// An authenticator's session refused the response to an authenticated
    /// request ([`AuthSession::finish`]): the server's proof in
    /// `Authentication-Info` is wrong or missing, say. The response was
    /// dropped. With the feature `concealed` also: `ConcealedKeys` cannot
    /// make credentials with a key.
    ///
    /// [`AuthSession::finish`]: crate::client::AuthSession::finish
    #[cfg(all(feature = "auth", feature = "h1"))]
    Authentication(crate::client::AuthError),
    /// The WebSocket opening handshake failed: the server refused it (the
    /// status is in [`HandshakeError::Status`]) or broke RFC 6455 §4.1,
    /// or the subprotocols to offer are invalid.
    ///
    /// [`HandshakeError::Status`]: whitetext_ws::handshake::HandshakeError::Status
    #[cfg(feature = "ws")]
    WebSocketHandshake(whitetext_ws::handshake::HandshakeError),
    /// The WebSocket peer broke the protocol, and the connection failed
    /// with this close code (RFC 6455 §7.1.7).
    #[cfg(feature = "ws")]
    WebSocket(whitetext_ws::conn::Error),
    /// A WebSocket message cannot be sent: the connection is closing or
    /// closed, or a control frame is invalid.
    #[cfg(feature = "ws")]
    WebSocketSend(whitetext_ws::conn::SendError),
    /// A Capsule Protocol data stream is malformed (it ended inside a
    /// capsule, RFC 9297 §3.3), a capsule is too large to encode, or the
    /// response that opened a tunnel breaks the protocol (§3.2).
    #[cfg(feature = "capsule")]
    Capsule(whitetext_core::capsule::CapsuleError),
    /// The server did not switch to the protocol of a tunnel: its final
    /// response, without the body. Over HTTP/1.1 a tunnel needs 101
    /// (Switching Protocols), over HTTP/2 a 2xx status.
    #[cfg(feature = "capsule")]
    TunnelRefused(Box<whitetext_core::ResponseHead>),
    /// A UDP payload is longer than 65,527 bytes (RFC 9298 §5): it was not
    /// sent, or it arrived and the tunnel must be aborted.
    #[cfg(feature = "connect-udp")]
    Datagram(whitetext_core::connect_udp::DatagramError),
    /// The peer's assignment of Context IDs to ECN and DSCP values
    /// (draft-ietf-masque-connect-udp-ecn-dscp-02) is invalid: the UDP
    /// tunnel was not opened, or must be aborted.
    #[cfg(feature = "connect-udp-ecn-dscp")]
    EcnDscp(whitetext_core::connect_udp::ecn_dscp::InvalidEcnDscp),
    /// A packet may not pass through an IP tunnel (RFC 9484): it was not
    /// sent, and the tunnel goes on.
    #[cfg(feature = "connect-ip")]
    IpPacket(whitetext_core::connect_ip::Rejection),
    /// An address or route capsule of an IP tunnel (RFC 9484 §4.7) cannot
    /// be sent, or a malformed one arrived and the tunnel must be aborted.
    #[cfg(feature = "connect-ip")]
    IpCapsule(whitetext_core::connect_ip::InvalidIpCapsule),
    /// A capsule about the contexts of compressed datagrams
    /// (draft-ietf-masque-http-datagram-compression-02 §4) is malformed or
    /// breaks a rule: the tunnel must be aborted.
    #[cfg(feature = "datagram-compression")]
    DatagramContext(whitetext_core::datagram_compression::ContextError),
    /// A context for compressing datagrams cannot be defined. The tunnel
    /// goes on.
    #[cfg(feature = "datagram-compression")]
    DatagramContextRefused(whitetext_core::datagram_compression::AssignError),
    /// A packet is longer than the peer of a tunnel takes
    /// (draft-ietf-masque-http-datagram-compression-02 §3.2.1): it was not
    /// sent, and the tunnel goes on.
    #[cfg(feature = "datagram-compression")]
    PacketTooLong(whitetext_core::datagram_compression::PacketTooLong),
    /// A CONNECT-TCP data stream ended abruptly or is invalid
    /// (draft-ietf-httpbis-connect-tcp-18 §3.5, §3.5.1): it ended without
    /// `FINAL_DATA` or inside a capsule, or carried TCP payload after
    /// `FINAL_DATA`. The TCP payload may be cut short; an endpoint passes
    /// this on as a TCP RST.
    #[cfg(feature = "connect-tcp")]
    TcpStream(whitetext_core::connect_tcp::StreamError),
    /// This side closed a CONNECT-TCP tunnel abruptly, as a TCP RST does
    /// (draft-ietf-httpbis-connect-tcp-18 §3.5): the HTTP/2 stream that
    /// carried it is reset with `CONNECT_ERROR`, and only for this error.
    #[cfg(feature = "connect-tcp")]
    TunnelAborted,
    /// A WebTransport session is over, as this says.
    #[cfg(feature = "webtransport")]
    WebTransport(whitetext_core::webtransport::CloseReason),
    /// A datagram of a WebTransport session was not sent.
    #[cfg(feature = "webtransport")]
    WebTransportDatagram(whitetext_core::webtransport::DatagramError),
    /// The server chose an application protocol for a WebTransport session
    /// that the client did not offer
    /// (draft-ietf-webtrans-http3-17 §3.3): this is the server's
    /// `WT-Protocol`. The client ended the session.
    #[cfg(feature = "webtransport")]
    WebTransportProtocol(String),
    /// The name of an application protocol for a WebTransport session has
    /// other characters than printable ASCII.
    #[cfg(feature = "webtransport")]
    InvalidProtocolName,
    /// A binary HTTP message (RFC 9292) cannot be encoded, or cannot be
    /// sent as a request or response.
    #[cfg(feature = "bhttp")]
    BinaryMessage(whitetext_core::bhttp::InvalidMessage),
    /// A body failed the check of its integrity fields (RFC 9530,
    /// draft-ietf-httpbis-unencoded-digest-05): a digest does not match,
    /// or a required field is unusable. The data read so far is not to be
    /// trusted.
    #[cfg(feature = "digest-fields")]
    Integrity(crate::integrity::IntegrityError),
    /// A message could not be signed, or a response has no signature that is
    /// accepted (RFC 9421).
    #[cfg(feature = "signatures")]
    Signature(crate::message_signatures::MessageSignatureError),
    /// A body could not be encrypted or decrypted (RFC 8188), or a response
    /// that should be encrypted is not. The data of a body read so far is
    /// authentic but not complete.
    #[cfg(feature = "ece")]
    Encryption(crate::encryption::EncryptionError),
    /// A body could not be decoded: it is not valid in its content coding,
    /// or longer than the limit. The data read so far is what came before.
    #[cfg(feature = "compression")]
    ContentCoding(whitetext_compression::DecodeError),
    /// A `multipart` body (RFC 2046) does not parse: a delimiter or a header
    /// section is invalid, it is over a limit, or it is cut short.
    #[cfg(feature = "multipart")]
    Multipart(whitetext_core::multipart::Error),
    /// A form (RFC 7578) does not parse, is over a limit or cut short, or is
    /// not `multipart/form-data`.
    #[cfg(feature = "form-data")]
    Form(whitetext_core::form_data::Error),
    /// A resumable upload (draft-ietf-httpbis-resumable-upload-16) could
    /// not be completed by [`Client::upload`].
    ///
    /// [`Client::upload`]: crate::client::Client::upload
    #[cfg(all(feature = "resumable-upload", feature = "h1"))]
    Upload(crate::client::UploadError),
}

impl Error {
    pub(crate) fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            #[cfg(all(feature = "h1", feature = "tls", feature = "alt-svc"))]
            of_request_body: false,
        }
    }

    /// Notes that this is why the body of a request ended, for which the
    /// server is not to blame.
    #[cfg(feature = "h1")]
    pub(crate) fn of_request_body(self) -> Self {
        Self {
            #[cfg(all(feature = "tls", feature = "alt-svc"))]
            of_request_body: true,
            ..self
        }
    }

    #[cfg(all(feature = "h1", feature = "tls", feature = "alt-svc"))]
    pub(crate) fn is_of_request_body(&self) -> bool {
        self.of_request_body
    }

    /// What went wrong.
    pub fn kind(&self) -> &ErrorKind {
        &self.kind
    }

    /// The error, by value.
    pub fn into_kind(self) -> ErrorKind {
        self.kind
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Self::new(kind)
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        #[cfg(feature = "tls")]
        if let Some(tls) = crate::tls::library_error(&error) {
            return tls.into();
        }
        Self::new(ErrorKind::Io(error))
    }
}

#[cfg(feature = "h1")]
impl From<whitetext_h1::Error> for Error {
    fn from(error: whitetext_h1::Error) -> Self {
        Self::new(ErrorKind::Http1(error))
    }
}

#[cfg(feature = "h2")]
impl From<whitetext_h2::ConnectionError> for Error {
    fn from(error: whitetext_h2::ConnectionError) -> Self {
        Self::new(ErrorKind::Http2(error))
    }
}

#[cfg(feature = "h2")]
impl From<whitetext_h2::SendError> for Error {
    fn from(error: whitetext_h2::SendError) -> Self {
        Self::new(ErrorKind::Http2Send(error))
    }
}

#[cfg(feature = "tls")]
impl From<crate::tls::TlsError> for Error {
    fn from(error: crate::tls::TlsError) -> Self {
        Self::new(ErrorKind::Tls(error))
    }
}

#[cfg(feature = "ws")]
impl From<whitetext_ws::handshake::HandshakeError> for Error {
    fn from(error: whitetext_ws::handshake::HandshakeError) -> Self {
        Self::new(ErrorKind::WebSocketHandshake(error))
    }
}

#[cfg(feature = "ws")]
impl From<whitetext_ws::conn::Error> for Error {
    fn from(error: whitetext_ws::conn::Error) -> Self {
        Self::new(ErrorKind::WebSocket(error))
    }
}

#[cfg(feature = "ws")]
impl From<whitetext_ws::conn::SendError> for Error {
    fn from(error: whitetext_ws::conn::SendError) -> Self {
        Self::new(ErrorKind::WebSocketSend(error))
    }
}

#[cfg(feature = "capsule")]
impl From<whitetext_core::capsule::CapsuleError> for Error {
    fn from(error: whitetext_core::capsule::CapsuleError) -> Self {
        Self::new(ErrorKind::Capsule(error))
    }
}

#[cfg(feature = "connect-udp")]
impl From<whitetext_core::connect_udp::DatagramError> for Error {
    fn from(error: whitetext_core::connect_udp::DatagramError) -> Self {
        Self::new(ErrorKind::Datagram(error))
    }
}

#[cfg(feature = "connect-udp-ecn-dscp")]
impl From<whitetext_core::connect_udp::ecn_dscp::InvalidEcnDscp> for Error {
    fn from(error: whitetext_core::connect_udp::ecn_dscp::InvalidEcnDscp) -> Self {
        Self::new(ErrorKind::EcnDscp(error))
    }
}

#[cfg(feature = "connect-ip")]
impl From<whitetext_core::connect_ip::Rejection> for Error {
    fn from(rejection: whitetext_core::connect_ip::Rejection) -> Self {
        Self::new(ErrorKind::IpPacket(rejection))
    }
}

#[cfg(feature = "connect-ip")]
impl From<whitetext_core::connect_ip::InvalidIpCapsule> for Error {
    fn from(error: whitetext_core::connect_ip::InvalidIpCapsule) -> Self {
        Self::new(ErrorKind::IpCapsule(error))
    }
}

#[cfg(feature = "datagram-compression")]
impl From<whitetext_core::datagram_compression::ContextError> for Error {
    fn from(error: whitetext_core::datagram_compression::ContextError) -> Self {
        Self::new(ErrorKind::DatagramContext(error))
    }
}

#[cfg(feature = "datagram-compression")]
impl From<whitetext_core::datagram_compression::AssignError> for Error {
    fn from(error: whitetext_core::datagram_compression::AssignError) -> Self {
        Self::new(ErrorKind::DatagramContextRefused(error))
    }
}

#[cfg(feature = "datagram-compression")]
impl From<whitetext_core::datagram_compression::PacketTooLong> for Error {
    fn from(error: whitetext_core::datagram_compression::PacketTooLong) -> Self {
        Self::new(ErrorKind::PacketTooLong(error))
    }
}

#[cfg(feature = "connect-tcp")]
impl From<whitetext_core::connect_tcp::StreamError> for Error {
    fn from(error: whitetext_core::connect_tcp::StreamError) -> Self {
        Self::new(ErrorKind::TcpStream(error))
    }
}

#[cfg(feature = "signatures")]
impl From<crate::message_signatures::MessageSignatureError> for Error {
    fn from(error: crate::message_signatures::MessageSignatureError) -> Self {
        Self::new(ErrorKind::Signature(error))
    }
}

#[cfg(feature = "ece")]
impl From<crate::encryption::EncryptionError> for Error {
    fn from(error: crate::encryption::EncryptionError) -> Self {
        Self::new(ErrorKind::Encryption(error))
    }
}

#[cfg(feature = "compression")]
impl From<whitetext_compression::DecodeError> for Error {
    fn from(error: whitetext_compression::DecodeError) -> Self {
        Self::new(ErrorKind::ContentCoding(error))
    }
}

#[cfg(feature = "bhttp")]
impl From<whitetext_core::bhttp::InvalidMessage> for Error {
    fn from(error: whitetext_core::bhttp::InvalidMessage) -> Self {
        Self::new(ErrorKind::BinaryMessage(error))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ErrorKind::Io(error) => write!(f, "I/O error: {error}"),
            #[cfg(feature = "h1")]
            ErrorKind::Http1(error) => write!(f, "HTTP/1.1 error: {error}"),
            #[cfg(feature = "h2")]
            ErrorKind::Http2(error) => error.fmt(f),
            #[cfg(feature = "h2")]
            ErrorKind::Http2Stream(code) => write!(f, "HTTP/2 stream reset: {code}"),
            #[cfg(feature = "h2")]
            ErrorKind::Http2Send(error) => error.fmt(f),
            #[cfg(feature = "tls")]
            ErrorKind::Tls(error) => write!(f, "TLS error: {error}"),
            ErrorKind::InvalidUri => f.write_str("invalid target URI"),
            ErrorKind::UnsupportedScheme => f.write_str("unsupported URI scheme"),
            ErrorKind::InsecureCredentials => {
                f.write_str("credentials not sent in cleartext: use https")
            }
            ErrorKind::Timeout => f.write_str("timed out"),
            ErrorKind::BodyIncomplete => f.write_str("body ended before it was complete"),
            ErrorKind::BodyTooLarge => f.write_str("body larger than the limit"),
            ErrorKind::ConnectionClosed => f.write_str("connection closed unexpectedly"),
            #[cfg(feature = "ws")]
            ErrorKind::WebSocketHandshake(error) => {
                write!(f, "WebSocket handshake failed: {error}")
            }
            ErrorKind::Informational => f.write_str("interim response not sent"),
            #[cfg(all(feature = "auth", feature = "h1"))]
            ErrorKind::Authentication(error) => write!(f, "authentication failed: {error}"),
            #[cfg(feature = "ws")]
            ErrorKind::WebSocket(error) => error.fmt(f),
            #[cfg(feature = "ws")]
            ErrorKind::WebSocketSend(error) => error.fmt(f),
            #[cfg(feature = "capsule")]
            ErrorKind::Capsule(error) => write!(f, "Capsule Protocol error: {error}"),
            #[cfg(feature = "capsule")]
            ErrorKind::TunnelRefused(head) => write!(f, "tunnel refused with {}", head.status),
            #[cfg(feature = "connect-udp")]
            ErrorKind::Datagram(error) => error.fmt(f),
            #[cfg(feature = "connect-udp-ecn-dscp")]
            ErrorKind::EcnDscp(error) => error.fmt(f),
            #[cfg(feature = "connect-ip")]
            ErrorKind::IpPacket(error) => write!(f, "IP packet refused: {error}"),
            #[cfg(feature = "connect-ip")]
            ErrorKind::IpCapsule(error) => error.fmt(f),
            #[cfg(feature = "datagram-compression")]
            ErrorKind::DatagramContext(error) => error.fmt(f),
            #[cfg(feature = "datagram-compression")]
            ErrorKind::DatagramContextRefused(error) => error.fmt(f),
            #[cfg(feature = "datagram-compression")]
            ErrorKind::PacketTooLong(error) => error.fmt(f),
            #[cfg(feature = "connect-tcp")]
            ErrorKind::TcpStream(error) => write!(f, "CONNECT-TCP stream error: {error}"),
            #[cfg(feature = "connect-tcp")]
            ErrorKind::TunnelAborted => f.write_str("tunnel closed abruptly"),
            #[cfg(feature = "webtransport")]
            ErrorKind::WebTransport(reason) => write!(f, "WebTransport {reason}"),
            #[cfg(feature = "webtransport")]
            ErrorKind::WebTransportDatagram(error) => error.fmt(f),
            #[cfg(feature = "webtransport")]
            ErrorKind::WebTransportProtocol(name) => {
                write!(
                    f,
                    "server chose the protocol {name:?}, which was not offered"
                )
            }
            #[cfg(feature = "webtransport")]
            ErrorKind::InvalidProtocolName => {
                whitetext_core::webtransport::InvalidProtocolName.fmt(f)
            }
            #[cfg(feature = "bhttp")]
            ErrorKind::BinaryMessage(error) => error.fmt(f),
            #[cfg(feature = "digest-fields")]
            ErrorKind::Integrity(error) => write!(f, "integrity check failed: {error}"),
            #[cfg(feature = "signatures")]
            ErrorKind::Signature(error) => write!(f, "message signature: {error}"),
            #[cfg(feature = "ece")]
            ErrorKind::Encryption(error) => write!(f, "encrypted content: {error}"),
            #[cfg(feature = "compression")]
            ErrorKind::ContentCoding(error) => error.fmt(f),
            #[cfg(feature = "multipart")]
            ErrorKind::Multipart(error) => error.fmt(f),
            #[cfg(feature = "form-data")]
            ErrorKind::Form(error) => error.fmt(f),
            #[cfg(all(feature = "resumable-upload", feature = "h1"))]
            ErrorKind::Upload(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.kind {
            ErrorKind::Io(error) => Some(error),
            #[cfg(feature = "h1")]
            ErrorKind::Http1(error) => Some(error),
            #[cfg(feature = "h2")]
            ErrorKind::Http2(error) => Some(error),
            #[cfg(feature = "h2")]
            ErrorKind::Http2Send(error) => Some(error),
            #[cfg(feature = "tls")]
            ErrorKind::Tls(error) => Some(error),
            #[cfg(all(feature = "auth", feature = "h1"))]
            ErrorKind::Authentication(error) => Some(&**error),
            #[cfg(feature = "ws")]
            ErrorKind::WebSocketHandshake(error) => Some(error),
            #[cfg(feature = "ws")]
            ErrorKind::WebSocket(error) => Some(error),
            #[cfg(feature = "ws")]
            ErrorKind::WebSocketSend(error) => Some(error),
            #[cfg(feature = "capsule")]
            ErrorKind::Capsule(error) => Some(error),
            #[cfg(feature = "connect-udp")]
            ErrorKind::Datagram(error) => Some(error),
            #[cfg(feature = "connect-udp-ecn-dscp")]
            ErrorKind::EcnDscp(error) => Some(error),
            #[cfg(feature = "connect-ip")]
            ErrorKind::IpPacket(error) => Some(error),
            #[cfg(feature = "connect-ip")]
            ErrorKind::IpCapsule(error) => Some(error),
            #[cfg(feature = "datagram-compression")]
            ErrorKind::DatagramContext(error) => Some(error),
            #[cfg(feature = "datagram-compression")]
            ErrorKind::DatagramContextRefused(error) => Some(error),
            #[cfg(feature = "datagram-compression")]
            ErrorKind::PacketTooLong(error) => Some(error),
            #[cfg(feature = "connect-tcp")]
            ErrorKind::TcpStream(error) => Some(error),
            #[cfg(feature = "webtransport")]
            ErrorKind::WebTransportDatagram(error) => Some(error),
            #[cfg(feature = "bhttp")]
            ErrorKind::BinaryMessage(error) => Some(error),
            #[cfg(feature = "digest-fields")]
            ErrorKind::Integrity(error) => Some(error),
            #[cfg(feature = "signatures")]
            ErrorKind::Signature(error) => Some(error),
            #[cfg(feature = "ece")]
            ErrorKind::Encryption(error) => Some(error),
            #[cfg(feature = "compression")]
            ErrorKind::ContentCoding(error) => Some(error),
            #[cfg(feature = "multipart")]
            ErrorKind::Multipart(error) => Some(error),
            #[cfg(feature = "form-data")]
            ErrorKind::Form(error) => Some(error),
            #[cfg(all(feature = "resumable-upload", feature = "h1"))]
            ErrorKind::Upload(error) => Some(error),
            _ => None,
        }
    }
}
