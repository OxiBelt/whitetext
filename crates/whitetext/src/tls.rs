//! HTTP over TLS: `https`, for HTTP/1.1 and HTTP/2 (`h2`).
//!
//! This module holds everything of `whitetext_core::tls` and, as
//! [`browntls`], the TLS library that the server and the client work with,
//! so that an application builds the TLS configuration from the version
//! they use. With `h1`, `server::Builder::tls` serves HTTPS and
//! `client::Builder::tls` lets the client send `https` requests.
//!
//! browntls speaks TLS 1.3 only unless the configuration says otherwise;
//! TLS 1.2 needs the `tls12` feature and a configuration that enables it.
//! It loads no certificates by itself, so a client trusts none but those of
//! its configuration. For client certificates in the server, make the
//! verifier with `WebPkiClientVerifier::builder_with_provider`: its
//! `builder` accepts no signature, and so no client, unless the process
//! has a default provider by then.
//!
//! ```no_run
//! # #[cfg(feature = "h1")]
//! # async fn run(
//! #     chain: Vec<whitetext::tls::browntls::pki_types::CertificateDer<'static>>,
//! #     key: whitetext::tls::browntls::pki_types::PrivateKeyDer<'static>,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! use whitetext::server::Server;
//! use whitetext::tls::{TlsInfo, browntls};
//! use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
//!
//! let tls = browntls::ServerConfig::builder()
//!     .with_no_client_auth()
//!     .with_single_cert(chain, key)?;
//! let server = Server::builder().tls(tls).bind("0.0.0.0:443").await?;
//! server
//!     .serve(|request: Request<Body>| async move {
//!         let protocol = TlsInfo::for_request(&request).map(TlsInfo::protocol);
//!         let body = Body::from(format!("{protocol:?}\n"));
//!         Response::new(ResponseHead::new(StatusCode::OK), body)
//!     })
//!     .await?;
//! # Ok(())
//! # }
//! ```
//!
//! A client that trusts one authority:
//!
//! ```no_run
//! # #[cfg(feature = "h1")]
//! # async fn run(
//! #     authority: whitetext::tls::browntls::pki_types::CertificateDer<'static>,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! use std::sync::Arc;
//!
//! use whitetext::client::Client;
//! use whitetext::tls::{TlsInfo, browntls};
//!
//! let mut roots = browntls::RootCertStore::empty();
//! roots.add(authority)?;
//! let tls = browntls::ClientConfig::builder()
//!     .with_root_certificates(Arc::new(roots))
//!     .with_no_client_auth();
//! let client = Client::builder().tls(tls).build();
//! let response = client.get("https://localhost:8443/").await?;
//! let protocol = TlsInfo::for_response(&response).map(TlsInfo::protocol);
//! println!("{} over {protocol:?}", response.status());
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "secondary-certificates")]
mod secondary;

use std::fmt;
use std::io;

use whitetext_core::{Authority, Request, Response};

use crate::body::Body;

pub use browntls;
#[cfg(feature = "secondary-certificates")]
pub use secondary::{SecondaryCertificate, SecondaryCertificates, SecondaryVerifier};
#[doc(inline)]
pub use whitetext_core::tls::*;

use browntls::pki_types::CertificateDer;
use browntls::{CipherSuite, ProtocolVersion};

/// The TLS connection that a request or a response came on.
///
/// For the server, it is what tells that a request came over TLS.
/// A service gets it from its request with [`for_request`]; a request
/// without one came in cleartext. The scheme of the request does not tell:
/// a client may write any scheme in its request.
///
/// It is kept with the request's body: a wrapper that gives the service a
/// request with another body has to look it up first and pass it on in a
/// way of its own. `server::ResumableUploads` and `integrity::Integrity`
/// keep it; for an upload over several connections it is the last one.
///
/// [`for_request`]: Self::for_request
#[derive(Clone, Debug)]
pub struct TlsInfo {
    /// Whether this end is the client.
    client: bool,
    protocol: ApplicationProtocol,
    version: ProtocolVersion,
    cipher_suite: CipherSuite,
    server_name: Option<String>,
    peer_certificates: Vec<CertificateDer<'static>>,
}

impl TlsInfo {
    /// The TLS connection that the server received `request` on, or `None`
    /// for a request that came in cleartext or that the application built.
    pub fn for_request(request: &Request<Body>) -> Option<&Self> {
        request.body.tls().filter(|tls| !tls.client)
    }

    /// The TLS connection that the client received `response` on, or
    /// `None` for a response that came in cleartext, from the client's
    /// cache, or that the application built.
    pub fn for_response(response: &Response<Body>) -> Option<&Self> {
        response.body.tls().filter(|tls| tls.client)
    }

    /// The HTTP protocol that ALPN selected; HTTP/1.1 without ALPN.
    pub fn protocol(&self) -> ApplicationProtocol {
        self.protocol
    }

    /// The TLS version.
    pub fn version(&self) -> ProtocolVersion {
        self.version
    }

    /// The cipher suite.
    pub fn cipher_suite(&self) -> CipherSuite {
        self.cipher_suite
    }

    /// The server name the client asked for (SNI, RFC 6066 §3), if any, in
    /// lowercase. See [`is_for`](Self::is_for).
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// Whether the client asked for the host of `authority` in the
    /// handshake: the server name is that host, whatever its case and final
    /// dot. The port does not count. `false` without a server name, which
    /// clients leave out for IP addresses.
    ///
    /// Both come from the client, so `true` tells nothing about the
    /// certificate or the hosts that the server has: a service still looks
    /// the host up among its own. And `false` need not be wrong: a client
    /// may use an HTTP/2 connection for every host its certificate is valid
    /// for (RFC 9113 §9.1.1).
    ///
    /// It is for servers whose TLS configuration depends on the server
    /// name. An origin server must refuse an `https` request on a
    /// connection whose certificate is not valid for the request's host
    /// (RFC 9110 §7.4), and a client could otherwise ask for a host that
    /// needs a client certificate on a connection made for one that does
    /// not. A service that answers 421 (Misdirected Request) unless this is
    /// `true` is safe from both, and clients send such a request again on a
    /// connection of its own.
    pub fn is_for(&self, authority: &Authority) -> bool {
        match (&self.server_name, ServerIdentity::of(authority)) {
            (Some(name), Ok(ServerIdentity::Dns(host))) => *name == host,
            _ => false,
        }
    }

    /// The certificates the peer authenticated with, its own first; empty
    /// when it did not. They passed the verifier of the configuration.
    /// Those of the handshake only: a response may have come by a secondary
    /// certificate of the server (`client::Builder::secondary_certificates`).
    pub fn peer_certificates(&self) -> &[CertificateDer<'static>] {
        &self.peer_certificates
    }

    /// What `connection` negotiated, once its handshake is complete.
    #[cfg(feature = "h1")]
    pub(crate) fn of_server(connection: &browntls::ServerConnection) -> Result<Self, TlsError> {
        // Early data is replayable, and nothing here handles it (RFC 8470).
        if connection.is_handshaking() {
            return Err(TlsError::HandshakeIncomplete);
        }
        Ok(Self {
            server_name: connection.server_name().map(str::to_ascii_lowercase),
            ..Self::of(
                connection.protocol_version(),
                connection.negotiated_cipher_suite(),
                connection.alpn_protocol(),
                connection.peer_certificates(),
            )?
        })
    }

    /// Like [`of_server`](Self::of_server), for a client that asked for the
    /// server name `server_name`.
    #[cfg(feature = "h1")]
    pub(crate) fn of_client(
        connection: &browntls::ClientConnection,
        server_name: Option<String>,
    ) -> Result<Self, TlsError> {
        if connection.is_handshaking() {
            return Err(TlsError::HandshakeIncomplete);
        }
        Ok(Self {
            client: true,
            server_name,
            ..Self::of(
                connection.protocol_version(),
                connection.negotiated_cipher_suite(),
                connection.alpn_protocol(),
                connection.peer_certificates(),
            )?
        })
    }

    #[cfg(feature = "h1")]
    fn of(
        version: Option<ProtocolVersion>,
        suite: Option<browntls::SupportedCipherSuite>,
        alpn: Option<&[u8]>,
        peer_certificates: Option<&[CertificateDer<'static>]>,
    ) -> Result<Self, TlsError> {
        let (Some(version), Some(suite)) = (version, suite) else {
            return Err(TlsError::HandshakeIncomplete);
        };
        let protocol = ApplicationProtocol::negotiated(alpn)
            .map_err(|NotHttp| TlsError::UnsupportedProtocol)?;
        Ok(Self {
            client: false,
            protocol,
            version,
            cipher_suite: suite.suite(),
            server_name: None,
            peer_certificates: peer_certificates.unwrap_or_default().to_vec(),
        })
    }

    /// Whether the connection may carry HTTP/2 (RFC 9113 §9.2).
    #[cfg(all(feature = "h1", feature = "h2"))]
    pub(crate) fn check_http2(&self) -> Result<(), TlsError> {
        whitetext_h2::tls::check(self.version.into(), self.cipher_suite.into())
            .map_err(TlsError::InadequateSecurity)
    }
}

/// Why a TLS connection failed, or cannot carry HTTP.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum TlsError {
    /// The TLS library failed the handshake or the connection: the peer's
    /// certificate is not trusted, say, or the peer sent an alert.
    Library(browntls::Error),
    /// The connection negotiated a protocol by ALPN that is not HTTP, or
    /// HTTP/2 where it is turned off, or HTTP/1.1 for a request that needs
    /// HTTP/2 (an extended `CONNECT`).
    UnsupportedProtocol,
    /// The connection negotiated `h2` with a TLS version or cipher suite
    /// that HTTP/2 prohibits (RFC 9113 §9.2).
    #[cfg(feature = "h2")]
    InadequateSecurity(whitetext_h2::tls::InadequateSecurity),
    /// The TLS stream was handed over before its handshake completed, or
    /// with early data (0-RTT), which is not supported.
    HandshakeIncomplete,
    /// The TLS connection has no keying material of its own to export, or
    /// not what was asked for: it is one of TLS 1.2 without the extended
    /// master secret (RFC 7627), on which there is no WebTransport
    /// (draft-ietf-webtrans-http2-16 §7).
    #[cfg(feature = "webtransport")]
    NoExporter,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Library(error) => error.fmt(f),
            Self::UnsupportedProtocol => f.write_str("ALPN selected an unsupported protocol"),
            #[cfg(feature = "h2")]
            Self::InadequateSecurity(error) => error.fmt(f),
            Self::HandshakeIncomplete => f.write_str("the handshake is not complete"),
            #[cfg(feature = "webtransport")]
            Self::NoExporter => f.write_str("no keying material to export"),
        }
    }
}

impl std::error::Error for TlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Library(error) => Some(error),
            #[cfg(feature = "h2")]
            Self::InadequateSecurity(error) => Some(error),
            _ => None,
        }
    }
}

/// The error of the TLS library that `error` carries, if it does.
pub(crate) fn library_error(error: &io::Error) -> Option<TlsError> {
    let error = error.get_ref()?.downcast_ref::<browntls::Error>()?;
    Some(TlsError::Library(error.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{Error, ErrorKind};

    #[test]
    fn io_errors_keep_the_tls_error() {
        let tls = browntls::Error::HandshakeNotComplete;
        let error = Error::from(io::Error::new(io::ErrorKind::InvalidData, tls.clone()));
        assert!(matches!(error.kind(), ErrorKind::Tls(TlsError::Library(e)) if *e == tls));
        let error = Error::from(io::Error::from(io::ErrorKind::UnexpectedEof));
        assert!(matches!(error.kind(), ErrorKind::Io(_)));
    }
}
