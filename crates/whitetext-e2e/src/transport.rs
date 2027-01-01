//! The connections of each protocol: cleartext TCP, or TLS with the test
//! PKI that the harness mounts at `/pki` (`tests/e2e/gen-pki.sh`), where
//! ALPN selects the HTTP version.

use std::sync::Arc;

use whitetext::client::{self, Client};
use whitetext::server::{self, Server};
use whitetext::tls::browntls::client::WebPkiServerVerifier;
use whitetext::tls::browntls::crypto::native;
use whitetext::tls::browntls::pki_types::pem::PemObject;
use whitetext::tls::browntls::pki_types::{CertificateDer, PrivateKeyDer};
use whitetext::tls::browntls::sign::CertifiedKey;
use whitetext::tls::browntls::{ClientConfig, RootCertStore, ServerConfig};

/// The authority that every certificate of the run chains to.
const CA: &str = "/pki/ca.crt";
/// The certificate and key of every server of the run.
const CERTIFICATE: &str = "/pki/server.crt";
const KEY: &str = "/pki/server.key";

/// A certificate with its chain, and its key.
pub(crate) type Identity = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// What a protocol of the harness runs over.
struct Transport {
    tls: bool,
    http2: bool,
}

fn transport(protocol: &str) -> Transport {
    Transport {
        tls: matches!(protocol, "http/1.1-tls" | "h2" | "wss" | "wss-h2"),
        http2: matches!(protocol, "h2c" | "h2" | "ws-h2c" | "wss-h2"),
    }
}

/// The URI scheme of `protocol`'s requests.
pub(crate) fn scheme(protocol: &str) -> &'static str {
    if transport(protocol).tls {
        "https"
    } else {
        "http"
    }
}

/// The HTTP version of `protocol`, as curl writes it.
pub(crate) fn version(protocol: &str) -> &'static str {
    if transport(protocol).http2 {
        "2"
    } else {
        "1.1"
    }
}

/// A client that speaks only `protocol`: over TLS it trusts only [`CA`]
/// and leaves the choice to ALPN, and over HTTP/2 tunnels and WebSockets
/// are extended `CONNECT` streams.
pub(crate) fn client(protocol: &str) -> Result<client::Builder, String> {
    let Transport { tls, http2 } = transport(protocol);
    if !tls {
        return Ok(Client::builder().http2_prior_knowledge(http2));
    }
    Ok(tls_client(protocol, client_config()?))
}

/// A client of `protocol`, one over TLS. Clients with clones of one
/// configuration share the TLS sessions but no connections.
pub(crate) fn tls_client(protocol: &str, config: ClientConfig) -> client::Builder {
    let Transport { http2, .. } = transport(protocol);
    Client::builder()
        .tls(config)
        .https_http2(http2)
        .https_extended_connect(http2)
}

/// The TLS configuration of the clients.
pub(crate) fn client_config() -> Result<ClientConfig, String> {
    Ok(ClientConfig::builder()
        .with_root_certificates(roots()?)
        .with_no_client_auth())
}

/// A server of `protocol`: with HTTP/2 it also speaks HTTP/1.1, and
/// accepts the extended `CONNECT`.
pub(crate) fn server(protocol: &str) -> Result<server::Builder, String> {
    let Transport { tls, http2 } = transport(protocol);
    let builder = Server::builder().http2(http2).extended_connect(http2);
    if !tls {
        return Ok(builder);
    }
    let (certificates, key) = identity()?;
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .map_err(|error| format!("{CERTIFICATE}: {error}"))?;
    Ok(builder.tls(config))
}

/// The verifier of clients that trust only [`CA`], for the certificates
/// that servers have besides that of the handshake.
pub(crate) fn verifier() -> Result<Arc<WebPkiServerVerifier>, String> {
    let provider = Arc::new(native::default_provider());
    WebPkiServerVerifier::builder_with_provider(roots()?, provider)
        .build()
        .map_err(|error| format!("{CA}: {error}"))
}

/// The certificate and key `/pki/<name>.crt` and `.key`.
pub(crate) fn certified_key(name: &str) -> Result<CertifiedKey, String> {
    let path = format!("/pki/{name}");
    let key = PrivateKeyDer::from_pem_file(format!("{path}.key"))
        .map_err(|error| format!("{path}.key: {error}"))?;
    let chain = certificates(&format!("{path}.crt"))?;
    CertifiedKey::from_der(chain, key, &native::default_provider())
        .map_err(|error| format!("{path}: {error}"))
}

/// The authority of the run, which servers and clients trust.
pub(crate) fn roots() -> Result<Arc<RootCertStore>, String> {
    let mut roots = RootCertStore::empty();
    for certificate in certificates(CA)? {
        roots
            .add(certificate)
            .map_err(|error| format!("{CA}: {error}"))?;
    }
    Ok(Arc::new(roots))
}

/// The certificate and key of every server of the run.
pub(crate) fn identity() -> Result<Identity, String> {
    let key = PrivateKeyDer::from_pem_file(KEY).map_err(|error| format!("{KEY}: {error}"))?;
    Ok((certificates(CERTIFICATE)?, key))
}

fn certificates(path: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let pem = std::fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<_, _>>()
        .map_err(|error| format!("{path}: {error}"))
}
