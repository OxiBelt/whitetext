//! The client identity scenarios (`tests/e2e/identity.py`): the
//! `Client-Cert` field (RFC 9440) and the `Concealed` authentication
//! scheme (RFC 9729), which take the identity of a client from its TLS
//! connection.
//!
//! - `identity-server <protocol> <port>`: answers [`CERT_PATH`] with the
//!   client certificate of `Client-Cert` in base64, a space, the number of
//!   certificates in `Client-Cert-Chain` and a newline, or with
//!   [`NO_CERT`]; [`CONCEALED_PATH`] with `hello`, the key ID and a newline
//!   for a client that proves to have one of the keys of [`KEYS`]; and
//!   everything else, [`CONCEALED_PATH`] for other clients included, with
//!   404 and [`NOT_FOUND`]. Over TCP it stands behind a frontend and
//!   believes its `Client-Cert` and `Concealed-Auth-Export`; over TLS it
//!   has no certificates and reads the keying material of its own
//!   connections;
//! - `identity-frontend <protocol> <port> <backend protocol> <backend>`: a
//!   reverse proxy over TLS, which asks clients for a certificate of the
//!   run's authority, to the authority `backend`. It tells the backend the
//!   certificate, its chain and the keying material of `Concealed`
//!   credentials;
//! - `concealed-client <protocol> <url> <algorithm> <key ID>`: sends `GET
//!   <url>` with a client that has the key of the algorithm, and prints
//!   the status, a newline, the HTTP version, a newline and the body.
//!
//! The servers and the client also speak TLS 1.2, with its ECDHE and AEAD
//! cipher suites. The keys are those of the run's PKI
//! (`tests/e2e/gen-pki.sh`).

use std::sync::Arc;

use whitetext::client::{self, Client, ConcealedKeys, ProtectionSpace};
use whitetext::client_cert::ClientCert;
use whitetext::encoding::BASE64;
use whitetext::security::concealed::{Algorithm, ClientKey, Proof, PublicKey};
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::crypto::{PrivateKeyFormat, PublicKeyFormat};
use whitetext::server::{
    self, AcceptClientCert, AcceptConcealed, ForwardClientCert, ForwardConcealed, Server, Service,
};
use whitetext::tls::browntls::crypto::{CryptoProvider, native};
use whitetext::tls::browntls::server::WebPkiClientVerifier;
use whitetext::tls::browntls::{ClientConfig, ServerConfig, SupportedProtocolVersion, version};
use whitetext::{Authority, Body, HeaderName, Request, Response, ResponseHead, Scheme, StatusCode};

use crate::{CLIENT_TIMEOUT, MAX_BODY, auth, transport};

/// The path that tells the client certificate.
const CERT_PATH: &str = "/client-cert";
/// The path that only the clients with a key get.
const CONCEALED_PATH: &str = "/concealed";
/// The answer of [`CERT_PATH`] without a certificate.
const NO_CERT: &str = "no certificate\n";
/// The answer of every other path.
const NOT_FOUND: &str = "not found\n";

/// The keys of the run, by the name of the algorithm: a client's key is
/// `/pki/concealed-<name>.key.der` (PKCS #8) and its public key, which the
/// servers know by the ID `e2e-<name>`, `/pki/concealed-<name>.pub.der`
/// (SPKI).
const KEYS: &[(&str, Algorithm)] = &[
    ("ed25519", Algorithm::Ed25519),
    ("p256", Algorithm::EcdsaP256Sha256),
    ("rsa-pss", Algorithm::RsaPssRsaeSha256),
];

/// The TLS versions, of which the defaults have only the first.
const VERSIONS: &[&SupportedProtocolVersion] = &[&version::TLS13, &version::TLS12];

/// The cipher suites and groups of both versions.
fn tls_provider() -> Arc<CryptoProvider> {
    let mut provider = native::default_provider();
    provider.cipher_suites = native::ALL_CIPHER_SUITES.to_vec();
    provider.kx_groups = native::COMPAT_KX_GROUPS.to_vec();
    Arc::new(provider)
}

fn failed(what: &str) -> impl FnOnce(whitetext::tls::browntls::Error) -> String + '_ {
    move |error| format!("{what}: {error}")
}

/// A server of `protocol`; over TLS it asks for a client certificate if
/// `ask` is set.
fn listener(protocol: &str, ask: bool) -> Result<server::Builder, String> {
    if transport::scheme(protocol) == "http" {
        return transport::server(protocol);
    }
    let config = ServerConfig::builder_with_provider(tls_provider())
        .with_protocol_versions(VERSIONS)
        .map_err(failed("TLS versions"))?;
    let config = if ask {
        let verifier =
            WebPkiClientVerifier::builder_with_provider(transport::roots()?, tls_provider())
                .allow_unauthenticated()
                .build()
                .map_err(|error| format!("client certificates: {error}"))?;
        config.with_client_cert_verifier(verifier)
    } else {
        config.with_no_client_auth()
    };
    let (certificates, key) = transport::identity()?;
    let config = config
        .with_single_cert(certificates, key)
        .map_err(failed("server certificate"))?;
    let http2 = transport::version(protocol) == "2";
    Ok(Server::builder().http2(http2).tls(config))
}

/// Serves `service` on `port` until it fails.
async fn serve(builder: server::Builder, port: u16, service: impl Service) -> Result<(), String> {
    let server = builder
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("listening on port {port} (client identity)");
    server
        .serve(service)
        .await
        .map_err(|error| format!("server failed: {error}"))
}

fn text(status: StatusCode, body: impl Into<Body>) -> Response<Body> {
    Response::new(ResponseHead::new(status), body.into())
}

/// Whether `request` is for `path`.
fn is(request: &Request<Body>, path: &str) -> bool {
    request.head.path.as_ref().is_some_and(|p| p.path() == path)
}

/// Answers [`CERT_PATH`].
async fn cert_info(_: Request<Body>, cert: Option<ClientCert>) -> Response<Body> {
    let body = match cert {
        Some(cert) => format!(
            "{} {}\n",
            BASE64.encode(cert.certificate()),
            cert.chain().len()
        ),
        None => NO_CERT.to_owned(),
    };
    text(StatusCode::OK, body)
}

/// Answers the other paths, for the client with the key ID `user`.
async fn conceal(request: Request<Body>, user: Option<String>) -> Response<Body> {
    match user {
        Some(user) if is(&request, CONCEALED_PATH) => {
            text(StatusCode::OK, format!("hello {user}\n"))
        }
        _ => text(StatusCode::NOT_FOUND, NOT_FOUND),
    }
}

/// Runs the identity server of `protocol` on `port` until it fails.
pub(crate) async fn server(protocol: &str, port: u16) -> Result<(), String> {
    let mut known = Vec::new();
    for (name, algorithm) in KEYS {
        let key = provider()
            .signature(algorithm.signature_algorithm())
            .and_then(|scheme| {
                let spki = std::fs::read(format!("/pki/concealed-{name}.pub.der"));
                scheme.verifying_key(PublicKeyFormat::SpkiDer, &spki.unwrap_or_default())
            })
            .map_err(|error| format!("public key {name}: {error}"))?;
        let key = PublicKey::from_key(*algorithm, key)
            .map_err(|error| format!("public key {name}: {error}"))?;
        known.push((format!("e2e-{name}"), Arc::new(key)));
    }
    let known = Arc::new(known);
    let lookup = move |proof: Proof| {
        let known = Arc::clone(&known);
        async move {
            let (id, key) = known
                .iter()
                .find(|(id, _)| id.as_bytes() == proof.key_id())?;
            Some((Arc::clone(key), id.clone()))
        }
    };
    let behind_frontend = transport::scheme(protocol) == "http";
    let certs = Arc::new(AcceptClientCert::new(cert_info));
    let concealed =
        Arc::new(AcceptConcealed::new(lookup, conceal).behind_frontend(behind_frontend));
    let service = move |request: Request<Body>| {
        let (certs, concealed) = (Arc::clone(&certs), Arc::clone(&concealed));
        async move {
            if behind_frontend && is(&request, CERT_PATH) {
                certs.call(request).await
            } else {
                concealed.call(request).await
            }
        }
    };
    serve(listener(protocol, false)?, port, service).await
}

/// Runs the reverse proxy of `protocol` on `port` until it fails.
pub(crate) async fn frontend(
    protocol: &str,
    port: u16,
    backend_protocol: &str,
    backend: &str,
) -> Result<(), String> {
    // The backend is another host, and the network is the run's own.
    let client = transport::client(backend_protocol)?
        .allow_insecure_credentials(true)
        .build();
    let backend = Authority::from_bytes(backend.as_bytes())
        .map_err(|error| format!("invalid backend {backend}: {error}"))?;
    let forward = move |mut request: Request<Body>| {
        let client = client.clone();
        request.head.scheme = Some(Scheme::HTTP);
        request.head.authority = Some(backend.clone());
        request.head.headers.remove(HeaderName::HOST);
        async move {
            match client.request(request).await {
                Ok(response) => response,
                Err(error) => {
                    eprintln!("the backend failed: {error}");
                    text(StatusCode::BAD_GATEWAY, "bad gateway\n")
                }
            }
        }
    };
    let service = ForwardClientCert::new(ForwardConcealed::new(forward)).chain(true);
    serve(listener(protocol, true)?, port, service).await
}

/// A client of `protocol`, which is over TLS.
fn client_builder(protocol: &str) -> Result<client::Builder, String> {
    let config = ClientConfig::builder_with_provider(tls_provider())
        .with_protocol_versions(VERSIONS)
        .map_err(failed("TLS versions"))?
        .with_root_certificates(transport::roots()?)
        .with_no_client_auth();
    let http2 = transport::version(protocol) == "2";
    Ok(Client::builder().tls(config).https_http2(http2))
}

/// Sends `GET url` with the key `name` under `key_id`; the status, the HTTP
/// version and the body.
pub(crate) async fn concealed_client(
    protocol: &str,
    url: &str,
    name: &str,
    key_id: &str,
) -> Result<String, String> {
    let (_, algorithm) = KEYS
        .iter()
        .find(|(known, _)| *known == name)
        .ok_or_else(|| format!("no key {name}"))?;
    let path = format!("/pki/concealed-{name}.key.der");
    let key = std::fs::read(&path).map_err(|error| format!("{path}: {error}"))?;
    let key = provider()
        .signature(algorithm.signature_algorithm())
        .and_then(|scheme| scheme.signing_key(PrivateKeyFormat::Pkcs8Der, &key))
        .map_err(|error| format!("{path}: {error}"))?;
    let key = ClientKey::new(key_id, *algorithm, key).map_err(|error| error.to_string())?;
    let space = ProtectionSpace::new(auth::origin(url)?).map_err(|error| error.to_string())?;
    let keys = ConcealedKeys::new()
        .with_key(space, key)
        .map_err(|error| error.to_string())?;
    let client = client_builder(protocol)?.concealed(keys).build();
    let exchange = async {
        let response = client.get(url).await?;
        let (status, version) = (response.status(), response.head.version);
        let body = response.body.collect_limited(MAX_BODY).await?;
        Ok::<_, whitetext::Error>((status, version, body))
    };
    let (status, version, body) = tokio::time::timeout(CLIENT_TIMEOUT, exchange)
        .await
        .map_err(|_| format!("no response within {CLIENT_TIMEOUT:?}"))?
        .map_err(|error| format!("request failed: {error}"))?;
    let version = version.as_str().trim_start_matches("HTTP/");
    let body = String::from_utf8_lossy(&body);
    Ok(format!("{}\n{version}\n{body}", status.as_u16()))
}
