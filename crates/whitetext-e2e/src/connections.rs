//! The connection scenarios (`tests/e2e/connections.py`): alternative
//! services (RFC 7838) and HTTP/2 connections that origins share (RFC 9113
//! §9.1.1, RFC 8336), also by secondary certificates of the server
//! (draft-ietf-httpbis-secondary-server-certs-03).
//!
//! - `connections-server <protocol> <port> <name> <mode> <alternative>
//!   <origin>...`: answers every request with a line that tells the server
//!   and the connection it came on: `name`, the HTTP version, the TLS server
//!   name and the `Alt-Used` field. It advertises `alternative`, an
//!   authority or `-` for none. With origins, or `-` for an empty list, it
//!   sends them in `ORIGIN` frames. The mode `any` takes every request;
//!   `strict` answers 421 to those for another host than the TLS server
//!   name, and `none` to all. `certified` takes every request too, but has a
//!   certificate for each of its names `connections-certified-<a | b | c>`,
//!   by the TLS server name, and proves on every connection that it has
//!   that of `b`;
//! - `connections-client <protocol> <coalescing> <alternatives> <url>...`:
//!   sends `GET` for each URL in turn with one client, and prints the
//!   bodies. `coalescing` is `off`, `address`, `origins`, or `certified`:
//!   like `address`, also by secondary certificates. `alternatives` is
//!   `on` or `off`: with it the client waits a second after each response,
//!   since it connects to an alternative meanwhile.

use std::sync::Arc;
use std::time::Duration;

use whitetext::alt_svc::{AltSvc, Alternative};
use whitetext::client::Coalescing;
use whitetext::origin::Origin;
use whitetext::tls::browntls::ServerConfig;
use whitetext::tls::browntls::server::ResolvesServerCertUsingSni;
use whitetext::tls::{SecondaryCertificates, TlsInfo};
use whitetext::{Authority, Body, HeaderName, Request, Response, ResponseHead, StatusCode};
use whitetext::{Version, header::HeaderMap};

use crate::{CLIENT_TIMEOUT, MAX_BODY, transport};

/// The ALPN protocol of `protocol`.
fn alpn(protocol: &str) -> &'static str {
    match transport::version(protocol) {
        "2" => "h2",
        _ => "http/1.1",
    }
}

fn text(headers: &HeaderMap, name: HeaderName) -> String {
    let value = headers.get(name).map(|value| value.as_bytes());
    String::from_utf8_lossy(value.unwrap_or_default()).into_owned()
}

/// The host of `request`.
fn authority(request: &Request<Body>) -> Option<Authority> {
    let head = &request.head;
    head.authority.clone().or_else(|| {
        let host = head.headers.get(HeaderName::HOST)?;
        Authority::from_bytes(host.as_bytes()).ok()
    })
}

/// A TLS configuration with the certificates of the mode `certified`.
fn certified() -> Result<ServerConfig, String> {
    let mut resolver = ResolvesServerCertUsingSni::new();
    for letter in ["a", "b", "c"] {
        let key = transport::certified_key(&format!("certified-{letter}"))?;
        let name = format!("connections-certified-{letter}");
        resolver
            .add(&name, key)
            .map_err(|error| format!("{name}: {error}"))?;
    }
    Ok(ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver)))
}

pub(crate) async fn server(
    protocol: &str,
    port: u16,
    [name, mode, alternative]: [&str; 3],
    origins: &[&str],
) -> Result<(), String> {
    let mut builder = transport::server(protocol)?;
    if mode == "certified" {
        let key = transport::certified_key("certified-b")?;
        let certificates = SecondaryCertificates::new([key]);
        builder = builder
            .tls(certified()?)
            .secondary_certificates(Some(certificates));
    }
    if alternative != "-" {
        let authority = Authority::from_bytes(alternative.as_bytes())
            .map_err(|error| format!("{alternative}: {error}"))?;
        let port = authority
            .port()
            .ok_or_else(|| format!("{alternative}: no port"))?;
        let service = Alternative::new(alpn(protocol), Some(authority.host()), port)
            .map_err(|error| format!("{alternative}: {error}"))?;
        builder = builder.alt_svc(Some(AltSvc::Alternatives(vec![service])));
    }
    if !origins.is_empty() {
        let origins = origins
            .iter()
            .filter(|origin| **origin != "-")
            .map(|origin| {
                Origin::parse(origin.as_bytes()).map_err(|error| format!("{origin}: {error}"))
            })
            .collect::<Result<_, _>>()?;
        builder = builder.origins(Some(origins));
    }
    let server = builder
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("listening on port {port} (connections)");
    let (name, mode) = (name.to_owned(), mode.to_owned());
    server
        .serve(move |request: Request<Body>| {
            let answer = answer(&name, &mode, &request);
            async move { answer }
        })
        .await
        .map_err(|error| format!("server failed: {error}"))
}

fn answer(name: &str, mode: &str, request: &Request<Body>) -> Response<Body> {
    let tls = TlsInfo::for_request(request);
    let taken = match mode {
        "none" => false,
        "strict" => tls
            .zip(authority(request))
            .is_some_and(|(tls, authority)| tls.is_for(&authority)),
        _ => true,
    };
    let version = match request.head.version {
        Version::Http2 => "HTTP/2.0",
        _ => "HTTP/1.1",
    };
    let sni = tls.and_then(TlsInfo::server_name).unwrap_or_default();
    let used = text(&request.head.headers, HeaderName::ALT_USED);
    let status = if taken {
        StatusCode::OK
    } else {
        StatusCode::MISDIRECTED_REQUEST
    };
    let body = format!("{name} {version} sni={sni} alt-used={used}\n");
    Response::new(ResponseHead::new(status), Body::from(body))
}

pub(crate) async fn client(
    protocol: &str,
    coalescing: &str,
    alternatives: &str,
    urls: &[&str],
) -> Result<String, String> {
    let mut builder = transport::client(protocol)?;
    let coalescing = match coalescing {
        "off" => Coalescing::Off,
        "address" => Coalescing::SameAddress,
        "origins" => Coalescing::OriginSet,
        "certified" => {
            builder = builder.secondary_certificates(Some(transport::verifier()?));
            Coalescing::SameAddress
        }
        _ => return Err(format!("unknown coalescing `{coalescing}`")),
    };
    let alternatives = alternatives == "on";
    let client = builder
        .coalescing(coalescing)
        .use_alternatives(alternatives)
        .build();
    let mut output = String::new();
    for url in urls {
        let exchange = async {
            let response = client.get(url).await.map_err(|e| format!("{url}: {e}"))?;
            let status = response.status();
            let body = response
                .body
                .collect_limited(MAX_BODY)
                .await
                .map_err(|e| format!("{url}: {e}"))?;
            if status != StatusCode::OK {
                return Err(format!("{url}: status {status}"));
            }
            Ok(String::from_utf8_lossy(&body).into_owned())
        };
        output += &tokio::time::timeout(CLIENT_TIMEOUT, exchange)
            .await
            .map_err(|_| format!("{url}: no response in time"))??;
        if alternatives {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    Ok(output)
}
