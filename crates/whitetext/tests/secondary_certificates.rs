//! Secondary certificates of servers
//! (draft-ietf-httpbis-secondary-server-certs-03) in the server, over TLS
//! on loopback.

#![cfg(all(feature = "h1", feature = "secondary-certificates"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod tls_support;

use std::sync::Arc;

use tls_support::Pki;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use whitetext::h2::{Config, Connection, Event};
use whitetext::server::{Builder as ServerBuilder, Server};
use whitetext::tls::browntls::pki_types::ServerName;
use whitetext::tls::browntls::tokio::TlsConnector;
use whitetext::tls::browntls::tokio::client::TlsStream;
use whitetext::tls::{SecondaryCertificates, SecondaryVerifier};
use whitetext::{Authority, Body, Method, PathAndQuery, Request, RequestHead, Response};
use whitetext::{ResponseHead, Scheme, StatusCode};

/// Serves on loopback and returns the port.
async fn serve(builder: ServerBuilder) -> u16 {
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(server.serve(|_: Request<Body>| async {
        Response::new(ResponseHead::new(StatusCode::OK), Body::empty())
    }));
    port
}

fn tls() -> ServerBuilder {
    Server::builder().tls(Pki::new().server_config())
}

fn enabled() -> Config {
    let mut config = Config::default();
    config.server_certificates = true;
    config
}

/// A client of the low-level API on one connection.
struct Raw {
    io: TlsStream<TcpStream>,
    conn: Connection,
    secondary: SecondaryVerifier,
}

impl Raw {
    async fn connect(port: u16, config: Config) -> Self {
        let mut tls = Pki::new().client_config(&["h2"]);
        let secondary = SecondaryVerifier::install(&mut tls, Pki::new().verifier());
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let connector = TlsConnector::from(Arc::new(tls));
        Self {
            io: connector.connect(name, tcp).await.unwrap(),
            conn: Connection::client(config),
            secondary,
        }
    }

    /// Sends a request and returns the authenticators that came until its
    /// response did.
    async fn certificates(&mut self) -> Vec<Vec<u8>> {
        let path = PathAndQuery::from_bytes(b"/").unwrap();
        let mut head = RequestHead::new(Method::GET, path);
        head.scheme = Some(Scheme::HTTPS);
        head.authority = Some(Authority::from_bytes(b"localhost").unwrap());
        self.conn.send_request(&head, true).unwrap();
        let mut found = Vec::new();
        let mut buf = vec![0; 32 << 10];
        loop {
            while let Some(event) = self.conn.poll_event() {
                match event {
                    Event::ServerCertificate { authenticator } => found.push(authenticator),
                    Event::Response { .. } => return found,
                    _ => {}
                }
            }
            let output = self.conn.pending_transmit().to_vec();
            self.io.write_all(&output).await.unwrap();
            self.io.flush().await.unwrap();
            self.conn.consume_transmit(output.len());
            let n = self.io.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed: {:?}", self.conn.error());
            self.conn.recv(&buf[..n]).unwrap();
        }
    }

    /// Whether `authenticator` makes the server one of `host`.
    fn proves(&mut self, authenticator: &[u8], host: &str) -> bool {
        let connection = self.io.get_mut().1;
        let certificate = self.secondary.validate(connection, authenticator).unwrap();
        let host = ServerName::try_from(host.to_owned()).unwrap();
        self.secondary.verify(&certificate, &host).is_ok()
    }
}

#[tokio::test]
async fn clients_that_support_them_get_the_certificates_once() {
    let keys = ["a.example", "b.example"].map(|name| Pki::new().certified_key(&[name]));
    let certificates = SecondaryCertificates::new(keys);
    let port = serve(tls().secondary_certificates(Some(certificates.clone()))).await;
    let mut raw = Raw::connect(port, enabled()).await;
    let found = raw.certificates().await;
    assert_eq!(found.len(), 2);
    assert!(raw.proves(&found[0], "a.example"));
    assert!(raw.proves(&found[1], "b.example"));
    assert!(raw.certificates().await.is_empty());

    // Connections that come later get what there is then.
    certificates.replace([Pki::new().certified_key(&["c.example"])]);
    assert!(raw.certificates().await.is_empty());
    let mut raw = Raw::connect(port, enabled()).await;
    let found = raw.certificates().await;
    assert_eq!(found.len(), 1);
    assert!(raw.proves(&found[0], "c.example"));

    // Others notice nothing.
    let mut raw = Raw::connect(port, Config::default()).await;
    assert!(raw.certificates().await.is_empty());
}

#[tokio::test]
async fn a_certificate_too_large_for_the_client_is_left_out() {
    let names: Vec<String> = (0..300)
        .map(|i| format!("{i}.{}", "a".repeat(60)))
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let keys = [&names[..], &["b.example"]].map(|names| Pki::new().certified_key(names));
    let port = serve(tls().secondary_certificates(Some(SecondaryCertificates::new(keys)))).await;
    let mut raw = Raw::connect(port, enabled()).await;
    let found = raw.certificates().await;
    assert_eq!(found.len(), 1);
    assert!(raw.proves(&found[0], "b.example"));

    let mut config = enabled();
    config.max_frame_size = 64 << 10;
    let mut raw = Raw::connect(port, config).await;
    assert_eq!(raw.certificates().await.len(), 2);
}

/// Without certificates the server does not agree on them, whatever the
/// HTTP/2 settings say.
#[tokio::test]
async fn servers_have_none_by_default() {
    let port = serve(tls().http2_config(enabled())).await;
    let mut raw = Raw::connect(port, enabled()).await;
    assert!(raw.certificates().await.is_empty());
    assert!(!raw.conn.takes_server_certificates());
}
