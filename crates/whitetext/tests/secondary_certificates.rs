//! Secondary certificates of servers
//! (draft-ietf-httpbis-secondary-server-certs-03) in the server and the
//! client, over TLS on loopback.

#![cfg(all(feature = "h1", feature = "secondary-certificates"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod tls_support;

use std::sync::Arc;

use tls_support::Pki;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use whitetext::client::{Client, Coalescing};
use whitetext::h2::frame::ErrorCode;
use whitetext::h2::{Config, Connection, Event};
use whitetext::server::{Builder as ServerBuilder, Server};
use whitetext::tls::browntls::pki_types::ServerName;
use whitetext::tls::browntls::sign::CertifiedKey;
use whitetext::tls::browntls::tokio::client::TlsStream;
use whitetext::tls::browntls::tokio::{TlsAcceptor, TlsConnector};
use whitetext::tls::{SecondaryCertificates, SecondaryVerifier, TlsInfo};
use whitetext::{Authority, Body, Method, PathAndQuery, Request, RequestHead, Response};
use whitetext::{ErrorKind, ResponseHead, Scheme, StatusCode, Uri};

/// Serves on loopback and returns the port. Answers with the port and the
/// server name of the connection: `None` if it was opened for an address.
async fn serve(builder: ServerBuilder) -> u16 {
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(server.serve(move |request: Request<Body>| async move {
        let name = TlsInfo::for_request(&request).and_then(TlsInfo::server_name);
        let text = format!("{port} {name:?}");
        Response::new(ResponseHead::new(StatusCode::OK), Body::from(text))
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

/// A server whose handshake is good for `localhost` only, and that has
/// `key` besides.
fn with(key: CertifiedKey) -> ServerBuilder {
    Server::builder()
        .tls(Pki::new().server_config_for(&["localhost"]))
        .secondary_certificates(Some(SecondaryCertificates::new([key])))
}

fn client(coalescing: Coalescing) -> whitetext::client::Builder {
    Client::builder()
        .tls(Pki::new().client_config(&[]))
        .coalescing(coalescing)
        .secondary_certificates(Some(Pki::new().verifier()))
}

async fn get(client: &Client, host: &str, port: u16) -> Result<String, whitetext::Error> {
    let uri = Uri::from_bytes(format!("https://{host}:{port}/").as_bytes()).unwrap();
    let head = RequestHead::from_uri(Method::GET, uri);
    let response = client.request(Request::new(head, Body::empty())).await?;
    Ok(String::from_utf8(response.body.collect().await?).unwrap())
}

#[tokio::test]
async fn origins_share_a_connection_by_a_secondary_certificate() {
    let port = serve(with(Pki::new().certified_key(&["127.0.0.1"]))).await;
    let shared = client(Coalescing::SameAddress).build();
    for host in ["localhost", "127.0.0.1", "localhost", "127.0.0.1"] {
        let answer = get(&shared, host, port).await.unwrap();
        assert_eq!(answer, format!("{port} Some(\"localhost\")"), "{host}");
    }

    // It takes both settings, and what is proven ends with the connection.
    let off = client(Coalescing::Off);
    let without = client(Coalescing::SameAddress).secondary_certificates(None);
    for client in [off.build(), without.build()] {
        get(&client, "localhost", port).await.unwrap();
        let error = get(&client, "127.0.0.1", port).await.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::Tls(_)), "{error}");
    }
    let fresh = client(Coalescing::SameAddress).build();
    let error = get(&fresh, "127.0.0.1", port).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Tls(_)), "{error}");
}

/// Another origin may ask for no client certificate, or for another one.
#[tokio::test]
async fn clients_with_a_certificate_do_not_share() {
    let port = serve(with(Pki::new().certified_key(&["127.0.0.1"]))).await;
    let client = Client::builder()
        .tls(Pki::new().mutual_client_config(&[]))
        .coalescing(Coalescing::SameAddress)
        .secondary_certificates(Some(Pki::new().verifier()))
        .build();
    get(&client, "localhost", port).await.unwrap();
    let error = get(&client, "127.0.0.1", port).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Tls(_)), "{error}");
}

/// A genuine certificate that the verifier refuses is only not used
/// (§6.2).
#[tokio::test]
async fn certificates_have_to_be_trusted() {
    let port = serve(with(Pki::new().untrusted_key(&["127.0.0.1"]))).await;
    let client = client(Coalescing::SameAddress).build();
    for _ in 0..2 {
        get(&client, "localhost", port).await.unwrap();
        let error = get(&client, "127.0.0.1", port).await.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::Tls(_)), "{error}");
    }
}

#[cfg(feature = "origin-frame")]
fn listing(builder: ServerBuilder, origins: &[&str]) -> ServerBuilder {
    let origin = |o: &&str| whitetext::origin::Origin::parse(o.as_bytes()).unwrap();
    builder.origins(Some(origins.iter().map(origin).collect()))
}

/// An `ORIGIN` frame does without the DNS (§7.1), but not without a
/// certificate.
#[cfg(feature = "origin-frame")]
#[tokio::test]
async fn listed_origins_need_a_certificate_too() {
    let key = Pki::new().certified_key(&["other.invalid"]);
    let origins = ["https://other.invalid:8443", "https://third.invalid:8443"];
    let port = serve(listing(with(key), &origins)).await;
    let client = client(Coalescing::OriginSet).build();
    let expected = format!("{port} Some(\"localhost\")");
    assert_eq!(get(&client, "localhost", port).await.unwrap(), expected);
    assert_eq!(get(&client, "other.invalid", 8443).await.unwrap(), expected);
    assert!(get(&client, "third.invalid", 8443).await.is_err());
}

/// A connection takes over the origins of another one as soon as it is
/// certified for them (RFC 8336 §2.4).
#[cfg(feature = "origin-frame")]
#[tokio::test]
async fn a_certificate_makes_another_connection_needless() {
    let server = Server::builder().tls(Pki::new().server_config_for(&["localhost"]));
    let few = serve(listing(server, &[])).await;
    let key = Pki::new().certified_key(&["localhost"]);
    let server = Server::builder()
        .tls(Pki::new().server_config_for(&["127.0.0.1"]))
        .secondary_certificates(Some(SecondaryCertificates::new([key])));
    let many = serve(listing(server, &[&format!("https://localhost:{few}")])).await;
    let client = client(Coalescing::SameAddress).build();
    let own = format!("{few} Some(\"localhost\")");
    assert_eq!(get(&client, "localhost", few).await.unwrap(), own);
    let expected = format!("{many} None");
    for (host, port) in [("127.0.0.1", many), ("localhost", few)] {
        let answer = get(&client, host, port).await.unwrap();
        assert_eq!(answer, expected, "{host}");
    }
}

/// An authenticator that proves nothing ends the connection (§5.3).
#[tokio::test]
async fn invalid_authenticators_end_the_connection() {
    let mut tls = Pki::new().server_config();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut io = acceptor.accept(tcp).await.unwrap();
        let mut conn = Connection::server(enabled());
        let mut buf = [0; 4096];
        loop {
            while let Some(event) = conn.poll_event() {
                match event {
                    Event::SettingsChanged => conn.send_server_certificate(b"junk").unwrap(),
                    Event::GoAway { error_code, .. } => return error_code,
                    _ => {}
                }
            }
            let output = conn.pending_transmit().to_vec();
            io.write_all(&output).await.unwrap();
            io.flush().await.unwrap();
            conn.consume_transmit(output.len());
            let n = io.read(&mut buf).await.unwrap();
            conn.recv(&buf[..n]).unwrap();
        }
    });
    let client = client(Coalescing::SameAddress).build();
    let error = get(&client, "localhost", port).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Http2(_)), "{error}");
    assert_eq!(server.await.unwrap(), ErrorCode::SERVER_CERTIFICATE_INVALID);
}
