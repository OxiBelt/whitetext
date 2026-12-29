//! Requests of the client in TLS early data (RFC 8470), against servers on
//! browntls that accept it, decline it or answer 425 (Too Early).
#![cfg(all(feature = "h1", feature = "tls", feature = "early-data"))]
#![allow(clippy::unwrap_used)]

mod tls_support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tls_support::Pki;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use whitetext::client::{Builder, Client};
use whitetext::tls::browntls::ClientConfig;
use whitetext::tls::browntls::tokio::TlsAcceptor;
use whitetext::tls::browntls::tokio::server::TlsStream;
use whitetext::{Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, Uri};

/// What the server does with early data.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Accept,
    /// Declines it in the handshake.
    Decline,
    /// Answers 425 to the requests in it.
    TooEarly,
    /// Answers 425 to every request.
    AlwaysTooEarly,
    /// Closes the second connection when it sees its first bytes.
    Break,
    /// Takes its time for the handshake of the second connection.
    Slow,
}

/// How much early data the servers accept.
const MAX_EARLY_DATA: u32 = 2048;

/// A request that a server got: the number of its connection, whether it
/// came in early data, and its request line.
type Seen = (usize, bool, String);

struct Server {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Server {
    async fn start(mode: Mode) -> Self {
        let mut config = Pki::new().server_config();
        config.max_early_data_size = MAX_EARLY_DATA;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config)).early_data(true);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let requests = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut number = 0;
            loop {
                number += 1;
                let (mut tcp, _) = listener.accept().await.unwrap();
                if mode == Mode::Break && number == 2 {
                    let _ = tcp.read(&mut [0; 16]).await;
                    continue;
                }
                let accept = acceptor.accept_with(tcp, |session| {
                    if mode == Mode::Decline {
                        session.reject_early_data();
                    }
                });
                let requests = Arc::clone(&requests);
                tokio::spawn(async move {
                    if mode == Mode::Slow && number == 2 {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    if let Ok(stream) = accept.await {
                        serve(stream, mode, number, &requests).await;
                    }
                });
            }
        });
        Self { port, seen }
    }

    fn request(&self, method: Method, path: &str, body: impl Into<Body>) -> Request<Body> {
        let uri = format!("https://127.0.0.1:{}{path}", self.port);
        let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
        Request::new(RequestHead::from_uri(method, uri), body.into())
    }

    fn get(&self, path: &str) -> Request<Body> {
        self.request(Method::GET, path, Body::empty())
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// Requests in the order they came, as (connection, early, line).
    #[track_caller]
    fn assert_seen(&self, expected: &[(usize, bool, &str)]) {
        let seen = self.seen();
        let seen: Vec<_> = seen.iter().map(|(n, e, l)| (*n, *e, l.as_str())).collect();
        assert_eq!(seen, expected);
    }
}

/// Answers the requests on `stream`, which have no content or one of known
/// length, and sends a 103 (Early Hints) first for `/hints`.
async fn serve(
    mut stream: TlsStream<TcpStream>,
    mode: Mode,
    number: usize,
    requests: &Mutex<Vec<Seen>>,
) {
    let mut input = Vec::new();
    if let Some(mut early) = stream.early_data() {
        early.read_to_end(&mut input).await.unwrap();
    }
    let mut early = input.len();
    loop {
        let end = loop {
            if let Some(end) = input.windows(4).position(|w| w == b"\r\n\r\n") {
                break end + 4;
            }
            if stream.read_buf(&mut input).await.unwrap_or(0) == 0 {
                return;
            }
        };
        let head = String::from_utf8(input[..end].to_vec()).unwrap();
        let length = head
            .lines()
            .filter_map(|line| line.split_once(": "))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, length)| length.parse().unwrap());
        while input.len() < end + length {
            assert_ne!(stream.read_buf(&mut input).await.unwrap(), 0);
        }
        input.drain(..end + length);
        let line = head.lines().next().unwrap().to_owned();
        let line = line.strip_suffix(" HTTP/1.1").unwrap().to_owned();
        // All of it, or none.
        let is_early = early > 0;
        assert!(!is_early || early == end, "{early} {end}");
        early = 0;
        let hints = if line == "GET /hints" {
            "HTTP/1.1 103 Early Hints\r\n\r\n"
        } else {
            ""
        };
        requests.lock().unwrap().push((number, is_early, line));
        let status = match mode {
            Mode::TooEarly if is_early => "425 Too Early",
            Mode::AlwaysTooEarly => "425 Too Early",
            _ => "200 OK",
        };
        let answer = format!("{hints}HTTP/1.1 {status}\r\nContent-Length: 2\r\n\r\nok");
        stream.write_all(answer.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
    }
}

/// Clients made with the same configuration share the TLS sessions but no
/// connections.
fn builder(tls: &ClientConfig) -> Builder {
    Client::builder()
        .tls(tls.clone())
        .https_http1_only()
        .early_data(true)
}

trait Http1Only {
    fn https_http1_only(self) -> Self;
}

impl Http1Only for Builder {
    fn https_http1_only(self) -> Self {
        #[cfg(feature = "h2")]
        return self.https_http2(false);
        #[cfg(not(feature = "h2"))]
        self
    }
}

async fn send(client: &Client, request: Request<Body>) -> Response<Body> {
    let mut response = client.request(request).await.unwrap();
    let content = std::mem::take(&mut response.body).collect().await.unwrap();
    assert_eq!(content, b"ok");
    // The connection goes back to the pool after the body ended.
    tokio::time::sleep(Duration::from_millis(20)).await;
    response
}

/// A configuration that has a session with `server`, of connection 1.
async fn with_session(server: &Server) -> ClientConfig {
    let tls = Pki::new().client_config(&[]);
    let first = builder(&tls).build();
    send(&first, server.get("/first")).await;
    // Nothing to resume yet.
    assert_eq!(server.seen(), [(1, false, "GET /first".to_owned())]);
    tls
}

#[tokio::test]
async fn safe_requests_open_connections_in_early_data() {
    let server = Server::start(Mode::Accept).await;
    let tls = with_session(&server).await;
    let client = builder(&tls).build();
    assert_eq!(send(&client, server.get("/a")).await.status().as_u16(), 200);
    // The connection is used again, after its handshake.
    send(&client, server.get("/b")).await;
    send(&client, server.request(Method::POST, "/c", "content")).await;
    send(&client, server.get("/d")).await;
    // HEAD has no content to read.
    let client = builder(&tls).build();
    let head = server.request(Method::HEAD, "/e", Body::empty());
    let response = client.request(head).await.unwrap();
    assert!(response.body.collect().await.unwrap().is_empty());
    server.assert_seen(&[
        (1, false, "GET /first"),
        (2, true, "GET /a"),
        (2, false, "GET /b"),
        (2, false, "POST /c"),
        (2, false, "GET /d"),
        (3, true, "HEAD /e"),
    ]);
}

/// Sends a request for `/hints`, which gets one interim response.
async fn hints(client: &Client, server: &Server) {
    let interim = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&interim);
    let response = client
        .request_with_informational(server.get("/hints"), move |head| {
            seen.lock().unwrap().push(head.status.as_u16());
        })
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(*interim.lock().unwrap(), [103]);
}

#[tokio::test]
async fn early_requests_get_interim_responses() {
    let server = Server::start(Mode::Accept).await;
    let tls = with_session(&server).await;
    hints(&builder(&tls).build(), &server).await;
    server.assert_seen(&[(1, false, "GET /first"), (2, true, "GET /hints")]);
}

/// An early request whose caller is gone leaves an answer that no other
/// request may get.
#[tokio::test]
async fn abandoned_connections_are_not_used_again() {
    let server = Server::start(Mode::Slow).await;
    let tls = with_session(&server).await;
    let client = builder(&tls).build();
    let dropped = client.request(server.get("/dropped"));
    let limit = Duration::from_millis(50);
    assert!(tokio::time::timeout(limit, dropped).await.is_err());
    send(&client, server.get("/b")).await;
    let seen = server.seen();
    let b = seen.iter().find(|seen| seen.2 == "GET /b").unwrap();
    assert_eq!(b.0, 3, "{seen:?}");
}

#[tokio::test]
async fn other_requests_wait_for_the_handshake() {
    let server = Server::start(Mode::Accept).await;
    let tls = with_session(&server).await;
    let long = format!("/{}", "x".repeat(MAX_EARLY_DATA as usize));
    let requests = [
        // Not safe, or not known to be.
        server.request(Method::POST, "/", Body::empty()),
        server.request(Method::DELETE, "/", Body::empty()),
        server.request(Method::from_bytes(b"FROB").unwrap(), "/", Body::empty()),
        // With content.
        server.request(Method::QUERY, "/", "content"),
        // More than the server takes.
        server.get(&long),
    ];
    let count = requests.len();
    for request in requests {
        send(&builder(&tls).build(), request).await;
    }
    // Off unless asked for, whatever the TLS configuration says.
    let mut early = tls.clone();
    early.enable_early_data = true;
    let client = Client::builder().tls(early).https_http1_only().build();
    send(&client, server.get("/")).await;
    let seen = server.seen();
    assert_eq!(seen.len(), 1 + count + 1);
    assert!(seen.iter().all(|(_, early, _)| !early), "{seen:?}");
}

/// The credentials are made of the complete handshake (RFC 9729).
#[cfg(all(feature = "concealed", feature = "rustcrypto"))]
#[tokio::test]
async fn concealed_credentials_wait_for_the_handshake() {
    use whitetext::client::{ConcealedKeys, ProtectionSpace};
    use whitetext::security::concealed::{Algorithm, ClientKey};
    use whitetext::security::crypto::PrivateKeyFormat;
    use whitetext::security::crypto::rustcrypto::provider;

    let server = Server::start(Mode::Accept).await;
    let tls = with_session(&server).await;
    let algorithm = Algorithm::Ed25519;
    let key = provider()
        .signature(algorithm.signature_algorithm())
        .unwrap()
        .signing_key(PrivateKeyFormat::Raw, &[1; 32])
        .unwrap();
    let key = ClientKey::new("id", algorithm, key).unwrap();
    let space = ProtectionSpace::new(&format!("https://127.0.0.1:{}", server.port)).unwrap();
    let keys = ConcealedKeys::new().with_key(space, key).unwrap();
    let client = builder(&tls).concealed(keys).build();
    send(&client, server.get("/a")).await;
    server.assert_seen(&[(1, false, "GET /first"), (2, false, "GET /a")]);
}

#[tokio::test]
async fn declined_early_data_is_sent_again() {
    let server = Server::start(Mode::Decline).await;
    let tls = with_session(&server).await;
    let client = builder(&tls).build();
    send(&client, server.get("/a")).await;
    send(&client, server.request(Method::POST, "/b", "content")).await;
    // Once, on the same connection.
    server.assert_seen(&[
        (1, false, "GET /first"),
        (2, false, "GET /a"),
        (2, false, "POST /b"),
    ]);
}

#[tokio::test]
async fn requests_that_came_too_early_are_sent_again() {
    let server = Server::start(Mode::TooEarly).await;
    let tls = with_session(&server).await;
    let response = send(&builder(&tls).build(), server.get("/a")).await;
    assert_eq!(response.status().as_u16(), 200);
    let seen = server.seen();
    assert_eq!(seen[1], (2, true, "GET /a".to_owned()));
    // On whichever connection, but not in early data.
    assert_eq!((seen[2].1, seen[2].2.as_str()), (false, "GET /a"));
    assert_eq!(seen.len(), 3);

    // A gateway has to pass the answer on for a request that is marked.
    let mut marked = server.get("/b");
    let headers = marked.headers_mut();
    headers.insert(HeaderName::EARLY_DATA, HeaderValue::from_static("1"));
    let response = send(&builder(&tls).build(), marked).await;
    assert_eq!(response.status().as_u16(), 425);
    let seen = server.seen();
    assert_eq!(seen.len(), 4);
    assert!(seen[3].1);
}

#[tokio::test]
async fn only_early_data_is_retried_after_425() {
    let server = Server::start(Mode::AlwaysTooEarly).await;
    let tls = Pki::new().client_config(&[]);
    let response = send(&builder(&tls).build(), server.get("/a")).await;
    assert_eq!(response.status().as_u16(), 425);
    server.assert_seen(&[(1, false, "GET /a")]);
    // The answer to the second attempt stands.
    let response = send(&builder(&tls).build(), server.get("/b")).await;
    assert_eq!(response.status().as_u16(), 425);
    let early: Vec<_> = server.seen().iter().map(|seen| seen.1).collect();
    assert_eq!(early, [false, true, false]);
}

#[tokio::test]
async fn failed_handshakes_are_tried_again_without_early_data() {
    let server = Server::start(Mode::Break).await;
    let tls = with_session(&server).await;
    send(&builder(&tls).build(), server.get("/a")).await;
    server.assert_seen(&[(1, false, "GET /first"), (3, false, "GET /a")]);
}

#[tokio::test]
async fn the_connect_timeout_covers_the_handshake() {
    let server = Server::start(Mode::Accept).await;
    let tls = with_session(&server).await;
    // The same address, now without an answer.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let proxied = tokio::spawn(async move { silent.accept().await });
    let client = builder(&tls)
        .connect_timeout(Some(Duration::from_millis(200)))
        .build();
    // Sessions are kept by server name, not by port.
    let uri = Uri::from_bytes(format!("https://127.0.0.1:{port}/").as_bytes()).unwrap();
    let head = RequestHead::from_uri(Method::GET, uri);
    let error = client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap_err();
    assert!(matches!(error.kind(), whitetext::ErrorKind::Timeout));
    drop(proxied);
}
