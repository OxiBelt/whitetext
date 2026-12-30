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
    /// Closes the first connection when it gets its second request.
    HangUp,
}

const HTTP1: &str = "http/1.1";
#[cfg(feature = "h2")]
const H2: &str = "h2";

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
        Self::with_alpn(mode, &[HTTP1]).await
    }

    /// Selects one protocol for each connection, and the last one for the
    /// rest. All connections share the TLS sessions.
    async fn with_alpn(mode: Mode, alpn: &'static [&'static str]) -> Self {
        let mut config = Pki::new().server_config();
        config.max_early_data_size = MAX_EARLY_DATA;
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
                let protocol = alpn[(number - 1).min(alpn.len() - 1)];
                let mut config = config.clone();
                config.alpn_protocols = vec![protocol.as_bytes().to_vec()];
                let acceptor = TlsAcceptor::from(Arc::new(config)).early_data(true);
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
                    let Ok(stream) = accept.await else {
                        return;
                    };
                    #[cfg(feature = "h2")]
                    if protocol == H2 {
                        return serve_h2(stream, mode, number, &requests).await;
                    }
                    serve(stream, mode, number, &requests).await;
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
        let count = {
            let mut requests = requests.lock().unwrap();
            requests.push((number, is_early, line));
            requests.len()
        };
        if mode == Mode::HangUp && number == 1 && count == 2 {
            return;
        }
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

/// Like [`serve`], over HTTP/2, without content in requests. A request for
/// `/slow` gets no answer; that the client resets it is noted. One for
/// `/refused` is refused in early data. For `/origins` and `/misdirected`,
/// the connection is for another origin (RFC 8336).
#[cfg(feature = "h2")]
async fn serve_h2(
    mut stream: TlsStream<TcpStream>,
    mode: Mode,
    number: usize,
    requests: &Mutex<Vec<Seen>>,
) {
    use whitetext::h2::frame::ErrorCode;
    use whitetext::h2::{Config, Connection, Event};
    use whitetext::{ResponseHead, StatusCode};

    let mut conn = Connection::server(Config::default());
    let mut input = Vec::new();
    if let Some(mut early) = stream.early_data() {
        early.read_to_end(&mut input).await.unwrap();
    }
    let mut is_early = !input.is_empty();
    loop {
        conn.recv(&input).unwrap();
        while let Some(event) = conn.poll_event() {
            let (id, head) = match event {
                Event::Request {
                    stream_id, head, ..
                } => (stream_id, head),
                Event::Reset { .. } => {
                    requests
                        .lock()
                        .unwrap()
                        .push((number, is_early, "reset".into()));
                    continue;
                }
                _ => continue,
            };
            let path = head.path.unwrap();
            let path = path.as_str();
            let line = format!("{} {path}", head.method);
            requests.lock().unwrap().push((number, is_early, line));
            if path == "/slow" {
                continue;
            }
            if path == "/refused" && is_early {
                conn.reset_stream(id, ErrorCode::REFUSED_STREAM).unwrap();
                continue;
            }
            #[cfg(feature = "origin-frame")]
            if matches!(path, "/origins" | "/misdirected") {
                conn.send_origin(&["https://a.example"]).unwrap();
            }
            if path == "/hints" {
                let hints = ResponseHead::new(StatusCode::EARLY_HINTS);
                conn.send_response(id, &hints, false).unwrap();
            }
            let status = match mode {
                Mode::TooEarly if is_early => StatusCode::TOO_EARLY,
                Mode::AlwaysTooEarly => StatusCode::TOO_EARLY,
                _ if path == "/misdirected" => StatusCode::MISDIRECTED_REQUEST,
                _ => StatusCode::OK,
            };
            let no_content = head.method == Method::HEAD;
            let answer = ResponseHead::new(status);
            conn.send_response(id, &answer, no_content).unwrap();
            if !no_content {
                conn.send_data(id, b"ok", true).unwrap();
            }
        }
        while conn.wants_transmit() {
            let n = stream.write(conn.pending_transmit()).await.unwrap();
            conn.consume_transmit(n);
        }
        stream.flush().await.unwrap();
        is_early = false;
        input.clear();
        if stream.read_buf(&mut input).await.unwrap_or(0) == 0 {
            return;
        }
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

#[cfg(feature = "h2")]
fn negotiating(tls: &ClientConfig) -> Client {
    Client::builder().tls(tls.clone()).early_data(true).build()
}

/// Like [`with_session`], for a client that offers HTTP/2.
#[cfg(feature = "h2")]
async fn with_negotiated_session(server: &Server) -> ClientConfig {
    let tls = Pki::new().client_config(&[]);
    send(&negotiating(&tls), server.get("/first")).await;
    assert_eq!(server.seen(), [(1, false, "GET /first".to_owned())]);
    tls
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
    // Sessions are kept by server name, not by port.
    let uri = Uri::from_bytes(format!("https://127.0.0.1:{port}/").as_bytes()).unwrap();
    // The last one negotiates the protocol, if it can.
    let builders = [
        builder(&tls),
        Client::builder().tls(tls.clone()).early_data(true),
    ];
    for builder in builders {
        let client = builder
            .connect_timeout(Some(Duration::from_millis(200)))
            .build();
        let head = RequestHead::from_uri(Method::GET, uri.clone());
        let error = client
            .request(Request::new(head, Body::empty()))
            .await
            .unwrap_err();
        assert!(matches!(error.kind(), whitetext::ErrorKind::Timeout));
    }
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn http2_connections_open_with_early_data() {
    let server = Server::with_alpn(Mode::Accept, &[H2]).await;
    let tls = with_negotiated_session(&server).await;
    let client = negotiating(&tls);
    send(&client, server.get("/a")).await;
    send(&client, server.get("/b")).await;
    send(&client, server.request(Method::POST, "/c", Body::empty())).await;
    let head = server.request(Method::HEAD, "/d", Body::empty());
    let response = negotiating(&tls).request(head).await.unwrap();
    let info = whitetext::tls::TlsInfo::for_response(&response).unwrap();
    assert_eq!(info.protocol(), whitetext::tls::ApplicationProtocol::Http2);
    server.assert_seen(&[
        (1, false, "GET /first"),
        (2, true, "GET /a"),
        (2, false, "GET /b"),
        (2, false, "POST /c"),
        (3, true, "HEAD /d"),
    ]);
}

/// The same for a client that would take HTTP/2 from a server that has only
/// HTTP/1.1.
#[cfg(feature = "h2")]
#[tokio::test]
async fn negotiated_http1_connections_open_with_early_data() {
    let server = Server::start(Mode::Accept).await;
    let tls = with_negotiated_session(&server).await;
    let client = negotiating(&tls);
    send(&client, server.get("/a")).await;
    send(&client, server.request(Method::POST, "/b", "content")).await;
    server.assert_seen(&[
        (1, false, "GET /first"),
        (2, true, "GET /a"),
        (2, false, "POST /b"),
    ]);
}

/// Requests that start together share the connection that one of them opens
/// in early data.
#[cfg(feature = "h2")]
#[tokio::test]
async fn only_the_first_request_goes_out_early() {
    let server = Server::with_alpn(Mode::Accept, &[H2]).await;
    let tls = with_negotiated_session(&server).await;
    let client = negotiating(&tls);
    let mut requests = tokio::task::JoinSet::new();
    for i in 0..10 {
        let client = client.clone();
        let method = if i % 2 == 0 {
            Method::GET
        } else {
            Method::POST
        };
        let request = server.request(method, "/", Body::empty());
        requests.spawn(async move { send(&client, request).await });
    }
    while let Some(response) = requests.join_next().await {
        assert_eq!(response.unwrap().status().as_u16(), 200);
    }
    let seen = server.seen();
    assert_eq!(seen.len(), 11);
    assert!(seen[1..].iter().all(|seen| seen.0 == 2), "{seen:?}");
    let early: Vec<_> = seen.iter().filter(|seen| seen.1).collect();
    assert!(early.len() <= 1, "{early:?}");
    assert!(early.iter().all(|seen| seen.2 == "GET /"), "{early:?}");
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn http2_requests_are_sent_again() {
    for mode in [Mode::Decline, Mode::TooEarly, Mode::Break] {
        let server = Server::with_alpn(mode, &[H2]).await;
        let tls = with_negotiated_session(&server).await;
        let response = send(&negotiating(&tls), server.get("/a")).await;
        assert_eq!(response.status().as_u16(), 200);
        let first = (1, false, "GET /first");
        match mode {
            Mode::Decline => server.assert_seen(&[first, (2, false, "GET /a")]),
            Mode::Break => server.assert_seen(&[first, (3, false, "GET /a")]),
            // On the same connection, after its handshake.
            _ => {
                let seen = server.seen();
                let seen: Vec<_> = seen.iter().filter(|seen| seen.2 != "reset").collect();
                assert_eq!(
                    seen[1..],
                    [
                        &(2, true, "GET /a".to_owned()),
                        &(2, false, "GET /a".to_owned()),
                    ]
                );
            }
        }
    }
}

/// The server selects another protocol than the one that the request went
/// out with, so it reads none of it (RFC 8470 §4).
#[cfg(feature = "h2")]
#[tokio::test]
async fn the_protocol_may_change() {
    for alpn in [&[H2, HTTP1], &[HTTP1, H2]] {
        let server = Server::with_alpn(Mode::Accept, alpn).await;
        let tls = with_negotiated_session(&server).await;
        let client = negotiating(&tls);
        send(&client, server.get("/a")).await;
        send(&client, server.request(Method::DELETE, "/b", Body::empty())).await;
        server.assert_seen(&[
            (1, false, "GET /first"),
            (2, false, "GET /a"),
            (2, false, "DELETE /b"),
        ]);
    }
}

/// The session of an `h2` connection does not make a client that offers
/// only HTTP/1.1 speak HTTP/2.
#[cfg(feature = "h2")]
#[tokio::test]
async fn sessions_of_other_protocols_carry_no_early_data() {
    let server = Server::with_alpn(Mode::Accept, &[H2, HTTP1]).await;
    let tls = with_negotiated_session(&server).await;
    send(&builder(&tls).build(), server.get("/a")).await;
    server.assert_seen(&[(1, false, "GET /first"), (2, false, "GET /a")]);
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn abandoned_early_requests_are_reset() {
    let server = Server::with_alpn(Mode::Accept, &[H2]).await;
    let tls = with_negotiated_session(&server).await;
    let client = negotiating(&tls);
    let slow = client.request(server.get("/slow"));
    let limit = Duration::from_millis(300);
    assert!(tokio::time::timeout(limit, slow).await.is_err());
    // The connection stays for others.
    send(&client, server.get("/b")).await;
    let seen = server.seen();
    assert_eq!(seen.len(), 4, "{seen:?}");
    assert_eq!(seen[1], (2, true, "GET /slow".to_owned()));
    // In whatever order.
    assert!(seen.contains(&(2, false, "reset".to_owned())), "{seen:?}");
    assert!(seen.contains(&(2, false, "GET /b".to_owned())), "{seen:?}");
}

/// The one that opens a connection goes away while another waits for it.
#[cfg(feature = "h2")]
#[tokio::test]
async fn requests_outlive_the_one_that_opened_their_connection() {
    // Only HTTP/2 lets others use a connection with an open request.
    for (alpn, connection) in [([H2], 2), ([HTTP1], 3)] {
        let server = Server::with_alpn(Mode::Slow, Vec::leak(alpn.to_vec())).await;
        let tls = with_negotiated_session(&server).await;
        let client = negotiating(&tls);
        let (first, second) = (client.clone(), client);
        let first_request = server.get("/slow");
        let first = tokio::spawn(async move { first.request(first_request).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let request = server.request(Method::POST, "/b", Body::empty());
        let second = tokio::spawn(async move { send(&second, request).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert_eq!(second.await.unwrap().status().as_u16(), 200);
        let seen = server.seen();
        let b = (connection, false, "POST /b".to_owned());
        assert!(seen.contains(&b), "{seen:?}");
    }
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn refused_early_requests_are_sent_again() {
    let server = Server::with_alpn(Mode::Accept, &[H2]).await;
    let tls = with_negotiated_session(&server).await;
    send(&negotiating(&tls), server.get("/refused")).await;
    server.assert_seen(&[
        (1, false, "GET /first"),
        (2, true, "GET /refused"),
        (2, false, "GET /refused"),
    ]);
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn negotiated_early_requests_get_interim_responses() {
    for alpn in [&[H2], &[HTTP1]] {
        let server = Server::with_alpn(Mode::Accept, alpn).await;
        let tls = with_negotiated_session(&server).await;
        hints(&negotiating(&tls), &server).await;
        server.assert_seen(&[(1, false, "GET /first"), (2, true, "GET /hints")]);
    }
}

/// The port of an origin with an alternative service (RFC 7838) at `other`.
#[cfg(feature = "alt-svc")]
async fn advertising(other: u16) -> u16 {
    use whitetext::alt_svc::{AltSvc, Alternative};
    use whitetext::{ResponseHead, StatusCode};

    let service = Alternative::new(HTTP1, None, other).unwrap();
    let origin = whitetext::server::Server::builder()
        .tls(Pki::new().server_config())
        .alt_svc(Some(AltSvc::Alternatives(vec![service])))
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let port = origin.local_addr().unwrap().port();
    tokio::spawn(origin.serve(|_: Request<Body>| async {
        Response::new(ResponseHead::new(StatusCode::OK), Body::from("ok"))
    }));
    port
}

#[cfg(feature = "alt-svc")]
fn get(port: u16) -> Request<Body> {
    let uri = Uri::from_bytes(format!("https://127.0.0.1:{port}/").as_bytes());
    let head = RequestHead::from_uri(Method::GET, uri.unwrap());
    Request::new(head, Body::empty())
}

/// An alternative service may be another server than the one a TLS session
/// of the origin is from.
#[cfg(feature = "alt-svc")]
#[tokio::test]
async fn alternatives_get_no_early_data() {
    let other = Server::start(Mode::Accept).await;
    let origin = advertising(other.port).await;
    // Every request opens a connection.
    let client = builder(&Pki::new().client_config(&[]))
        .use_alternatives(true)
        .max_idle_per_host(0)
        .build();
    for _ in 0..3 {
        send(&client, get(origin)).await;
    }
    other.assert_seen(&[(1, false, "GET /"), (2, false, "GET /")]);
    // The session is one for early data.
    send(&client, other.get("/own")).await;
    assert_eq!(other.seen().last().unwrap(), &(3, true, "GET /own".into()));
}

/// A connection that opens with early data heeds the origins that the
/// server lists, like any other (RFC 8336 §2.3).
#[cfg(all(feature = "h2", feature = "origin-frame"))]
#[tokio::test]
async fn connections_with_early_data_have_an_origin_set() {
    use whitetext::client::Coalescing;

    let server = Server::with_alpn(Mode::Accept, &[H2]).await;
    let tls = with_negotiated_session(&server).await;
    let client = Client::builder()
        .tls(tls)
        .early_data(true)
        .coalescing(Coalescing::SameAddress)
        .build();
    let other = || {
        let uri = format!("https://localhost:{}/other", server.port);
        let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
        Request::new(RequestHead::from_uri(Method::GET, uri), Body::empty())
    };
    send(&client, server.get("/a")).await;
    send(&client, other()).await;
    // The set has the origin of the connection, but not the other one.
    send(&client, server.get("/origins")).await;
    send(&client, server.get("/b")).await;
    send(&client, other()).await;
    server.assert_seen(&[
        (1, false, "GET /first"),
        (2, true, "GET /a"),
        (2, false, "GET /other"),
        (2, false, "GET /origins"),
        (2, false, "GET /b"),
        (3, false, "GET /other"),
    ]);
}

/// Also when the answer comes to the request in early data, the connection
/// loses an origin with a 421.
#[cfg(all(feature = "h2", feature = "origin-frame"))]
#[tokio::test]
async fn misdirected_early_requests_end_the_use_of_a_connection() {
    use whitetext::client::Coalescing;

    let server = Server::with_alpn(Mode::Accept, &[H2]).await;
    let tls = with_negotiated_session(&server).await;
    let client = Client::builder()
        .tls(tls)
        .early_data(true)
        .coalescing(Coalescing::SameAddress)
        .build();
    let response = send(&client, server.get("/misdirected")).await;
    assert_eq!(response.status().as_u16(), 421);
    send(&client, server.get("/a")).await;
    server.assert_seen(&[
        (1, false, "GET /first"),
        (2, true, "GET /misdirected"),
        (3, true, "GET /a"),
    ]);
}

/// Nor when the request that goes to one needs another connection.
#[cfg(all(feature = "alt-svc", feature = "h2"))]
#[tokio::test]
async fn alternatives_get_no_early_data_on_another_connection() {
    let other = Server::start(Mode::HangUp).await;
    let origin = advertising(other.port).await;
    let client = Client::builder()
        .tls(Pki::new().client_config(&[]))
        .early_data(true)
        .use_alternatives(true)
        .build();
    let moved = async {
        // The origin answers until the alternative is connected.
        while other.seen().is_empty() {
            send(&client, get(origin)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), moved)
        .await
        .unwrap();
    send(&client, get(origin)).await;
    other.assert_seen(&[
        (1, false, "GET /"),
        (1, false, "GET /"),
        (2, false, "GET /"),
    ]);
}
