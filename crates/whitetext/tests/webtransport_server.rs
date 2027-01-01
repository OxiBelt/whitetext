//! WebTransport sessions between the high-level client and server.

#![cfg(all(feature = "h1", feature = "webtransport"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod tls_support;
mod webtransport_support;

use tls_support::Pki;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use webtransport_support::{accept, echo, exchange, within};
use whitetext::client::{Builder, Client};
use whitetext::h2::{self, Event, SendError, frame::ErrorCode};
use whitetext::origin::Origin;
use whitetext::server::{self, Server, Service};
use whitetext::webtransport::{Accept, AllowedOrigins, CloseReason, Config, Upgrade, WebTransport};
use whitetext::{
    Body, Error, ErrorKind, HeaderName, HeaderValue, Method, Protocol, Request, RequestHead,
    Response, ResponseHead, StatusCode, Uri,
};

fn client() -> Builder {
    Client::builder().tls(Pki::new().client_config(&[]))
}

fn server() -> server::Builder {
    Server::builder()
        .tls(Pki::new().server_config())
        .webtransport(Config::default())
}

async fn start(server: server::Builder, service: impl Service) -> u16 {
    let server = server.bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(server.serve(service));
    port
}

fn head(uri: &str) -> RequestHead {
    RequestHead::from_uri(Method::GET, Uri::from_bytes(uri.as_bytes()).unwrap())
}

/// Accepts every session, which goes to the receiver.
fn sessions() -> (impl Service, mpsc::Receiver<WebTransport>) {
    let (tx, rx) = mpsc::channel(4);
    let service = move |request: Request<Body>| {
        let tx = tx.clone();
        async move {
            let mut accept = match Accept::read(request, &AllowedOrigins::Same) {
                Ok(accept) => accept,
                Err(refusal) => return refusal,
            };
            accept.choose_protocol(&["one", "two"]);
            let (response, upgrade) = accept.accept();
            tokio::spawn(async move { tx.send(upgrade.await.unwrap()).await });
            response
        }
    };
    (service, rx)
}

#[tokio::test]
async fn both_ends_talk() {
    let (service, mut sessions) = sessions();
    let port = start(server(), service).await;
    // With the windows in the settings from the start, and without.
    for client in [
        client().webtransport(Config::default()).build(),
        client().build(),
    ] {
        let uri = format!("https://localhost:{port}/chat");
        let offer = ["zero", "two", "one"];
        let opened = within(client.webtransport_with(head(&uri), &offer)).await;
        let (session, response) = opened.unwrap();
        assert_eq!(response.status, StatusCode::OK);
        let other = within(sessions.recv()).await.unwrap();
        assert_eq!(session.protocol(), Some("two"));
        assert_eq!(other.protocol(), Some("two"));
        assert_eq!(session.id(), other.id());

        // Both ends export the same keying material.
        let (a, b) = tokio::join!(
            session.export_keying_material(b"label", b"context", 48),
            other.export_keying_material(b"label", b"context", 48),
        );
        assert_eq!(a.unwrap(), b.unwrap());

        for (from, to) in [(&session, &other), (&other, &session)] {
            let mut stream = within(from.open_uni()).await.unwrap();
            stream.write_all(b"hello").await.unwrap();
            stream.finish().unwrap();
            assert_eq!(within(accept(to)).await, b"hello");
            from.send_datagram(b"datagram").await.unwrap();
            assert_eq!(within(to.recv_datagram()).await.unwrap(), b"datagram");
        }

        let echo = tokio::spawn(echo(other.clone()));
        let data = vec![7; 3 << 20];
        assert!(within(exchange(&session, &data)).await == data);
        // Other requests go on while the session does.
        let get = client.get(&uri);
        let response = within(get).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        session.close(9, "done");
        let CloseReason::Remote { code, reason } = within(other.closed()).await else {
            panic!("not closed by the peer");
        };
        assert_eq!((code, &*reason), (9, "done"));
        within(echo).await.unwrap();
    }
}

#[tokio::test]
async fn a_client_that_goes_asks_to_end() {
    let (service, mut sessions) = sessions();
    let port = start(server(), service).await;
    let client = client().build();
    let uri = format!("https://localhost:{port}/");
    let session = within(client.webtransport(&uri)).await.unwrap();
    let other = within(sessions.recv()).await.unwrap();
    // The session outlives the client that opened it.
    drop(client);
    assert!(within(exchange_with(&session, &other)).await);
    drop(session);
    let end = CloseReason::Remote {
        code: 0,
        reason: String::new(),
    };
    assert_eq!(within(other.closed()).await, end);
}

async fn exchange_with(session: &WebTransport, other: &WebTransport) -> bool {
    let mut stream = session.open_uni().await.unwrap();
    stream.write_all(b"x").await.unwrap();
    stream.finish().unwrap();
    accept(other).await == b"x"
}

/// The status with which a server that allows `origins` answers a request
/// with `fields`.
async fn answer(origins: AllowedOrigins, fields: &[(HeaderName, &'static str)]) -> u16 {
    let service = move |request: Request<Body>| {
        let accept = Accept::read(request, &origins);
        async move {
            match accept {
                Ok(accept) => {
                    let (response, upgrade) = accept.accept();
                    tokio::spawn(async move { upgrade.await.unwrap().closed().await });
                    response
                }
                Err(refusal) => refusal,
            }
        }
    };
    let port = start(server(), service).await;
    let mut head = head(&format!("https://localhost:{port}/"));
    for (name, value) in fields {
        let value = value.replace("PORT", &port.to_string());
        let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
        head.headers.append(name.clone(), value);
    }
    match within(client().build().webtransport_with(head, &[])).await {
        Ok((_, head)) => head.status.as_u16(),
        Err(error) => match error.into_kind() {
            ErrorKind::TunnelRefused(head) => head.status.as_u16(),
            other => panic!("{other:?}"),
        },
    }
}

#[tokio::test]
async fn the_origin_is_checked() {
    let list = || AllowedOrigins::List(vec![Origin::parse(b"https://a.example").unwrap()]);
    let origin = |value| [(HeaderName::ORIGIN, value)];
    assert_eq!(answer(AllowedOrigins::Same, &[]).await, 200);
    for (origins, value, status) in [
        (AllowedOrigins::Same, "https://LOCALHOST:PORT", 200),
        (AllowedOrigins::Same, "http://localhost:PORT", 403),
        (AllowedOrigins::Same, "https://localhost", 403),
        (AllowedOrigins::Same, "null", 403),
        (list(), "https://a.example:443", 200),
        (list(), "https://b.example", 403),
        (list(), "https://a.example https://b.example", 403),
        (AllowedOrigins::Any, "https://b.example", 200),
        (AllowedOrigins::Any, "null", 200),
        (AllowedOrigins::Any, "not an origin", 400),
    ] {
        assert_eq!(answer(origins, &origin(value)).await, status, "{value}");
    }
}

/// A `SETTINGS` frame that enables extended `CONNECT` and WebTransport.
const SETTINGS: [u8; 21] = [
    0, 0, 12, 4, 0, 0, 0, 0, 0, // the frame's header
    0x00, 0x08, 0, 0, 0, 1, // SETTINGS_ENABLE_CONNECT_PROTOCOL
    0x2b, 0x67, 0, 0, 0, 1, // SETTINGS_WT_ENABLED
];

/// Sends `head` in cleartext to `port`, whether or not the server allows it,
/// and returns what comes back: a status, or the code of a reset.
async fn raw(port: u16, head: &RequestHead) -> Result<u16, ErrorCode> {
    let mut io = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut conn = h2::Connection::client(h2::Config::default());
    let mut sent = false;
    let mut buf = vec![0; 16 * 1024];
    loop {
        if conn.peer_settings_received() && !sent {
            conn.recv(&SETTINGS).unwrap();
            conn.send_request(head, false).unwrap();
            sent = true;
        }
        while let Some(event) = conn.poll_event() {
            match event {
                Event::Response { head, .. } => return Ok(head.status.as_u16()),
                Event::Reset { error_code, .. } => return Err(error_code),
                _ => {}
            }
        }
        while conn.wants_transmit() {
            let n = io.write(conn.pending_transmit()).await.unwrap();
            conn.consume_transmit(n);
        }
        io.flush().await.unwrap();
        let n = io.read(&mut buf).await.unwrap();
        assert!(n > 0, "connection closed");
        conn.recv(&buf[..n]).unwrap();
    }
}

async fn found(request: Request<Body>) -> Response<Body> {
    let status = match Accept::read(request, &AllowedOrigins::Any) {
        Ok(_) => StatusCode::OK,
        Err(refusal) => refusal.status(),
    };
    Response::new(ResponseHead::new(status), Body::empty())
}

/// A connection in cleartext has no keying material.
#[tokio::test]
async fn cleartext_carries_no_sessions() {
    let cleartext = || Server::builder().extended_connect(true);
    let mut http2 = h2::Config::default();
    http2.webtransport = Some(Config::default().windows);
    http2.enable_connect_protocol = true;
    let mut request = head("https://localhost/");
    request.method = Method::CONNECT;
    let protocol = |name: &str| Some(Protocol::from_bytes(name.as_bytes()).unwrap());
    for (server, session) in [
        (
            cleartext().webtransport(Config::default()),
            Err(ErrorCode::PROTOCOL_ERROR),
        ),
        // As the settings of HTTP/2 alone say it.
        (
            Server::builder().http2_config(http2),
            Err(ErrorCode::PROTOCOL_ERROR),
        ),
        // A server that does not know of WebTransport.
        (cleartext(), Ok(501)),
    ] {
        let port = start(server, found).await;
        for (name, expected) in [("webtransport", session), ("other", Ok(400))] {
            request.protocol = protocol(name);
            let answer = within(raw(port, &request)).await;
            assert_eq!(answer, expected, "{name}");
        }
    }
}

#[tokio::test]
async fn a_request_that_is_gone_fails_the_upgrade() {
    let (tx, mut upgrades) = mpsc::channel::<Upgrade>(1);
    let service = move |request: Request<Body>| {
        let tx = tx.clone();
        async move {
            let accept = Accept::read(request, &AllowedOrigins::Any).unwrap();
            let (_response, upgrade) = accept.accept();
            tx.send(upgrade).await.unwrap();
            std::future::pending::<Response<Body>>().await
        }
    };
    let port = start(server(), service).await;
    let client = client().build();
    let uri = format!("https://localhost:{port}/");
    let opening = tokio::spawn(async move { client.webtransport(&uri).await });
    let upgrade = within(upgrades.recv()).await.unwrap();
    opening.abort();
    let error: Error = within(upgrade.into_future()).await.unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::ConnectionClosed),
        "{error}"
    );
}

#[tokio::test]
async fn a_server_without_it_is_not_asked() {
    let server = Server::builder()
        .tls(Pki::new().server_config())
        .extended_connect(true);
    let port = start(server, found).await;
    let uri = format!("https://localhost:{port}/");
    let error = within(client().build().webtransport(&uri)).await;
    assert!(matches!(
        error.unwrap_err().kind(),
        ErrorKind::Http2Send(SendError::WebTransportDisabled)
    ));
}

#[tokio::test]
async fn no_session_after_a_response_that_refuses() {
    let (tx, mut upgrades) = mpsc::channel(1);
    // As if a layer around the service refused what it accepted.
    let service = move |request: Request<Body>| {
        let tx = tx.clone();
        async move {
            let accept = Accept::read(request, &AllowedOrigins::Same).unwrap();
            let (mut response, upgrade) = accept.accept();
            tokio::spawn(async move { tx.send(upgrade.await.is_ok()).await });
            response.head.status = StatusCode::FORBIDDEN;
            response
        }
    };
    let port = start(server(), service).await;
    let client = client().build();
    let uri = format!("https://localhost:{port}/");
    let error = within(client.webtransport(&uri)).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::TunnelRefused(_)));
    assert_eq!(within(upgrades.recv()).await, Some(false));
}
