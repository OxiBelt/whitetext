//! WebSocket connections and tunnels over TLS: `wss`, CONNECT-UDP and
//! CONNECT-TCP between the high-level client and server and against
//! scripted TLS peers, over HTTP/1.1 and HTTP/2 (`h2`).

#![cfg(all(
    feature = "h1",
    feature = "tls",
    feature = "ws",
    feature = "connect-udp",
    feature = "connect-tcp"
))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod tls_support;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tls_support::Pki;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use whitetext::client::{Builder, Client};
use whitetext::connect_tcp::TcpTunnel;
#[cfg(feature = "extended-connect")]
use whitetext::server::serve_tls_connection;
use whitetext::server::{Server, Service, TcpProxy, UdpProxy};
#[cfg(feature = "extended-connect")]
use whitetext::tls::TlsError;
use whitetext::tls::browntls::tokio::{TlsAcceptor, server::TlsStream};
use whitetext::tls::browntls::{ClientConfig, RootCertStore};
use whitetext::tls::{ApplicationProtocol, TlsInfo};
use whitetext::websocket::{Accept, CloseCode, Event, Message, WebSocket};
use whitetext::{Body, ErrorKind, Method, Request, RequestHead, Response, ResponseHead};
use whitetext::{StatusCode, Uri};
use whitetext::{connect_tcp, connect_udp};

const LIMIT: Duration = Duration::from_secs(20);

fn builder() -> Builder {
    Client::builder().tls(Pki::new().client_config(&[]))
}

/// The clients to test with, and the protocol each uses.
fn clients() -> Vec<(Client, ApplicationProtocol)> {
    vec![
        (builder().build(), ApplicationProtocol::Http11),
        #[cfg(feature = "extended-connect")]
        (
            builder().https_extended_connect(true).build(),
            ApplicationProtocol::Http2,
        ),
    ]
}

/// Serves `service` over TLS, and returns the port.
async fn start(service: impl Service) -> u16 {
    let server = Server::builder().tls(Pki::new().server_config());
    #[cfg(feature = "extended-connect")]
    let server = server.extended_connect(true);
    let listener = server.bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(listener.serve(service));
    port
}

fn status(status: StatusCode) -> Response<Body> {
    Response::new(ResponseHead::new(status), Body::empty())
}

async fn not_found(_: Request<Body>) -> Response<Body> {
    status(StatusCode::NOT_FOUND)
}

/// Accepts WebSockets, tells the protocol of the connection, and echoes.
async fn echo(request: Request<Body>) -> Response<Body> {
    let tls = TlsInfo::for_request(&request).map(TlsInfo::protocol);
    let Ok(accept) = Accept::read(request) else {
        return status(StatusCode::BAD_REQUEST);
    };
    let (response, upgrade) = accept.accept(None).unwrap();
    tokio::spawn(async move {
        let mut socket = upgrade.await.unwrap();
        socket.send_text(format!("{tls:?}")).await.unwrap();
        while let Some(Ok(event)) = socket.recv().await {
            if let Event::Message(message) = event
                && socket.send(message).await.is_err()
            {
                return;
            }
        }
    });
    response
}

/// The next event of `socket`.
async fn receive(socket: &mut WebSocket) -> Event {
    let next = tokio::time::timeout(LIMIT, socket.recv()).await.unwrap();
    next.unwrap().unwrap()
}

/// A TLS server whose single connection runs `script`, and its port.
async fn scripted<F, R>(script: F) -> (u16, tokio::task::JoinHandle<R::Output>)
where
    F: FnOnce(TlsStream<TcpStream>) -> R + Send + 'static,
    R: Future<Output: Send> + Send + 'static,
{
    let mut config = Pki::new().server_config();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        script(acceptor.accept(tcp).await.unwrap()).await
    });
    (port, task)
}

/// Reads a request head.
async fn read_head(io: &mut TlsStream<TcpStream>) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(io.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap()
}

/// Switches protocols, with these fields.
async fn switch(io: &mut TlsStream<TcpStream>, fields: &str) {
    let head = "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n";
    let head = format!("{head}{fields}\r\n\r\n");
    io.write_all(head.as_bytes()).await.unwrap();
    io.flush().await.unwrap();
}

/// Accepts the CONNECT-TCP request on `io`.
async fn accept_tcp(io: &mut TlsStream<TcpStream>) {
    read_head(io).await;
    switch(io, "Upgrade: connect-tcp\r\nCapsule-Protocol: ?1").await;
}

/// Accepts the WebSocket handshake on `io`.
async fn accept_websocket(io: &mut TlsStream<TcpStream>) {
    let head = read_head(io).await;
    let key = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
        .unwrap();
    let accept = whitetext::ws::handshake::accept_key(key.1.trim().as_bytes());
    let fields = format!("Upgrade: websocket\r\nSec-WebSocket-Accept: {accept}");
    switch(io, &fields).await;
}

/// Reads `io` to its end.
async fn read_to_end(io: &mut TlsStream<TcpStream>) -> io::Result<Vec<u8>> {
    let mut all = Vec::new();
    io.read_to_end(&mut all).await.map(|_| all)
}

fn tcp_template(port: u16) -> connect_tcp::Template {
    let uri = format!("https://localhost:{port}/tcp/{{target_host}}/{{target_port}}/");
    connect_tcp::Template::parse(&uri).unwrap()
}

async fn open_tcp(client: &Client, port: u16, to: SocketAddr) -> TcpTunnel {
    let target = to.to_string().parse().unwrap();
    let template = tcp_template(port);
    let opened = client.connect_tcp(&template, &target);
    let opened = tokio::time::timeout(LIMIT, opened).await.unwrap();
    opened.unwrap()
}

/// A CONNECT-TCP proxy to loopback, a target behind it, and its address.
async fn tcp_proxy() -> (u16, TcpListener, SocketAddr) {
    // The template of the proxy is matched by path, not by port.
    let proxy = TcpProxy::new(tcp_template(1), not_found).allow(|addr| addr.ip().is_loopback());
    let port = start(proxy).await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = target.local_addr().unwrap();
    (port, target, addr)
}

#[tokio::test]
async fn wss_messages_both_ways() {
    let port = start(echo).await;
    for (client, protocol) in clients() {
        let uri = format!("wss://localhost:{port}/");
        let mut socket = client.websocket(&uri).await.unwrap();
        let seen = Message::Text(format!("{:?}", Some(protocol)));
        assert_eq!(receive(&mut socket).await, Event::Message(seen));
        for size in [0, 5, 300_000] {
            let message = Message::Binary(vec![b'x'; size]);
            socket.send(message.clone()).await.unwrap();
            assert_eq!(receive(&mut socket).await, Event::Message(message));
        }
        socket.close(Some((CloseCode::NORMAL, ""))).await.unwrap();
        let end = tokio::time::timeout(LIMIT, async {
            while let Some(event) = socket.recv().await {
                event.unwrap();
            }
        });
        end.await.unwrap();
    }
}

/// `https` URIs name the same resources.
#[tokio::test]
async fn https_uris_open_websockets() {
    let port = start(echo).await;
    let uri = format!("https://localhost:{port}/");
    let socket = builder().build().websocket(&uri).await;
    assert!(socket.is_ok());
}

/// The settings for cleartext HTTP/2 have no say over `wss`.
#[cfg(feature = "h2")]
#[tokio::test]
async fn prior_knowledge_is_for_cleartext_only() {
    let port = start(echo).await;
    let client = builder().http2_prior_knowledge(true).build();
    let uri = format!("wss://localhost:{port}/");
    let mut socket = client.websocket(&uri).await.unwrap();
    let seen = Message::Text("Some(Http11)".into());
    assert_eq!(receive(&mut socket).await, Event::Message(seen));
}

/// Nothing goes out before the server proved who it is, and never in
/// cleartext.
#[tokio::test]
async fn wss_checks_the_server() {
    let port = start(echo).await;
    let nothing_trusted = || {
        let config = ClientConfig::builder()
            .with_root_certificates(Arc::new(RootCertStore::empty()))
            .with_no_client_auth();
        Client::builder().tls(config)
    };
    let clients = [
        nothing_trusted().build(),
        #[cfg(feature = "extended-connect")]
        nothing_trusted().https_extended_connect(true).build(),
    ];
    for client in clients {
        let uri = format!("wss://localhost:{port}/");
        let error = client.websocket(&uri).await.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::Tls(_)), "{error}");
    }
    let without = Client::new();
    let error = without.websocket("wss://localhost:1/").await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::UnsupportedScheme));
    let target = "127.0.0.1:1".parse().unwrap();
    let error = without.connect_tcp(&tcp_template(1), &target).await;
    let error = error.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::UnsupportedScheme));
}

/// A server that never answers the handshake does not hold up others for
/// longer than the limit.
#[tokio::test]
async fn wss_handshakes_have_a_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = builder()
        .connect_timeout(Some(Duration::from_millis(200)))
        .build();
    let uri = format!("wss://127.0.0.1:{port}/");
    let both = async { tokio::join!(client.websocket(&uri), client.websocket(&uri)) };
    let (a, b) = tokio::time::timeout(LIMIT, both).await.unwrap();
    for result in [a, b] {
        assert!(matches!(result.unwrap_err().kind(), ErrorKind::Timeout));
    }
}

/// Handshakes to one address go one at a time (RFC 6455 §4.1), TLS
/// included.
#[tokio::test]
async fn wss_handshakes_take_turns() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let limit = Duration::from_millis(500);
    let client = builder().connect_timeout(Some(limit)).build();
    let uri = format!("wss://127.0.0.1:{port}/");
    let clients = async { tokio::join!(client.websocket(&uri), client.websocket(&uri)) };
    let started = Instant::now();
    let server = async {
        let (mut one, _) = listener.accept().await.unwrap();
        let two = listener.accept().await.unwrap();
        // The other does not even connect before the first gave up. Which
        // of the first's end and the other's connection shows up here first
        // says nothing, since both can be there at once.
        assert!(started.elapsed() >= limit, "two connections at once");
        let mut sink = tokio::io::sink();
        tokio::io::copy(&mut one, &mut sink).await.unwrap();
        two
    };
    let both = async { tokio::join!(clients, server) };
    let ((a, b), _two) = tokio::time::timeout(LIMIT, both).await.unwrap();
    assert!(a.is_err() && b.is_err());
}

/// A tunnel's connection has the limit too.
#[tokio::test]
async fn tunnel_handshakes_have_a_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = builder()
        .connect_timeout(Some(Duration::from_millis(200)))
        .build();
    let target = "192.0.2.1:1".parse().unwrap();
    let template = tcp_template(port);
    let opened = client.connect_tcp(&template, &target);
    let error = tokio::time::timeout(LIMIT, opened).await.unwrap();
    let error = error.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Timeout), "{error}");
}

/// A host that no certificate can name is not even connected to.
#[tokio::test]
async fn hosts_without_certificates_are_not_contacted() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let uri = Uri::from_bytes(format!("https://127.1:{port}/").as_bytes()).unwrap();
    let head = RequestHead::from_uri(Method::GET, uri);
    let client = builder().build();
    let opened = client.websocket_with(head.clone(), Default::default());
    let error = opened.await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::InvalidUri), "{error}");
    let opened = client.open_tunnel(head, "test", Default::default());
    let error = opened.await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::InvalidUri), "{error}");
    let accepted = tokio::time::timeout(Duration::from_millis(100), listener.accept());
    assert!(accepted.await.is_err());
}

/// The HTTP/1.1 connection that cannot carry an extended CONNECT serves
/// other requests, and does not keep later ones from HTTP/2.
#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn extended_connect_asks_the_server_again() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = |alpn: &[u8]| {
        let mut config = Pki::new().server_config();
        config.alpn_protocols = vec![alpn.to_vec()];
        TlsAcceptor::from(Arc::new(config))
    };
    let (old, new) = (acceptor(b"http/1.1"), acceptor(b"h2"));
    // One connection over HTTP/1.1, which stays open while the server
    // takes the next one over HTTP/2.
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut io = old.accept(tcp).await.unwrap();
        read_head(&mut io).await;
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        io.write_all(answer).await.unwrap();
        io.flush().await.unwrap();
        let (tcp, _) = listener.accept().await.unwrap();
        let next = new.accept(tcp).await.unwrap();
        let config = Server::builder().extended_connect(true).config();
        let _ = serve_tls_connection(next, &echo, &config).await;
        drop(io);
    });
    let client = builder().https_extended_connect(true).build();
    let uri = format!("wss://localhost:{port}/");
    let error = client.websocket(&uri).await.unwrap_err();
    let kind = error.kind();
    assert!(
        matches!(kind, ErrorKind::Tls(TlsError::UnsupportedProtocol)),
        "{error}"
    );
    let get = format!("https://localhost:{port}/");
    let response = client.get(&get).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.body.collect().await.unwrap(), b"");
    client.websocket(&uri).await.unwrap();
}

/// A redirect answers the handshake: it is not followed.
#[cfg(all(feature = "extended-connect", feature = "redirect"))]
#[tokio::test]
async fn extended_connect_follows_no_redirect() {
    let port = start(|_: Request<Body>| async {
        let mut response = status(StatusCode::SEE_OTHER);
        let to = whitetext::HeaderValue::from_static("https://localhost:1/");
        let name = whitetext::HeaderName::LOCATION;
        response.head.headers.append(name, to);
        response
    })
    .await;
    let client = builder()
        .https_extended_connect(true)
        .follow_redirects(5)
        .build();
    let target = "192.0.2.1:1".parse().unwrap();
    let error = client.connect_tcp(&tcp_template(port), &target).await;
    let error = error.unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::TunnelRefused(head)
            if head.status == StatusCode::SEE_OTHER),
        "{error}"
    );
}

/// An extended CONNECT does not fall back to HTTP/1.1.
#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn extended_connect_needs_http2() {
    let server = Server::builder()
        .http2(false)
        .tls(Pki::new().server_config());
    let listener = server.bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(listener.serve(echo));
    let uri = format!("wss://localhost:{port}/");
    let clients = [
        builder().https_extended_connect(true).build(),
        builder()
            .https_extended_connect(true)
            .https_http2(false)
            .build(),
    ];
    for client in clients {
        let error = client.websocket(&uri).await.unwrap_err();
        let kind = error.kind();
        assert!(
            matches!(kind, ErrorKind::Tls(TlsError::UnsupportedProtocol)),
            "{error}"
        );
    }
    // A server that does not enable it.
    let server = Server::builder().tls(Pki::new().server_config());
    let listener = server.bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(listener.serve(echo));
    let client = builder().https_extended_connect(true).build();
    let uri = format!("wss://localhost:{port}/");
    assert!(client.websocket(&uri).await.is_err());
}

#[tokio::test]
async fn udp_round_trips() {
    let template = |port: u16| {
        let uri = format!("https://localhost:{port}/udp/{{target_host}}/{{target_port}}/");
        connect_udp::Template::parse(&uri).unwrap()
    };
    let proxy = UdpProxy::new(template(1), not_found).allow(|addr| addr.ip().is_loopback());
    let port = start(proxy).await;
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = peer.local_addr().unwrap().to_string().parse().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0; 2048];
        while let Ok((n, from)) = peer.recv_from(&mut buf).await {
            peer.send_to(&buf[..n], from).await.unwrap();
        }
    });
    for (client, _) in clients() {
        let mut tunnel = client.connect_udp(&template(port), &target).await.unwrap();
        for payload in [&b"hello"[..], &[b'x'; 1200]] {
            tunnel.send(payload).await.unwrap();
            let back = tokio::time::timeout(LIMIT, tunnel.recv()).await.unwrap();
            assert_eq!(back.unwrap().unwrap(), payload);
        }
        tunnel.finish().await.unwrap();
    }
}

#[tokio::test]
async fn tcp_round_trips() {
    let (port, target, addr) = tcp_proxy().await;
    for (client, _) in clients() {
        let mut tunnel = open_tcp(&client, port, addr).await;
        let (mut tcp, _) = target.accept().await.unwrap();
        let echo = tokio::spawn(async move {
            let mut all = Vec::new();
            tcp.read_to_end(&mut all).await.unwrap();
            tcp.write_all(&all).await.unwrap();
        });
        let payload = vec![b'x'; 300_000];
        tunnel.send(&payload).await.unwrap();
        tunnel.finish().await.unwrap();
        let mut back = Vec::new();
        let read = async {
            while let Some(payload) = tunnel.recv().await {
                back.extend_from_slice(&payload.unwrap());
            }
            tunnel.closed().await.unwrap();
        };
        tokio::time::timeout(LIMIT, read).await.unwrap();
        assert_eq!(back.len(), payload.len());
        echo.await.unwrap();
    }
}

/// §3.5: a reset of the target reaches the client as an abrupt closure.
#[tokio::test]
async fn tcp_resets_reach_the_client() {
    let (port, target, addr) = tcp_proxy().await;
    for (client, _) in clients() {
        let mut tunnel = open_tcp(&client, port, addr).await;
        let (tcp, _) = target.accept().await.unwrap();
        tcp.set_zero_linger().unwrap();
        drop(tcp);
        let end = tokio::time::timeout(LIMIT, tunnel.recv()).await.unwrap();
        assert!(matches!(end, Some(Err(_))), "{end:?}");
    }
}

/// §3.5: an aborted tunnel resets the connection to the target.
#[tokio::test]
async fn aborts_reach_the_target() {
    let (port, target, addr) = tcp_proxy().await;
    for (client, _) in clients() {
        let tunnel = open_tcp(&client, port, addr).await;
        let (mut tcp, _) = target.accept().await.unwrap();
        tunnel.abort();
        let mut buf = [0; 16];
        let read = tcp.read(&mut buf);
        let error = tokio::time::timeout(LIMIT, read).await.unwrap();
        let kind = error.unwrap_err().kind();
        assert_eq!(kind, io::ErrorKind::ConnectionReset);
    }
}

/// §3.5: over TLS, an abrupt closure is one without a closure alert, and a
/// clean one has it.
#[tokio::test]
async fn only_clean_closures_send_the_alert() {
    let addr = "192.0.2.1:1".parse().unwrap();
    let client = builder().build();
    let script = |mut io| async move {
        accept_tcp(&mut io).await;
        read_to_end(&mut io).await
    };
    for abort in [true, false] {
        let (port, peer) = scripted(script).await;
        let tunnel = open_tcp(&client, port, addr).await;
        if abort {
            tunnel.abort();
        } else {
            drop(tunnel);
        }
        let end = tokio::time::timeout(LIMIT, peer).await.unwrap().unwrap();
        assert_eq!(end.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }
    // `FINAL_DATA` both ways.
    let (port, peer) = scripted(|mut io| async move {
        accept_tcp(&mut io).await;
        let mut capsule = Vec::new();
        connect_tcp::Encoder::new()
            .encode_final_data(b"", &mut capsule)
            .unwrap();
        io.write_all(&capsule).await.unwrap();
        io.flush().await.unwrap();
        let all = read_to_end(&mut io).await;
        all.map(|all| all == capsule)
    })
    .await;
    let mut tunnel = open_tcp(&client, port, addr).await;
    assert!(tunnel.recv().await.is_none());
    tunnel.finish().await.unwrap();
    let end = tokio::time::timeout(LIMIT, peer).await.unwrap().unwrap();
    assert!(end.unwrap());
}

/// A connection cut without the alert may have lost payload.
#[tokio::test]
async fn truncation_is_an_error() {
    let (port, _peer) = scripted(|mut io| async move { accept_tcp(&mut io).await }).await;
    let addr = "192.0.2.1:1".parse().unwrap();
    let mut tunnel = open_tcp(&builder().build(), port, addr).await;
    let end = tokio::time::timeout(LIMIT, tunnel.recv()).await.unwrap();
    assert!(matches!(end, Some(Err(_))), "{end:?}");
}

/// Other tunnels tell the end by the closure alert alone.
#[tokio::test]
async fn only_the_alert_ends_a_capsule_tunnel() {
    for alert in [true, false] {
        let (port, _peer) = scripted(move |mut io| async move {
            read_head(&mut io).await;
            switch(&mut io, "Upgrade: test\r\nCapsule-Protocol: ?1").await;
            if alert {
                io.shutdown().await.unwrap();
                let _ = read_to_end(&mut io).await;
            }
        })
        .await;
        let uri = format!("https://localhost:{port}/");
        let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
        let head = RequestHead::from_uri(Method::GET, uri);
        let client = builder().build();
        let opened = client.open_tunnel(head, "test", Default::default()).await;
        let (mut tunnel, _) = opened.unwrap();
        let end = tokio::time::timeout(LIMIT, tunnel.recv()).await.unwrap();
        assert_eq!(end.is_none(), alert, "{end:?}");
        assert!(matches!(end, None | Some(Err(_))), "{end:?}");
    }
}

/// A WebSocket that ends without the closing handshake says so, with or
/// without the alert.
#[tokio::test]
async fn websockets_need_the_closing_handshake() {
    for alert in [true, false] {
        let (port, _peer) = scripted(move |mut io| async move {
            accept_websocket(&mut io).await;
            if alert {
                io.shutdown().await.unwrap();
                let _ = read_to_end(&mut io).await;
            }
        })
        .await;
        let uri = format!("wss://localhost:{port}/");
        let mut socket = builder().build().websocket(&uri).await.unwrap();
        let end = tokio::time::timeout(LIMIT, socket.recv()).await.unwrap();
        let error = end.unwrap().unwrap_err();
        let kind = error.kind();
        assert!(matches!(kind, ErrorKind::ConnectionClosed), "{error}");
    }
}
