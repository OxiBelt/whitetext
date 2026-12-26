//! The high-level server over TLS where a connection ends badly or a peer
//! stalls, early data, and what services learn of the connection.

#![cfg(all(feature = "h1", feature = "tls"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod tls_support;

use std::sync::Arc;
use std::time::Duration;

use tls_support::Pki;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;
use whitetext::server::{Builder, Server, Service, serve_tls_connection};
use whitetext::tls::browntls::pki_types::ServerName;
use whitetext::tls::browntls::tokio::{TlsAcceptor, TlsConnector, client, server};
use whitetext::tls::{TlsError, TlsInfo};
use whitetext::{Body, ErrorKind, Request, Response, ResponseHead, StatusCode};

const HOUR: Duration = Duration::from_secs(3600);
const GET: &str = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

fn ok(body: impl Into<Body>) -> Response<Body> {
    Response::new(ResponseHead::new(StatusCode::OK), body.into())
}

fn localhost() -> ServerName<'static> {
    ServerName::try_from("localhost").unwrap()
}

/// A connection after its handshake, over a transport that holds
/// `capacity` bytes each way.
async fn pair(
    alpn: &str,
    capacity: usize,
) -> (
    client::TlsStream<DuplexStream>,
    server::TlsStream<DuplexStream>,
) {
    let pki = Pki::new();
    let mut config = pki.server_config();
    config.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    let (near, far) = tokio::io::duplex(capacity);
    let connector = TlsConnector::from(Arc::new(pki.client_config(&[alpn])));
    let client = tokio::spawn(connector.connect(localhost(), near));
    let server = TlsAcceptor::from(Arc::new(config))
        .accept(far)
        .await
        .unwrap();
    (client.await.unwrap().unwrap(), server)
}

async fn start(builder: Builder, service: impl Service) -> String {
    let builder = builder.tls(Pki::new().server_config());
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap().to_string();
    tokio::spawn(server.serve(service));
    addr
}

async fn connect(addr: &str) -> client::TlsStream<TcpStream> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let config = Arc::new(Pki::new().client_config(&[]));
    TlsConnector::from(config)
        .connect(localhost(), tcp)
        .await
        .unwrap()
}

/// Sends `request`; what the server answers, and how the stream ended.
async fn exchange(
    io: &mut client::TlsStream<TcpStream>,
    request: &str,
) -> (String, std::io::Result<usize>) {
    io.write_all(request.as_bytes()).await.unwrap();
    io.flush().await.unwrap();
    let mut answer = Vec::new();
    let end = io.read_to_end(&mut answer).await;
    (String::from_utf8(answer).unwrap(), end)
}

/// A response larger than the transport holds, to a peer that never reads.
#[cfg(feature = "h2")]
async fn stalls(alpn: &str, input: Vec<u8>, last: &[u8]) {
    let (mut client, server) = pair(alpn, 16 * 1024).await;
    let config = Server::builder()
        .keep_alive_timeout(Some(Duration::from_secs(1)))
        .config();
    let served = tokio::spawn(async move {
        let large = |_: Request<Body>| async { ok(vec![b'x'; 40 << 10]) };
        serve_tls_connection(server, &large, &config)
            .await
            .map(drop)
    });
    client.write_all(&input).await.unwrap();
    client.flush().await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    client.write_all(last).await.unwrap();
    client.flush().await.unwrap();
    let ended = tokio::time::timeout(HOUR, served).await;
    let _ = ended.expect("the connection never ends").unwrap();
}

#[cfg(feature = "h2")]
#[tokio::test(start_paused = true)]
async fn closing_h2_does_not_wait_for_a_stalled_peer() {
    use whitetext::h2::{Config, Connection};
    use whitetext::{Method, PathAndQuery, RequestHead, Scheme};

    let mut conn = Connection::client(Config::default());
    let mut head = RequestHead::new(Method::GET, PathAndQuery::from_bytes(b"/").unwrap());
    head.scheme = Some(Scheme::HTTPS);
    head.authority = Some(whitetext::Authority::from_bytes(b"localhost").unwrap());
    conn.send_request(&head, true).unwrap();
    let mut input = conn.pending_transmit().to_vec();
    // The acknowledgement of the server's settings.
    input.extend([0, 0, 0, 4, 1, 0, 0, 0, 0]);
    // DATA on stream 0 ends the connection with an error.
    stalls("h2", input, &[0, 0, 1, 0, 0, 0, 0, 0, 0, 7]).await;
}

/// A transport that takes nothing more once `full` is set.
struct Blocked {
    io: DuplexStream,
    full: Arc<std::sync::atomic::AtomicBool>,
}

mod blocked {
    use std::io::Result;
    use std::pin::Pin;
    use std::sync::atomic::Ordering;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::Blocked;

    impl AsyncRead for Blocked {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<Result<()>> {
            Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Blocked {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize>> {
            if self.full.load(Ordering::SeqCst) {
                return Poll::Pending;
            }
            Pin::new(&mut self.io).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }
}

/// An idle connection ends at its time limit even if the closure alert
/// cannot be written, with and without timers for heads.
#[tokio::test(start_paused = true)]
async fn closing_idle_connections_does_not_wait_for_a_stalled_peer() {
    for head_timeout in [Some(Duration::from_secs(30)), None] {
        let pki = Pki::new();
        let full = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (near, far) = tokio::io::duplex(1 << 16);
        let far = Blocked {
            io: far,
            full: Arc::clone(&full),
        };
        let connector = TlsConnector::from(Arc::new(pki.client_config(&[])));
        let client = tokio::spawn(connector.connect(localhost(), near));
        let acceptor = TlsAcceptor::from(Arc::new(pki.server_config()));
        let server = acceptor.accept(far).await.unwrap();
        let mut client = client.await.unwrap().unwrap();
        full.store(true, std::sync::atomic::Ordering::SeqCst);
        // The answer to it is queued in the server's TLS stream.
        client.refresh_traffic_keys().await.unwrap();
        let config = Server::builder()
            .keep_alive_timeout(Some(Duration::from_secs(1)))
            .header_read_timeout(head_timeout)
            .config();
        let service = |_: Request<Body>| async { ok("") };
        let served = serve_tls_connection(server, &service, &config);
        let ended = tokio::time::timeout(HOUR, served).await;
        assert!(ended.expect("the connection never ends").is_ok());
    }
}

/// While the request body waits for its reader the connection is not read
/// either, so only a flush moves what the TLS stream holds back.
#[tokio::test]
async fn output_is_flushed_while_input_waits() {
    let (client, server) = pair("http/1.1", 4096).await;
    let served = tokio::spawn(async move {
        let service = |request: Request<Body>| async move {
            let (mut tx, body) = Body::channel(4);
            tokio::spawn(async move {
                tx.send_data(vec![b'x'; 16 << 10]).await.unwrap();
                // Neither reads the request nor ends the response.
                std::future::pending::<()>().await;
                drop((request, tx));
            });
            ok(body)
        };
        let config = Server::builder().config();
        let _ = serve_tls_connection(server, &service, &config).await;
    });
    let (mut read, mut write) = tokio::io::split(client);
    let writer = tokio::spawn(async move {
        let head = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000000\r\n\r\n";
        let _ = write.write_all(head.as_bytes()).await;
        let _ = write.write_all(&vec![b'y'; 1_000_000]).await;
        let _ = write.flush().await;
    });
    // Lets the server fill the transport first.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let all = async {
        let (mut count, mut buf) = (0, [0; 1024]);
        while count < 16 << 10 {
            let n = read.read(&mut buf).await.unwrap();
            assert!(n > 0);
            count += buf[..n].iter().filter(|b| **b == b'x').count();
        }
    };
    let read = tokio::time::timeout(Duration::from_secs(10), all).await;
    read.expect("the response is stuck");
    writer.abort();
    served.abort();
}

/// Early data is off whatever the configuration says, and a stream that
/// accepted some is refused.
#[tokio::test]
async fn early_data() {
    let pki = Pki::new();
    let mut config = pki.server_config();
    config.max_early_data_size = 16 * 1024;
    let service = |_: Request<Body>| async { ok("answer") };
    let server = Server::builder()
        .tls(config.clone())
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));

    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let config = Arc::new(config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let own_addr = listener.local_addr().unwrap();
    // The second connection has early data, with its handshake complete;
    // the fourth with the handshake still going on.
    let own = tokio::spawn(async move {
        let mut results = Vec::new();
        for early in [false, false, true, true] {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = TlsAcceptor::from(Arc::clone(&config)).early_data(early);
            let stream = acceptor.accept(tcp).await.unwrap();
            let settings = Server::builder().config();
            let served = serve_tls_connection(stream, &service, &settings).await;
            results.push(served.map(drop));
        }
        results
    });

    for (addr, accepted) in [(addr, false), (own_addr, true), (own_addr, true)] {
        let mut client = pki.client_config(&["http/1.1"]);
        client.enable_early_data = true;
        let connector = TlsConnector::from(Arc::new(client)).early_data(true);
        for resumed in [false, true] {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut io = connector.connect(localhost(), tcp).await.unwrap();
            let _ = io.write_all(GET.as_bytes()).await;
            let _ = io.flush().await;
            let mut answer = Vec::new();
            let _ = io.read_to_end(&mut answer).await;
            assert_eq!(
                answer.ends_with(b"answer"),
                !(resumed && accepted),
                "resumed: {resumed}, accepted: {accepted}"
            );
        }
    }
    let results = own.await.unwrap();
    for (i, result) in results.iter().enumerate() {
        match result {
            Ok(()) => assert_eq!(i % 2, 0),
            Err(error) => assert!(
                i % 2 == 1 && matches!(error.kind(), ErrorKind::Tls(TlsError::HandshakeIncomplete)),
                "{i}: {error}"
            ),
        }
    }
}

/// A response that only the close delimits must not look complete when its
/// body failed (RFC 9112 §9.8).
#[tokio::test]
async fn truncated_responses_end_without_a_closure_alert() {
    let service = |request: Request<Body>| async move {
        let fails = request.head.path.is_some_and(|p| p.as_str() == "/fails");
        let (mut tx, body) = Body::channel(4);
        tx.send_data("part").await.unwrap();
        if fails {
            drop(tx);
        } else {
            tx.finish();
        }
        ok(body)
    };
    let addr = start(Server::builder(), service).await;
    for (path, complete) in [("/", true), ("/fails", false)] {
        let mut io = connect(&addr).await;
        let request = format!("GET {path} HTTP/1.0\r\n\r\n");
        let (answer, end) = exchange(&mut io, &request).await;
        assert!(answer.ends_with("\r\n\r\npart"), "{answer}");
        assert_eq!(end.is_ok(), complete, "{end:?}");
    }
}

/// A switched connection that nothing takes over still closes in order.
#[tokio::test]
async fn untaken_upgrades_close_in_order() {
    let service = |_: Request<Body>| async {
        let mut head = ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS);
        for (name, value) in [("connection", "upgrade"), ("upgrade", "echo")] {
            head.headers.append(
                whitetext::HeaderName::from_static(name),
                whitetext::HeaderValue::from_static(value),
            );
        }
        Response::new(head, Body::empty())
    };
    let addr = start(Server::builder(), service).await;
    let mut io = connect(&addr).await;
    let request = "GET / HTTP/1.1\r\nHost: localhost\r\n\
                   Connection: upgrade\r\nUpgrade: echo\r\n\r\n";
    let (answer, end) = exchange(&mut io, request).await;
    assert!(answer.starts_with("HTTP/1.1 101 ") && end.is_ok());
}

/// So does one whose `Upgrade` is gone.
#[cfg(feature = "ws")]
#[tokio::test]
async fn dropped_upgrades_close_in_order() {
    let service = |request: Request<Body>| async {
        let accept = whitetext::websocket::Accept::read(request).unwrap();
        accept.accept(None).unwrap().0
    };
    let addr = start(Server::builder(), service).await;
    let request = "GET / HTTP/1.1\r\nHost: localhost\r\n\
                   Connection: upgrade\r\nUpgrade: websocket\r\n\
                   Sec-WebSocket-Version: 13\r\n\
                   Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    let (answer, end) = exchange(&mut connect(&addr).await, request).await;
    assert!(answer.starts_with("HTTP/1.1 101 ") && end.is_ok());
}

/// Without time limits the server needs no timer, as the runtime of this
/// test has none.
#[test]
fn no_timers() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap();
    runtime.block_on(async {
        let config = Server::builder()
            .keep_alive_timeout(None)
            .header_read_timeout(None)
            .config();
        let service = |_: Request<Body>| async { ok("answer") };
        for (alpn, served) in [("http/1.1", true), ("other", false)] {
            let (mut client, server) = pair(alpn, 1 << 16).await;
            client.write_all(GET.as_bytes()).await.unwrap();
            client.flush().await.unwrap();
            let result = serve_tls_connection(server, &service, &config).await;
            assert_eq!(result.is_ok(), served);
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            assert_eq!(answer.ends_with(b"answer"), served);
        }
    });
}

/// Writing many pieces at once uses up the budget that Tokio gives a task,
/// which must not cost the closure alert. About fifty do, depending on the
/// scheduling, so several counts are tried several times.
#[tokio::test]
async fn many_pieces_end_with_a_closure_alert() {
    let service = |request: Request<Body>| async move {
        let path = request.head.path.unwrap();
        let count: usize = path.as_str()[1..].parse().unwrap();
        let (mut tx, body) = Body::channel(count);
        for _ in 0..count {
            tx.send_data("x").await.unwrap();
        }
        tx.finish();
        ok(body)
    };
    let addr = start(Server::builder().header_read_timeout(None), service).await;
    for count in (46..54).cycle().take(80) {
        let mut io = connect(&addr).await;
        let request = format!("GET /{count} HTTP/1.0\r\n\r\n");
        let (answer, end) = exchange(&mut io, &request).await;
        assert!(answer.ends_with(&"x".repeat(count)));
        assert!(end.is_ok(), "{count}: {end:?}");
    }
}

/// Clients that close without a closure alert are still answered, unless
/// their request is cut short.
#[tokio::test]
async fn incomplete_client_closes() {
    let slow = |request: Request<Body>| async {
        let body = request.body.collect().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        ok(if body.is_ok() { "whole" } else { "cut" })
    };
    let addr = start(Server::builder(), slow).await;
    let post = "POST / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
                Content-Length: 5\r\n\r\n";
    for (request, whole) in [
        (GET.to_owned(), true),
        (format!("{post}hello"), true),
        (format!("{post}hel"), false),
    ] {
        let mut io = connect(&addr).await;
        io.write_all(request.as_bytes()).await.unwrap();
        io.flush().await.unwrap();
        io.get_mut().0.shutdown().await.unwrap();
        let mut answer = Vec::new();
        let _ = io.read_to_end(&mut answer).await;
        assert_eq!(answer.ends_with(b"whole"), whole, "{request}");
    }
}

#[tokio::test]
async fn hosts_of_the_connection() {
    let service = |request: Request<Body>| async move {
        let tls = TlsInfo::for_request(&request).unwrap();
        let authority = request.head.authority.as_ref().unwrap();
        ok(format!("{}", tls.is_for(authority)))
    };
    let addr = start(Server::builder(), service).await;
    for (host, expected) in [
        ("localhost", "true"),
        ("LocalHost.:8443", "true"),
        ("other.example", "false"),
        ("127.0.0.1", "false"),
    ] {
        let mut io = connect(&addr).await;
        let request = GET.replace("localhost", host);
        let (answer, _) = exchange(&mut io, &request).await;
        assert!(answer.ends_with(&format!("\r\n\r\n{expected}")), "{answer}");
    }
}

/// Wrappers that replace the body keep what it says of the connection.
#[cfg(all(feature = "resumable-upload", feature = "unencoded-digest"))]
#[tokio::test]
async fn wrappers_keep_the_connection() {
    use whitetext::integrity::Integrity;
    use whitetext::security::crypto::rustcrypto::provider;
    use whitetext::server::ResumableUploads;

    let service = |request: Request<Body>| async move {
        let before = TlsInfo::for_request(&request).is_some();
        let request = Integrity::new(provider()).verify_request(request);
        let after = TlsInfo::for_request(&request).is_some();
        ok(format!("{before} {after}"))
    };
    let addr = start(Server::builder(), ResumableUploads::new(service, "/u/")).await;
    for fields in [
        "",
        "Upload-Complete: ?1\r\nUpload-Draft-Interop-Version: 11\r\n",
    ] {
        let request = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
             Content-Length: 2\r\n{fields}\r\nhi"
        );
        let (answer, _) = exchange(&mut connect(&addr).await, &request).await;
        assert!(answer.ends_with("\r\n\r\ntrue true"), "{answer}");
    }
}
