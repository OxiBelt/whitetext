//! The high-level client over TLS: HTTP/1.1 and HTTP/2 (`h2`), against the
//! server and against scripted TLS peers over loopback.

#![cfg(all(feature = "h1", feature = "tls"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod tls_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tls_support::Pki;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use whitetext::client::{Builder, Client};
use whitetext::server::{Server, serve_tls_connection};
use whitetext::tls::browntls::tokio::{TlsAcceptor, server::TlsStream};
use whitetext::tls::browntls::{self, ServerConfig};
use whitetext::tls::{ApplicationProtocol, TlsError, TlsInfo};
use whitetext::{Body, ErrorKind, Method, Request, RequestHead, Response, ResponseHead};
use whitetext::{StatusCode, Uri};

const LIMIT: Duration = Duration::from_secs(20);

/// Answers with the content of the request, and what the server knows of
/// it in a field.
async fn echo(request: Request<Body>) -> Response<Body> {
    let tls = TlsInfo::for_request(&request).unwrap();
    let text = format!(
        "{:?};{};{:?};{}",
        tls.protocol(),
        request.head.scheme.as_ref().unwrap(),
        tls.server_name(),
        tls.peer_certificates().len(),
    );
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers.append(
        whitetext::HeaderName::from_static("x-seen"),
        whitetext::HeaderValue::from_bytes(text.as_bytes()).unwrap(),
    );
    Response::new(head, request.body)
}

/// A server that offers `alpn`, and how many connections it accepted.
async fn start(config: ServerConfig, alpn: &[&str]) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (port, serve_on(listener, config, alpn))
}

fn serve_on(listener: TcpListener, mut config: ServerConfig, alpn: &[&str]) -> Arc<AtomicUsize> {
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let stream = match acceptor.accept(tcp).into_fallible().await {
                    Ok(stream) => stream,
                    Err((_, mut tcp)) => {
                        // Closing with unread input resets the connection,
                        // and Windows then drops the alert that the client
                        // has not read yet.
                        let _ = tcp.shutdown().await;
                        let _ = tcp.read_to_end(&mut Vec::new()).await;
                        return;
                    }
                };
                let config = Server::builder().config();
                let _ = serve_tls_connection(stream, &echo, &config).await;
            });
        }
    });
    accepted
}

/// A TLS server that hands each connection to `script`.
async fn scripted<F, R>(alpn: &str, script: F) -> u16
where
    F: Fn(TlsStream<TcpStream>) -> R + Send + 'static,
    R: Future<Output = ()> + Send + 'static,
{
    let mut config = Pki::new().server_config();
    config.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            if let Ok(stream) = acceptor.accept(tcp).await {
                tokio::spawn(script(stream));
            }
        }
    });
    port
}

/// Reads a request head.
async fn read_head(io: &mut TlsStream<TcpStream>) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(io.read_u8().await.unwrap());
    }
}

fn builder() -> Builder {
    Client::builder().tls(Pki::new().client_config(&[]))
}

fn post(port: u16, body: impl Into<Body>) -> Request<Body> {
    let uri = format!("https://localhost:{port}/");
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(Method::POST, uri), body.into())
}

/// Like [`post`], for tests with short time limits: a client on Windows
/// may try `::1` first for `localhost`, and takes two seconds to learn that
/// nothing listens there.
fn post_to_address(port: u16, body: impl Into<Body>) -> Request<Body> {
    let uri = format!("https://127.0.0.1:{port}/");
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(Method::POST, uri), body.into())
}

fn seen(response: &Response<Body>) -> &str {
    let value = response.headers().get("x-seen").unwrap();
    std::str::from_utf8(value.as_bytes()).unwrap()
}

fn protocol(response: &Response<Body>) -> ApplicationProtocol {
    TlsInfo::for_response(response).unwrap().protocol()
}

/// Requests that start together, whose protocol nobody knows yet.
async fn at_once(client: &Client, port: u16, count: usize) -> Vec<ApplicationProtocol> {
    let requests: Vec<_> = (0..count)
        .map(|i| {
            let client = client.clone();
            tokio::spawn(async move {
                let response = client.request(post(port, format!("{i}"))).await.unwrap();
                let protocol = protocol(&response);
                assert_eq!(
                    response.body.collect().await.unwrap(),
                    format!("{i}").as_bytes()
                );
                protocol
            })
        })
        .collect();
    let mut protocols = Vec::new();
    for request in requests {
        protocols.push(request.await.unwrap());
    }
    protocols
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn alpn_selects_h2() {
    let (port, accepted) = start(Pki::new().server_config(), &["h2", "http/1.1"]).await;
    let client = builder().build();
    let protocols = at_once(&client, port, 20).await;
    assert_eq!(protocols, [ApplicationProtocol::Http2; 20]);
    let response = client.request(post(port, "x")).await.unwrap();
    assert_eq!(seen(&response), "Http2;https;Some(\"localhost\");0");
    let tls = TlsInfo::for_response(&response).unwrap();
    assert_eq!(tls.server_name(), Some("localhost"));
    assert_eq!(tls.peer_certificates().len(), 1);
    // One connection carried them all (RFC 9113 §9.1).
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    // Without HTTP/2 on offer, the same server speaks HTTP/1.1.
    let client = builder().https_http2(false).build();
    let response = client.request(post(port, "x")).await.unwrap();
    assert_eq!(protocol(&response), ApplicationProtocol::Http11);
}

#[tokio::test]
async fn http1_servers() {
    // The second server selects no protocol.
    for alpn in [&["http/1.1"][..], &[]] {
        let (port, accepted) = start(Pki::new().server_config(), alpn).await;
        let client = builder().build();
        let protocols = at_once(&client, port, 5).await;
        assert_eq!(protocols, [ApplicationProtocol::Http11; 5]);
        let opened = accepted.load(Ordering::SeqCst);
        assert!((1..=5).contains(&opened), "{opened}");
        // Idle connections are used again.
        for _ in 0..3 {
            let response = client.request(post(port, "x")).await.unwrap();
            assert_eq!(seen(&response), "Http11;https;Some(\"localhost\");0");
            response.body.collect().await.unwrap();
            // The connection goes back to the pool after the body ended.
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(accepted.load(Ordering::SeqCst), opened);
    }
}

/// More than any buffer holds, in both directions at the same time.
#[tokio::test]
async fn large_bodies() {
    for alpn in ["h2", "http/1.1"] {
        if alpn == "h2" && cfg!(not(feature = "h2")) {
            continue;
        }
        let (port, _) = start(Pki::new().server_config(), &[alpn]).await;
        let (mut tx, body) = Body::channel(1);
        let send = tokio::spawn(async move {
            for i in 0..200u8 {
                tx.send_data(vec![i; 20_000]).await.unwrap();
            }
            tx.finish();
        });
        let client = builder().build();
        let response = client.request(post(port, body)).await.unwrap();
        let data = tokio::time::timeout(LIMIT, response.body.collect());
        let data = data.await.unwrap().unwrap();
        assert_eq!(data.len(), 4_000_000);
        assert!(data.chunks(20_000).zip(0..).all(|(c, i)| c == [i; 20_000]));
        send.await.unwrap();
    }
}

#[tokio::test]
async fn only_valid_certificates_are_accepted() {
    use browntls::{CertificateError, Error as Library};
    let pki = Pki::new();
    let (port, _) = start(pki.server_config(), &["http/1.1"]).await;
    // Its certificate is for another host.
    let other = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![pki.client.der.clone()], pki.client.private_key())
        .unwrap();
    let (other, _) = start(other, &["http/1.1"]).await;
    let failure = |client: Client, uri: String| async move {
        let error = client.get(&uri).await.unwrap_err();
        match error.kind() {
            ErrorKind::Tls(TlsError::Library(Library::InvalidCertificate(error))) => error.clone(),
            _ => panic!("{error}"),
        }
    };
    for http2 in [true, false] {
        #[cfg(feature = "h2")]
        let build = |builder: Builder| builder.https_http2(http2).build();
        #[cfg(not(feature = "h2"))]
        let build = |builder: Builder| {
            let _ = http2;
            builder.build()
        };
        // The certificate has the address, which is not sent as a name.
        let client = build(builder());
        let response = client.get(&format!("https://127.0.0.1:{port}/")).await;
        assert!(seen(&response.unwrap()).ends_with(";None;0"));
        let error = failure(client, format!("https://localhost:{other}/")).await;
        assert!(
            matches!(
                error,
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
            ),
            "{error:?}"
        );
        // No authority is trusted unless the configuration says so.
        let roots = browntls::RootCertStore::empty();
        let config = browntls::ClientConfig::builder()
            .with_root_certificates(Arc::new(roots))
            .with_no_client_auth();
        let client = build(Client::builder().tls(config));
        let error = failure(client, format!("https://localhost:{port}/")).await;
        assert_eq!(error, CertificateError::UnknownIssuer);
    }
}

#[tokio::test]
async fn client_certificates() {
    let pki = Pki::new();
    let (port, _) = start(pki.mutual_server_config(), &["h2", "http/1.1"]).await;
    let client = Client::builder().tls(pki.mutual_client_config(&[])).build();
    let response = client.request(post(port, "")).await.unwrap();
    assert!(seen(&response).ends_with(";1"));
    // In TLS 1.3 the client learns only after its handshake that the
    // server wanted a certificate.
    let error = builder().build().request(post(port, "")).await;
    let error = error.unwrap_err();
    assert!(
        matches!(
            error.kind(),
            ErrorKind::Tls(TlsError::Library(browntls::Error::AlertReceived(_)))
        ),
        "{error}"
    );
}

#[tokio::test]
async fn unsupported_targets() {
    // Without a TLS configuration there is no `https`.
    let error = Client::new().get("https://localhost/").await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::UnsupportedScheme));
    // Hosts that no certificate can name fail before connecting.
    for host in ["127.1", "a%20b", "a..b"] {
        let error = builder().build().get(&format!("https://{host}/")).await;
        let error = error.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::InvalidUri), "{host}");
    }
}

/// A failed attempt fails every request that waited for it, and the next
/// one starts anew.
#[tokio::test]
async fn failed_attempts_are_shared() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = builder()
        .connect_timeout(Some(Duration::from_millis(300)))
        .build();
    // The connection opens, but nobody answers the handshake.
    let (first, second) = tokio::join!(
        client.request(post_to_address(port, "")),
        client.request(post_to_address(port, ""))
    );
    for result in [first, second] {
        assert!(matches!(result.unwrap_err().kind(), ErrorKind::Timeout));
    }
    // The server recovers, and so does the client.
    let config = Pki::new().server_config();
    let served = serve_on(listener, config, &["h2", "http/1.1"]);
    let response = client.request(post_to_address(port, "x")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(served.load(Ordering::SeqCst) >= 1);
}

/// Requests that give up before the handshake is done leave it to later
/// ones, over either protocol.
#[cfg(feature = "h2")]
#[tokio::test]
async fn attempts_serve_later_requests() {
    for alpn in ["h2", "http/1.1"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = builder().build();
        let request = client.request(post_to_address(port, ""));
        let wait = Duration::from_millis(50);
        assert!(tokio::time::timeout(wait, request).await.is_err());
        let accepted = serve_on(listener, Pki::new().server_config(), &[alpn]);
        // The handshake ends with nobody waiting.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let response = client.request(post_to_address(port, "x")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }
}

/// Without a time limit of the client's, an attempt that hangs ends with
/// the last request that waited for it.
#[tokio::test]
async fn abandoned_attempts_end() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = builder().connect_timeout(None).build();
    let waiting = || {
        let request = client.request(post_to_address(port, ""));
        tokio::time::timeout(Duration::from_millis(100), request)
    };
    let (first, second) = tokio::join!(waiting(), waiting());
    assert!(first.is_err() && second.is_err());
    // It closed its connection.
    let accepted = tokio::time::timeout(LIMIT, listener.accept()).await;
    let (mut tcp, _) = accepted.unwrap().unwrap();
    let closed = tokio::time::timeout(LIMIT, tcp.read_to_end(&mut Vec::new())).await;
    closed.unwrap().unwrap();
    serve_on(listener, Pki::new().server_config(), &["h2", "http/1.1"]);
    let response = client.request(post_to_address(port, "x"));
    let response = tokio::time::timeout(LIMIT, response).await.unwrap();
    assert_eq!(response.unwrap().status(), StatusCode::OK);
}

/// A client may be used from more than one runtime: the attempt that
/// another one started may stop with it. Only attempts that may lead to
/// HTTP/2 are shared.
#[cfg(feature = "h2")]
#[test]
fn attempts_of_other_runtimes() {
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let (server, first, second) = (runtime(), runtime(), runtime());
    let (port, listener) = server.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        (listener.local_addr().unwrap().port(), listener)
    });
    let client = builder()
        .connect_timeout(Some(Duration::from_millis(500)))
        .build();
    // Polled once, which starts the attempt, and then left alone.
    let mut parked = Box::pin(client.request(post_to_address(port, "")));
    first.block_on(async {
        let wait = Duration::from_millis(50);
        assert!(tokio::time::timeout(wait, &mut parked).await.is_err());
    });
    let config = Pki::new().server_config();
    server.block_on(async { serve_on(listener, config, &["h2", "http/1.1"]) });
    std::thread::spawn(move || server.block_on(std::future::pending::<()>()));
    let error = second.block_on(client.request(post_to_address(port, "")));
    assert!(matches!(error.unwrap_err().kind(), ErrorKind::Timeout));
    let response = second.block_on(client.request(post_to_address(port, "x")));
    assert_eq!(response.unwrap().status(), StatusCode::OK);

    // Dropped with its runtime, it is replaced while a request waits.
    let client = builder().build();
    let mut parked = Box::pin(client.request(post_to_address(port, "")));
    first.block_on(async {
        std::future::poll_fn(|cx| {
            let _ = parked.as_mut().poll(cx);
            std::task::Poll::Ready(())
        })
        .await;
    });
    let request = client.request(post_to_address(port, "x"));
    let dropping = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        drop(first);
    });
    let response = second.block_on(async { tokio::time::timeout(LIMIT, request).await });
    assert_eq!(response.unwrap().unwrap().status(), StatusCode::OK);
    dropping.join().unwrap();
}

/// The request that started an attempt may go away without ending it for
/// the others.
#[tokio::test]
async fn attempts_outlive_the_request_that_started_them() {
    let (port, accepted) = start(Pki::new().server_config(), &["h2", "http/1.1"]).await;
    let client = builder().build();
    let first = client.request(post(port, "first"));
    let (_, response) = tokio::join!(
        tokio::time::timeout(Duration::from_millis(1), first),
        client.request(post(port, "second"))
    );
    let body = response.unwrap().body.collect().await;
    assert_eq!(body.unwrap(), b"second");
    if cfg!(feature = "h2") {
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }
}

/// The client closes its connections with a closure alert (RFC 9112
/// §9.8), whether idle or in the middle of a response.
#[tokio::test]
async fn dropped_connections_close_in_order() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    let port = scripted("http/1.1", move |mut io| {
        let tx = tx.clone();
        async move {
            read_head(&mut io).await;
            let part = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd";
            io.write_all(part).await.unwrap();
            io.flush().await.unwrap();
            // `UnexpectedEof` without the alert.
            let end = io.read(&mut [0; 16]).await;
            tx.send(end).await.unwrap();
        }
    })
    .await;
    for read in [true, false] {
        let client = builder().build();
        let uri = format!("https://localhost:{port}/");
        let response = client.get(&uri).await.unwrap();
        if read {
            assert_eq!(response.body.collect().await.unwrap(), b"abcd");
            tokio::time::sleep(Duration::from_millis(20)).await;
        } else {
            drop(response);
        }
        drop(client);
        let end = tokio::time::timeout(LIMIT, rx.recv()).await.unwrap();
        assert_eq!(end.unwrap().unwrap(), 0);
    }
}

/// A response that the close delimits is complete only with a closure
/// alert (RFC 9112 §9.8).
#[tokio::test]
async fn truncated_responses() {
    for alert in [true, false] {
        let port = scripted("http/1.1", move |mut io| async move {
            read_head(&mut io).await;
            io.write_all(b"HTTP/1.1 200 OK\r\n\r\npart").await.unwrap();
            io.flush().await.unwrap();
            if alert {
                io.shutdown().await.unwrap();
            } else {
                io.get_mut().0.shutdown().await.unwrap();
            }
            let _ = io.read(&mut [0; 16]).await;
        })
        .await;
        let response = builder().build().request(post(port, "")).await.unwrap();
        assert_eq!(response.body.collect().await.is_ok(), alert);
    }
}

/// An idle connection that the server closed is replaced, once and by a
/// new one, for a request that may be sent twice.
#[tokio::test]
async fn stale_connections_are_replaced() {
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&requests);
    let port = scripted("http/1.1", move |mut io| {
        let counter = Arc::clone(&counter);
        async move {
            read_head(&mut io).await;
            counter.fetch_add(1, Ordering::SeqCst);
            // Lets requests that start together use connections of their
            // own.
            tokio::time::sleep(Duration::from_millis(50)).await;
            let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            io.write_all(answer).await.unwrap();
            io.flush().await.unwrap();
            // Closes only after the next request came.
            read_head(&mut io).await;
            counter.fetch_add(1, Ordering::SeqCst);
            io.shutdown().await.unwrap();
        }
    })
    .await;
    let client = builder().build();
    let uri = format!("https://localhost:{port}/");
    let get = || async {
        let response = client.get(&uri).await.unwrap();
        assert_eq!(response.body.collect().await.unwrap(), b"ok");
    };
    tokio::join!(get(), get());
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(requests.load(Ordering::SeqCst), 2);
    // Two idle connections: one fails, and a new one gets the request.
    get().await;
    assert_eq!(requests.load(Ordering::SeqCst), 4);
    // `POST` is not sent again: the server may have acted on it.
    client.request(post(port, "")).await.unwrap_err();
    assert_eq!(requests.load(Ordering::SeqCst), 5);
}

/// Only the high-level requests use TLS so far; nothing else may send an
/// `https` target in cleartext.
#[cfg(all(feature = "ws", feature = "capsule"))]
#[tokio::test]
async fn tunnels_refuse_https() {
    let client = builder().build();
    for uri in ["https://localhost:1/", "wss://localhost:1/"] {
        let error = client.websocket(uri).await.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::UnsupportedScheme));
    }
    let head = post(1, "").head;
    let config = whitetext::capsule::Config::default();
    let error = client.open_tunnel(head, "connect-udp", config).await;
    assert!(matches!(
        error.unwrap_err().kind(),
        ErrorKind::UnsupportedScheme
    ));
}

/// A server that answers and closes while the request is still being sent
/// is heard. Other systems drop what arrived before a reset.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn early_responses_survive_a_closed_connection() {
    let port = scripted("http/1.1", |mut io| async move {
        read_head(&mut io).await;
        let answer = b"HTTP/1.1 413 Content Too Large\r\nConnection: close\r\n\
                       Content-Length: 0\r\n\r\n";
        io.write_all(answer).await.unwrap();
        io.shutdown().await.unwrap();
    })
    .await;
    let client = builder().build();
    for size in [300_000, 8 << 20] {
        for _ in 0..30 {
            let response = client.request(post(port, vec![b'x'; size])).await;
            assert_eq!(response.unwrap().status().as_u16(), 413);
        }
    }
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn unsupported_protocols() {
    // A server that takes no protocol of the client's fails the handshake.
    let port = scripted("h2", |_| async {}).await;
    let client = builder().https_http2(false).build();
    let error = client.request(post(port, "")).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Tls(_)), "{error}");
}

#[cfg(all(feature = "h2", feature = "tls12"))]
#[tokio::test]
async fn inadequate_security() {
    use browntls::crypto::native;
    use browntls::{ClientConfig, version};
    use whitetext::h2::tls::is_prohibited;

    let pki = Pki::new();
    for prohibited in [false, true] {
        let mut provider = native::default_provider();
        provider.cipher_suites = native::ALL_CIPHER_SUITES
            .iter()
            .copied()
            .filter(|s| is_prohibited(s.suite().into()) == prohibited)
            .collect();
        provider.kx_groups = native::COMPAT_KX_GROUPS.to_vec();
        let provider = Arc::new(provider);
        let time = pki.server_config().time_provider;
        let mut server =
            ServerConfig::builder_with_details(Arc::clone(&provider), Arc::clone(&time))
                .with_protocol_versions(&[&version::TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![pki.server.der.clone()], pki.server.private_key())
                .unwrap();
        server.allow_mac_then_encrypt = true;
        let mut client = ClientConfig::builder_with_details(provider, time)
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_root_certificates(pki.roots())
            .with_no_client_auth();
        client.allow_mac_then_encrypt = true;
        let (port, _) = start(server, &["h2"]).await;
        let client = Client::builder().tls(client).build();
        let result = client.request(post(port, "x")).await;
        if prohibited {
            let error = result.unwrap_err();
            let ErrorKind::Tls(TlsError::InadequateSecurity(_)) = error.kind() else {
                panic!("{error}");
            };
        } else {
            assert_eq!(protocol(&result.unwrap()), ApplicationProtocol::Http2);
        }
    }
}

#[cfg(feature = "redirect")]
#[tokio::test]
async fn redirects_across_schemes() {
    let (port, _) = start(Pki::new().server_config(), &["h2", "http/1.1"]).await;
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(move |_: Request<Body>| async move {
        let mut head = ResponseHead::new(StatusCode::FOUND);
        let location = format!("https://localhost:{port}/");
        head.headers.append(
            whitetext::HeaderName::LOCATION,
            whitetext::HeaderValue::from_bytes(location.as_bytes()).unwrap(),
        );
        Response::new(head, Body::empty())
    }));
    let uri = format!("http://{addr}/");
    let client = builder().follow_redirects(3).build();
    let response = client.get(&uri).await.unwrap();
    assert!(TlsInfo::for_response(&response).is_some());
    // A client without `https` returns the redirect.
    let client = Client::builder().follow_redirects(3).build();
    let response = client.get(&uri).await.unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(TlsInfo::for_response(&response).is_none());
}

/// What the client says of a response is not taken for what a server says
/// of a request.
#[cfg(feature = "cache")]
#[tokio::test]
async fn the_direction_counts() {
    let (port, _) = start(Pki::new().server_config(), &["h2", "http/1.1"]).await;
    let cache = whitetext::client::MemoryCache::new(1 << 20);
    let client = builder().cache(cache).build();
    let uri = format!("https://localhost:{port}/");
    let response = client.get(&uri).await.unwrap();
    assert!(TlsInfo::for_response(&response).is_some());
    let forwarded = Request::new(post(port, "").head, response.body);
    assert!(TlsInfo::for_request(&forwarded).is_none());
}

#[cfg(feature = "alt-svc")]
#[tokio::test]
async fn alternatives_of_https_origins() {
    let port = scripted("http/1.1", |mut io| async move {
        read_head(&mut io).await;
        let answer = b"HTTP/1.1 200 OK\r\nAlt-Svc: h3=\":443\"\r\nContent-Length: 0\r\n\r\n";
        io.write_all(answer).await.unwrap();
        io.flush().await.unwrap();
        let _ = io.read(&mut [0; 16]).await;
    })
    .await;
    let client = builder().build();
    let uri = format!("https://localhost:{port}/");
    client.get(&uri).await.unwrap();
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    assert_eq!(client.alternatives(&uri).len(), 1);
}

/// Responses without content of their own came over TLS too.
#[cfg(feature = "pre-denied")]
#[tokio::test]
async fn emptied_responses_keep_the_connection() {
    let port = scripted("http/1.1", |mut io| async move {
        read_head(&mut io).await;
        let answer = b"HTTP/1.1 419 Declined\r\nContent-Length: 2\r\n\r\nno";
        io.write_all(answer).await.unwrap();
        io.flush().await.unwrap();
        let _ = io.read(&mut [0; 16]).await;
    })
    .await;
    let response = builder().build().request(post(port, "")).await.unwrap();
    assert!(TlsInfo::for_response(&response).is_some());
    assert!(response.body.collect().await.unwrap().is_empty());
}

/// A request that an HTTP/2 server refused unprocessed is sent again (RFC
/// 9113 §8.7).
#[cfg(feature = "h2")]
#[tokio::test]
async fn refused_streams_are_sent_again() {
    use whitetext::h2::frame::ErrorCode;
    use whitetext::h2::{Config, Connection, Event};

    let port = scripted("h2", |mut io| async move {
        let mut conn = Connection::server(Config::default());
        let mut refused = false;
        let mut buf = [0; 4096];
        loop {
            while let Some(event) = conn.poll_event() {
                let Event::Request { stream_id, .. } = event else {
                    continue;
                };
                if refused {
                    let head = ResponseHead::new(StatusCode::OK);
                    conn.send_response(stream_id, &head, true).unwrap();
                } else {
                    refused = true;
                    conn.reset_stream(stream_id, ErrorCode::REFUSED_STREAM)
                        .unwrap();
                }
            }
            let output = conn.pending_transmit().to_vec();
            io.write_all(&output).await.unwrap();
            io.flush().await.unwrap();
            conn.consume_transmit(output.len());
            match io.read(&mut buf).await {
                Ok(n) if n > 0 => {
                    let _ = conn.recv(&buf[..n]);
                }
                _ => return,
            }
        }
    })
    .await;
    let response = builder().build().request(post(port, "x")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}
