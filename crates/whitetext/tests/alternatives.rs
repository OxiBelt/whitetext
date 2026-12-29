//! The client sends the requests of an origin to its alternative services
//! (RFC 7838 §2.4), over TLS on loopback.

#![cfg(all(feature = "h1", feature = "tls", feature = "alt-svc"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod tls_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tls_support::Pki;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use whitetext::alt_svc::{AltSvc, Alternative};
use whitetext::client::{Builder, Client};
use whitetext::server::{Builder as ServerBuilder, Server};
#[cfg(feature = "h2")]
use whitetext::tls::ApplicationProtocol;
use whitetext::tls::TlsInfo;
use whitetext::tls::browntls::ServerConfig;
use whitetext::tls::browntls::tokio::{TlsAcceptor, server::TlsStream};
use whitetext::{Body, HeaderName, Method, Request, RequestHead, Response, ResponseHead};
use whitetext::{StatusCode, Uri};

const LIMIT: Duration = Duration::from_secs(20);

/// Answers with `name` and what the request says about where it goes.
/// `status` is the status of every response.
async fn serve(
    name: &'static str,
    status: StatusCode,
    builder: ServerBuilder,
) -> (u16, Arc<AtomicUsize>) {
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&requests);
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        counter.fetch_add(1, Ordering::SeqCst);
        async move {
            let head = &request.head;
            let host = match (&head.authority, head.headers.get(HeaderName::HOST)) {
                (_, Some(host)) => String::from_utf8(host.as_bytes().to_vec()).unwrap(),
                (Some(authority), None) => authority.to_string(),
                _ => String::new(),
            };
            let used = head.headers.get(HeaderName::ALT_USED);
            let used = used.map(|u| String::from_utf8(u.as_bytes().to_vec()).unwrap());
            let sni = TlsInfo::for_request(&request).and_then(TlsInfo::server_name);
            let text = format!("{name} {host} {used:?} {sni:?}");
            Response::new(ResponseHead::new(status), Body::from(text))
        }
    }));
    (port, requests)
}

fn tls() -> ServerBuilder {
    Server::builder().tls(Pki::new().server_config())
}

fn builder() -> Builder {
    Client::builder()
        .tls(Pki::new().client_config(&[]))
        .use_alternatives(true)
}

/// A client that uses HTTP/1.1 only.
fn http1() -> Builder {
    #[cfg(feature = "h2")]
    return builder().https_http2(false);
    #[cfg(not(feature = "h2"))]
    builder()
}

fn advertise(protocol: &str, host: Option<&str>, port: u16) -> Option<AltSvc> {
    let alternative = Alternative::new(protocol, host, port).unwrap();
    // One that no client here speaks comes first.
    let h3 = Alternative::new("h3", None, 443).unwrap();
    Some(AltSvc::Alternatives(vec![h3, alternative]))
}

fn request(method: Method, port: u16) -> Request<Body> {
    let uri = format!("https://127.0.0.1:{port}/");
    let body = if method == Method::POST {
        Body::from("content")
    } else {
        Body::empty()
    };
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(method, uri), body)
}

async fn text(response: Response<Body>) -> String {
    String::from_utf8(response.body.collect().await.unwrap()).unwrap()
}

async fn get(client: &Client, port: u16) -> String {
    let response = client.request(request(Method::GET, port)).await.unwrap();
    text(response).await
}

/// Sends requests until one is answered by `name`, or without content if
/// that is empty.
async fn until(client: &Client, port: u16, name: &str) -> String {
    let requests = async {
        loop {
            let answer = get(client, port).await;
            if answer.starts_with(name) && answer.is_empty() == name.is_empty() {
                return answer;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(LIMIT, requests).await.unwrap()
}

/// Waits for the first connection.
#[cfg(feature = "h2")]
async fn connected(accepted: &AtomicUsize) {
    let wait = async {
        while accepted.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(LIMIT, wait).await.unwrap();
}

/// A listener that hands each connection to `script`, and how many there
/// were.
async fn listen<F, R>(script: F) -> (u16, Arc<AtomicUsize>)
where
    F: Fn(TcpStream) -> R + Send + 'static,
    R: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(script(tcp));
        }
    });
    (port, accepted)
}

/// Like [`listen`], after a TLS handshake with `config` and `alpn`.
async fn listen_tls<F, R>(
    mut config: ServerConfig,
    alpn: &[&str],
    script: F,
) -> (u16, Arc<AtomicUsize>)
where
    F: Fn(TlsStream<TcpStream>) -> R + Clone + Send + 'static,
    R: Future<Output = ()> + Send + 'static,
{
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    listen(move |tcp| {
        let (acceptor, script) = (acceptor.clone(), script.clone());
        async move {
            if let Ok(stream) = acceptor.accept(tcp).await {
                script(stream).await;
            }
        }
    })
    .await
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn requests_move_to_the_alternative() {
    for protocol in ["h2", "http/1.1"] {
        let (other, _) = serve("other", StatusCode::OK, tls()).await;
        // Named, the alternative's host is neither checked nor sent.
        let named = tls().alt_svc(advertise(protocol, Some("LOCALHOST"), other));
        let (origin, _) = serve("origin", StatusCode::OK, named).await;
        let client = builder().build();
        let first = get(&client, origin).await;
        assert_eq!(first, format!("origin 127.0.0.1:{origin} None None"));
        let moved = until(&client, origin, "other").await;
        assert_eq!(
            moved,
            format!("other 127.0.0.1:{origin} Some(\"LOCALHOST:{other}\") None")
        );
        let response = client.request(request(Method::POST, origin)).await.unwrap();
        let used = TlsInfo::for_response(&response).unwrap().protocol();
        assert_eq!(
            used,
            ApplicationProtocol::from_id(protocol.as_bytes()).unwrap()
        );
        assert!(text(response).await.starts_with("other"));

        // Forgotten, the origin's own connection is as good as before.
        client.forget_alternatives();
        assert!(get(&client, origin).await.starts_with("origin"));
    }
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn the_server_name_is_that_of_the_origin() {
    let (other, _) = serve("other", StatusCode::OK, tls()).await;
    let named = tls().alt_svc(advertise("h2", Some("127.0.0.1"), other));
    let (origin, _) = serve("origin", StatusCode::OK, named).await;
    let client = builder().build();
    let uri = format!("https://localhost:{origin}/");
    let moved = async {
        loop {
            let answer = text(client.get(&uri).await.unwrap()).await;
            if answer.starts_with("other") {
                return answer;
            }
        }
    };
    let moved = tokio::time::timeout(LIMIT, moved).await.unwrap();
    let used = format!("Some(\"127.0.0.1:{other}\") Some(\"localhost\")");
    assert_eq!(moved, format!("other localhost:{origin} {used}"));
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn alternatives_are_not_used_unless_asked_for() {
    let (other, requests) = serve("other", StatusCode::OK, tls()).await;
    let advertised = tls().alt_svc(advertise("h2", None, other));
    let (origin, _) = serve("origin", StatusCode::OK, advertised).await;
    let mut without_sni = Pki::new().client_config(&[]);
    without_sni.enable_sni = false;
    for client in [
        builder().use_alternatives(false).build(),
        // Without a server name they must not be (§2.3).
        builder().tls(without_sni).build(),
        // HTTP/2 is not on offer.
        http1().build(),
    ] {
        for _ in 0..3 {
            assert!(get(&client, origin).await.starts_with("origin"));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    // Nor for `http`, where nothing vouches for them (§2.1).
    let plain = Server::builder().alt_svc(advertise("h2", None, other));
    let (origin, _) = serve("plain", StatusCode::OK, plain).await;
    let client = builder().build();
    for _ in 0..3 {
        let response = client.get(&format!("http://127.0.0.1:{origin}/")).await;
        assert!(text(response.unwrap()).await.starts_with("plain"));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn without_http2_the_next_request_uses_the_alternative() {
    let (other, _) = serve("other", StatusCode::OK, tls()).await;
    let advertised = tls().alt_svc(advertise("http/1.1", None, other));
    let (origin, _) = serve("origin", StatusCode::OK, advertised).await;
    let client = http1().build();
    assert!(get(&client, origin).await.starts_with("origin"));
    for _ in 0..3 {
        assert!(get(&client, origin).await.starts_with("other"));
    }
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn an_alternative_at_the_origin_itself_changes_nothing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let server = tls()
        .alt_svc(advertise("h2", None, port))
        .bind(("127.0.0.1", port))
        .await
        .unwrap();
    tokio::spawn(server.serve(|request: Request<Body>| async move {
        let used = request.head.headers.contains(HeaderName::ALT_USED);
        Response::new(
            ResponseHead::new(StatusCode::OK),
            Body::from(format!("{used}")),
        )
    }));
    let client = builder().build();
    for _ in 0..3 {
        assert_eq!(get(&client, port).await, "false");
    }
}

/// Alternatives that no request may go to: the client falls back to the
/// origin and does not try them again soon.
#[cfg(feature = "h2")]
#[tokio::test]
async fn alternatives_that_cannot_be_used() {
    let pki = Pki::new();
    let wrong_name = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![pki.client.der.clone()], pki.client.private_key())
        .unwrap();
    async fn never(_: TlsStream<TcpStream>) {
        panic!("a request may go out");
    }
    async fn drain(mut stream: TlsStream<TcpStream>) {
        let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
    }
    let refused = [
        // Not a TLS server.
        listen(|mut tcp| async move {
            let _ = tcp.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            let _ = tcp.shutdown().await;
            let _ = tokio::io::copy(&mut tcp, &mut tokio::io::sink()).await;
        })
        .await,
        // A certificate for another host than the origin (§2.1).
        listen_tls(wrong_name, &["h2"], drain).await,
        // Another protocol than advertised, or none selected (§2.4).
        listen_tls(pki.server_config(), &["http/1.1"], never).await,
        listen_tls(pki.server_config(), &[], drain).await,
    ];
    for (i, (port, accepted)) in refused.into_iter().enumerate() {
        let advertised = tls().alt_svc(advertise("h2", None, port));
        let (origin, _) = serve("origin", StatusCode::OK, advertised).await;
        let http1 = tls().http2(false).alt_svc(advertise("h2", None, port));
        let (http1, _) = serve("origin", StatusCode::OK, http1).await;
        for (client, origin) in [
            (builder().build(), origin),
            (builder().build(), http1),
            // No connection to the origin is kept: the next request waits
            // for the alternative first.
            (builder().max_idle_per_host(0).build(), http1),
        ] {
            accepted.store(0, Ordering::SeqCst);
            assert!(get(&client, origin).await.starts_with("origin"));
            assert!(get(&client, origin).await.starts_with("origin"));
            connected(&accepted).await;
            for _ in 0..5 {
                let response = client.request(request(Method::POST, origin)).await;
                let answer = text(response.unwrap()).await;
                assert!(answer.starts_with("origin"), "{i}: {answer}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(accepted.load(Ordering::SeqCst), 1, "{i}");
        }
    }
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn a_misdirected_request_goes_to_the_origin() {
    for protocol in ["h2", "http/1.1"] {
        let wrong = tls().alt_svc(Some(AltSvc::Clear));
        let (other, requests) = serve("other", StatusCode::MISDIRECTED_REQUEST, wrong).await;
        // Every response of the origin advertises it again.
        let advertised = tls().alt_svc(advertise(protocol, None, other));
        let (origin, _) = serve("origin", StatusCode::OK, advertised).await;
        let client = builder().max_idle_per_host(0).build();
        // Whatever the method (§6).
        for _ in 0..10 {
            let response = client.request(request(Method::POST, origin)).await;
            let response = response.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert!(text(response).await.starts_with("origin"));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(requests.load(Ordering::SeqCst), 1, "{protocol}");
    }

    // A body that is not kept cannot be sent again: the caller gets the
    // answer, and the next request goes to the origin.
    let (other, _) = serve("other", StatusCode::MISDIRECTED_REQUEST, tls()).await;
    let advertised = tls().alt_svc(advertise("http/1.1", None, other));
    let (origin, _) = serve("origin", StatusCode::OK, advertised).await;
    let client = http1().build();
    get(&client, origin).await;
    let mut large = request(Method::POST, origin);
    large.body = Body::from(vec![0; 64 * 1024 + 1]);
    let response = client.request(large).await.unwrap();
    assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);
    assert!(get(&client, origin).await.starts_with("origin"));
}

#[tokio::test]
async fn a_connection_that_breaks_is_not_used_again() {
    // Takes a request and ends the connection.
    let config = Pki::new().server_config();
    let (other, accepted) = listen_tls(config, &["http/1.1"], |mut stream| async move {
        use tokio::io::AsyncReadExt;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        let _ = stream.shutdown().await;
        let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
    })
    .await;
    let advertised = tls().alt_svc(advertise("http/1.1", None, other));
    let (origin, _) = serve("origin", StatusCode::OK, advertised).await;
    let client = || http1().build();

    // An idempotent request goes to the origin instead.
    let first = client();
    for _ in 0..4 {
        assert!(get(&first, origin).await.starts_with("origin"));
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    // Another one fails, since it may have been acted on, but not twice.
    let second = client();
    get(&second, origin).await;
    let failed = second.request(request(Method::POST, origin)).await;
    assert!(failed.is_err());
    let answered = second.request(request(Method::POST, origin)).await;
    assert!(text(answered.unwrap()).await.starts_with("origin"));
    assert_eq!(accepted.load(Ordering::SeqCst), 2);

    // Nor is one that is streamed, which cannot be sent again.
    let third = client();
    get(&third, origin).await;
    let streamed = || async {
        let (mut sender, body) = Body::channel(1);
        let mut streamed = request(Method::PUT, origin);
        streamed.body = body;
        let send = async move {
            let _ = sender.send_data("content").await;
            sender.finish();
        };
        tokio::join!(third.request(streamed), send).0
    };
    assert!(streamed().await.is_err());
    let answered = streamed().await.unwrap();
    assert!(text(answered).await.starts_with("origin"));
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn an_alternative_that_hangs_up_is_given_up() {
    // Completes the handshake and closes the connection at once.
    let config = Pki::new().server_config();
    let (other, accepted) = listen_tls(config, &["h2"], |mut stream| async move {
        let _ = stream.shutdown().await;
        let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
    })
    .await;
    let advertised = tls().alt_svc(advertise("h2", None, other));
    let (origin, _) = serve("origin", StatusCode::OK, advertised).await;
    let client = builder().build();
    get(&client, origin).await;
    get(&client, origin).await;
    connected(&accepted).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = accepted.load(Ordering::SeqCst);
    for _ in 0..5 {
        assert!(get(&client, origin).await.starts_with("origin"));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(accepted.load(Ordering::SeqCst), before);
}

#[tokio::test]
async fn an_alternative_that_does_not_answer_is_given_up() {
    // Takes connections and says nothing.
    let (other, accepted) = listen(|tcp| async move {
        tokio::time::sleep(LIMIT * 2).await;
        drop(tcp);
    })
    .await;
    let advertised = tls().alt_svc(advertise("http/1.1", None, other));
    let (origin, _) = serve("origin", StatusCode::OK, advertised).await;
    let client = http1()
        .connect_timeout(Some(Duration::from_millis(500)))
        .build();
    for _ in 0..4 {
        assert!(get(&client, origin).await.starts_with("origin"));
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// A request that an alternative did not process goes to the origin when
/// there is no way back to the alternative, whatever its method (RFC 9113
/// §8.7).
#[cfg(feature = "h2")]
#[tokio::test]
async fn an_alternative_that_goes_away_hands_requests_back() {
    use tokio::io::AsyncReadExt;
    use whitetext::h2::{Config, Connection, Event};

    for method in [Method::GET, Method::POST] {
        let mut config = Pki::new().server_config();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let mut one_stream = Config::default();
        one_stream.max_concurrent_streams = 1;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let mut io = acceptor.accept(tcp).await.unwrap();
            drop(listener);
            let mut conn = Connection::server(one_stream);
            let mut buf = [0; 4096];
            let mut answered = false;
            loop {
                let request = std::iter::from_fn(|| conn.poll_event()).find_map(|e| match e {
                    Event::Request { stream_id, .. } => Some(stream_id),
                    _ => None,
                });
                if let Some(id) = request {
                    if answered {
                        break;
                    }
                    let no_content = ResponseHead::new(StatusCode::NO_CONTENT);
                    conn.send_response(id, &no_content, true).unwrap();
                    answered = true;
                }
                let output = conn.pending_transmit().to_vec();
                io.write_all(&output).await.unwrap();
                io.flush().await.unwrap();
                conn.consume_transmit(output.len());
                let n = io.read(&mut buf).await.unwrap();
                conn.recv(&buf[..n]).unwrap();
            }
            // The other request waits for this one to end.
            tokio::time::sleep(Duration::from_millis(100)).await;
            // GOAWAY with the last stream 0 and NO_ERROR.
            let goaway = [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            io.write_all(&goaway).await.unwrap();
            let _ = io.shutdown().await;
            let _ = tokio::io::copy(&mut io, &mut tokio::io::sink()).await;
        });
        let advertised = tls().alt_svc(advertise("h2", None, other));
        let (origin, _) = serve("origin", StatusCode::OK, advertised).await;
        let client = builder().build();
        // Until the alternative answers, without content.
        until(&client, origin, "").await;
        let send = || client.request(request(method.clone(), origin));
        let both = async { tokio::join!(send(), send()) };
        let (first, second) = tokio::time::timeout(LIMIT, both).await.unwrap();
        for response in [first, second] {
            let answer = text(response.unwrap()).await;
            assert!(answer.starts_with("origin"), "{method:?}: {answer}");
        }
    }
}

/// An error of the connection while request content waits for flow control
/// is one of the alternative, not of the content.
#[cfg(feature = "h2")]
#[tokio::test]
async fn an_alternative_that_breaks_an_upload_is_given_up() {
    use tokio::io::AsyncReadExt;
    use whitetext::h2::{Config, Connection, Event};

    let config = Pki::new().server_config();
    let (other, accepted) = listen_tls(config, &["h2"], |mut io| async move {
        let mut small_window = Config::default();
        small_window.initial_window_size = 100;
        let mut conn = Connection::server(small_window);
        let mut buf = [0; 4096];
        loop {
            let mut upload = false;
            while let Some(event) = conn.poll_event() {
                let Event::Request {
                    stream_id, head, ..
                } = event
                else {
                    continue;
                };
                if head.method == Method::PUT {
                    upload = true;
                } else {
                    let no_content = ResponseHead::new(StatusCode::NO_CONTENT);
                    conn.send_response(stream_id, &no_content, true).unwrap();
                }
            }
            let output = conn.pending_transmit().to_vec();
            io.write_all(&output).await.unwrap();
            conn.consume_transmit(output.len());
            if upload {
                // DATA on stream 0.
                tokio::time::sleep(Duration::from_millis(50)).await;
                io.write_all(&[0; 9]).await.unwrap();
            }
            io.flush().await.unwrap();
            match io.read(&mut buf).await {
                Ok(n) if n > 0 && !upload => conn.recv(&buf[..n]).unwrap(),
                _ => return,
            }
        }
    })
    .await;
    let advertised = tls().alt_svc(advertise("h2", None, other));
    let (origin, _) = serve("origin", StatusCode::OK, advertised).await;
    let client = builder().build();
    until(&client, origin, "").await;
    for _ in 0..3 {
        let mut upload = request(Method::PUT, origin);
        upload.body = Body::from(vec![1; 30_000]);
        let response = client.request(upload).await.unwrap();
        assert!(text(response).await.starts_with("origin"));
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_request_body_that_fails_is_not_held_against_the_alternative() {
    #[cfg(feature = "h2")]
    let clients = [("http/1.1", http1().build()), ("h2", builder().build())];
    #[cfg(not(feature = "h2"))]
    let clients = [("http/1.1", http1().build())];
    for (protocol, client) in clients {
        let (other, _) = serve("other", StatusCode::OK, tls()).await;
        let advertised = tls().alt_svc(advertise(protocol, None, other));
        let (origin, _) = serve("origin", StatusCode::OK, advertised).await;
        until(&client, origin, "other").await;
        let (sender, body) = Body::channel(1);
        let mut failing = request(Method::POST, origin);
        failing.body = body;
        let gone = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        let (response, ()) = tokio::join!(client.request(failing), sender.abort(gone.into()));
        assert!(response.is_err());
        assert!(get(&client, origin).await.starts_with("other"));
    }
}
