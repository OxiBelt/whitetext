//! The high-level server over TLS: HTTP/1.1 and HTTP/2 (`h2`), driven by
//! browntls's client and the low-level HTTP layers over loopback.

#![cfg(all(feature = "h1", feature = "tls"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod tls_support;

use std::sync::Arc;
use std::time::Duration;

use tls_support::Pki;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use whitetext::server::{Builder, Server, Service, serve_tls_connection};
use whitetext::tls::browntls::pki_types::ServerName;
use whitetext::tls::browntls::tokio::client::TlsStream;
use whitetext::tls::browntls::tokio::{TlsAcceptor, TlsConnector};
use whitetext::tls::browntls::{self, ClientConfig};
use whitetext::tls::{TlsError, TlsInfo};
use whitetext::{Body, ErrorKind, Request, Response, ResponseHead, StatusCode};

const SECOND: Duration = Duration::from_secs(1);

async fn start(builder: Builder, service: impl Service) -> String {
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap().to_string();
    tokio::spawn(server.serve(service));
    addr
}

async fn connect(addr: &str, config: ClientConfig) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
}

/// Answers with what the request says of its connection, and its content.
async fn describe(request: Request<Body>) -> Response<Body> {
    let mut text = match TlsInfo::for_request(&request) {
        Some(tls) => format!(
            "{:?} {:?} {:?} {}",
            tls.protocol(),
            tls.version(),
            tls.server_name(),
            tls.peer_certificates().len(),
        ),
        None => "cleartext".into(),
    };
    let (head, body) = request.into_parts();
    text.push_str(&format!(" {:?} ", head.scheme.map(|s| s.to_string())));
    let mut data = text.into_bytes();
    data.extend(body.collect().await.unwrap());
    Response::new(ResponseHead::new(StatusCode::OK), Body::from(data))
}

/// Writes `request` and reads until the server closes.
async fn exchange(io: &mut TlsStream<TcpStream>, request: &str) -> String {
    io.write_all(request.as_bytes()).await.unwrap();
    io.flush().await.unwrap();
    let mut answer = String::new();
    // Fails unless the server ends the stream with `close_notify`.
    io.read_to_string(&mut answer).await.unwrap();
    answer
}

const GET: &str = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

#[tokio::test]
async fn http1() {
    let pki = Pki::new();
    let addr = start(Server::builder().tls(pki.server_config()), describe).await;
    // With and without ALPN.
    for alpn in [&["http/1.1"][..], &[]] {
        let mut io = connect(&addr, pki.client_config(alpn)).await.unwrap();
        let answer = exchange(&mut io, GET).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        let expected = "Http11 TLSv1_3 Some(\"localhost\") 0 Some(\"https\") ";
        assert!(answer.ends_with(expected), "{answer}");
    }
    // Persistent, and the scheme the client writes stays.
    let mut io = connect(&addr, pki.client_config(&["http/1.1"]))
        .await
        .unwrap();
    let post = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nhi";
    let get = GET.replace("GET /", "GET http://localhost/");
    let answer = exchange(&mut io, &format!("{post}{get}")).await;
    assert!(answer.contains("Some(\"https\") hi"), "{answer}");
    assert!(answer.ends_with("Some(\"http\") "), "{answer}");
}

#[tokio::test]
async fn large_bodies() {
    let pki = Pki::new();
    let echo = |request: Request<Body>| async move {
        let length = request.body.length();
        let body = request.body;
        let body = match length {
            Some(length) => body.with_length(length),
            None => body,
        };
        Response::new(ResponseHead::new(StatusCode::OK), body)
    };
    let addr = start(Server::builder().tls(pki.server_config()), echo).await;
    let io = connect(&addr, pki.client_config(&[])).await.unwrap();
    let (mut read, mut write) = tokio::io::split(io);
    let data = vec![b'x'; 3 << 20];
    let head = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        data.len()
    );
    let writer = tokio::spawn(async move {
        write.write_all(head.as_bytes()).await.unwrap();
        write.write_all(&data).await.unwrap();
        write.flush().await.unwrap();
        // Keeps the connection open until the answer is read.
        write
    });
    let mut answer = Vec::new();
    read.read_to_end(&mut answer).await.unwrap();
    drop(writer.await.unwrap());
    assert!(answer.len() > 3 << 20);
    assert!(
        answer[answer.len() - (3 << 20)..]
            .iter()
            .all(|b| *b == b'x')
    );
}

#[tokio::test]
async fn cleartext_requests_have_no_tls() {
    let addr = start(Server::builder(), describe).await;
    let mut tcp = TcpStream::connect(&addr).await.unwrap();
    tcp.write_all(GET.as_bytes()).await.unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).await.unwrap();
    assert!(answer.ends_with("cleartext None "), "{answer}");
}

#[tokio::test]
async fn no_common_protocol() {
    let pki = Pki::new();
    let addr = start(Server::builder().tls(pki.server_config()), describe).await;
    let error = connect(&addr, pki.client_config(&["h2c"]))
        .await
        .unwrap_err();
    let error = whitetext::Error::from(error);
    let alert = browntls::AlertDescription::NoApplicationProtocol;
    assert!(
        matches!(error.kind(), ErrorKind::Tls(TlsError::Library(
            browntls::Error::AlertReceived(a))) if *a == alert),
        "{error}"
    );
}

#[tokio::test]
async fn client_certificates() {
    let pki = Pki::new();
    let mut config = pki.mutual_server_config();
    // The server turns this off: the client would not be asked at all.
    config.request_client_auth_after_handshake = true;
    let addr = start(Server::builder().tls(config), describe).await;
    let mut client = pki.mutual_client_config(&["http/1.1"]);
    client.enable_post_handshake_auth = true;
    let mut io = connect(&addr, client).await.unwrap();
    let answer = exchange(&mut io, GET).await;
    assert!(answer.contains("Some(\"localhost\") 1 "), "{answer}");
    // Without a certificate the handshake fails, which the client may see
    // only when it reads.
    let mut client = pki.client_config(&["http/1.1"]);
    client.enable_post_handshake_auth = true;
    if let Ok(mut io) = connect(&addr, client).await {
        let _ = io.write_all(GET.as_bytes()).await;
        let _ = io.flush().await;
        let mut answer = String::new();
        let error = io.read_to_string(&mut answer).await;
        assert!(error.is_err() && answer.is_empty(), "{answer}");
    }
}

#[tokio::test]
async fn handshake_timeout() {
    let pki = Pki::new();
    let builder = Server::builder()
        .tls(pki.server_config())
        .tls_handshake_timeout(Some(Duration::from_millis(50)));
    let addr = start(builder, describe).await;
    let mut tcp = TcpStream::connect(&addr).await.unwrap();
    let mut buf = [0; 16];
    let read = tokio::time::timeout(10 * SECOND, tcp.read(&mut buf)).await;
    assert!(matches!(read.unwrap(), Ok(0) | Err(_)));
}

#[tokio::test]
async fn cleartext_input_is_refused() {
    let pki = Pki::new();
    let addr = start(Server::builder().tls(pki.server_config()), describe).await;
    let mut tcp = TcpStream::connect(&addr).await.unwrap();
    tcp.write_all(GET.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = tcp.read_to_end(&mut answer).await;
    assert!(!answer.starts_with(b"HTTP/"));
}

#[tokio::test]
async fn switched_connections_go_to_the_hook() {
    let pki = Pki::new();
    let builder = Server::builder()
        .tls(pki.server_config())
        .on_tls_upgrade(|mut upgraded| {
            tokio::spawn(async move {
                upgraded.io.write_all(&upgraded.read_buf).await.unwrap();
                upgraded.io.shutdown().await.unwrap();
            });
        });
    let switch = |_: Request<Body>| async {
        let mut head = ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS);
        for (name, value) in [("connection", "upgrade"), ("upgrade", "echo")] {
            head.headers.append(
                whitetext::HeaderName::from_static(name),
                whitetext::HeaderValue::from_static(value),
            );
        }
        Response::new(head, Body::empty())
    };
    let addr = start(builder, switch).await;
    let mut io = connect(&addr, pki.client_config(&[])).await.unwrap();
    let request = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade\r\n\
                   Upgrade: echo\r\n\r\nhello";
    let answer = exchange(&mut io, request).await;
    assert!(answer.starts_with("HTTP/1.1 101 "), "{answer}");
    assert!(answer.ends_with("\r\n\r\nhello"), "{answer}");
}

/// Runs `serve_tls_connection` over a handshake with these ALPN protocols
/// on both sides, and returns its error.
async fn own_handshake(alpn: &str, config: whitetext::server::Config) -> whitetext::Error {
    let pki = Pki::new();
    let mut server = pki.server_config();
    server.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    let (near, far) = tokio::io::duplex(1 << 16);
    let client = tokio::spawn(async move {
        let name = ServerName::try_from("localhost").unwrap();
        let config = Arc::new(pki.client_config(&["h2", "http/1.1", "ftp"]));
        let mut io = TlsConnector::from(config)
            .connect(name, near)
            .await
            .unwrap();
        // The server closes in order.
        assert_eq!(io.read(&mut [0; 16]).await.unwrap(), 0);
    });
    let stream = TlsAcceptor::from(Arc::new(server))
        .accept(far)
        .await
        .unwrap();
    let error = serve_tls_connection(stream, &describe, &config)
        .await
        .unwrap_err();
    client.await.unwrap();
    error
}

#[tokio::test]
async fn unsupported_protocols() {
    #[cfg_attr(not(feature = "h2"), allow(unused_mut))]
    let mut cases = vec![("ftp", Server::builder())];
    #[cfg(feature = "h2")]
    cases.push(("h2", Server::builder().http2(false)));
    for (alpn, builder) in cases {
        let error = own_handshake(alpn, builder.config()).await;
        assert!(
            matches!(error.kind(), ErrorKind::Tls(TlsError::UnsupportedProtocol)),
            "{error}"
        );
    }
}

#[cfg(feature = "forwarded")]
#[tokio::test]
async fn forwarded_proto() {
    let pki = Pki::new();
    let builder = Server::builder()
        .tls(pki.server_config())
        .forwarded(Some(whitetext::server::Forwarding::new()));
    let field = |request: Request<Body>| async move {
        let field = request.head.headers.get("forwarded").unwrap();
        let body = Body::from(field.as_bytes().to_vec());
        Response::new(ResponseHead::new(StatusCode::OK), body)
    };
    let addr = start(builder, field).await;
    let mut io = connect(&addr, pki.client_config(&[])).await.unwrap();
    let answer = exchange(&mut io, GET).await;
    assert!(answer.ends_with(";proto=https"), "{answer}");

    // Cleartext connections are never secure.
    let forwarding = whitetext::server::Forwarding::new().secure(true);
    let addr = start(Server::builder().forwarded(Some(forwarding)), field).await;
    let mut tcp = TcpStream::connect(&addr).await.unwrap();
    tcp.write_all(GET.as_bytes()).await.unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).await.unwrap();
    assert!(answer.ends_with(";proto=http"), "{answer}");
}

#[cfg(feature = "h2")]
mod http2 {
    use whitetext::h2::frame::StreamId;
    use whitetext::h2::{Config, Connection, Event};
    use whitetext::{Authority, Method, PathAndQuery, RequestHead, Scheme};

    use super::*;

    /// Moves bytes once; false when the server closed.
    async fn turn(io: &mut TlsStream<TcpStream>, conn: &mut Connection) -> bool {
        let out = conn.pending_transmit().to_vec();
        if io.write_all(&out).await.is_err() || io.flush().await.is_err() {
            return false;
        }
        conn.consume_transmit(out.len());
        let mut buf = vec![0; 1 << 15];
        let read = tokio::time::timeout(10 * SECOND, io.read(&mut buf));
        match read.await.expect("the server hangs") {
            Ok(0) | Err(_) => false,
            Ok(n) => conn.recv(&buf[..n]).is_ok(),
        }
    }

    fn get() -> RequestHead {
        let mut head = RequestHead::new(Method::GET, PathAndQuery::from_bytes(b"/").unwrap());
        head.scheme = Some(Scheme::HTTPS);
        head.authority = Some(Authority::from_bytes(b"localhost").unwrap());
        head
    }

    /// The bodies of the responses to `n` concurrent requests.
    async fn get_all(io: &mut TlsStream<TcpStream>, n: usize) -> Vec<String> {
        let mut conn = Connection::client(Config::default());
        let ids: Vec<StreamId> = (0..n)
            .map(|_| conn.send_request(&get(), true).unwrap())
            .collect();
        let mut bodies = vec![Vec::new(); n];
        let mut open = n;
        while open > 0 {
            assert!(turn(io, &mut conn).await, "closed early");
            while let Some(event) = conn.poll_event() {
                if let Event::Data {
                    stream_id,
                    data,
                    end_stream,
                } = event
                {
                    let i = ids.iter().position(|id| *id == stream_id).unwrap();
                    bodies[i].extend_from_slice(&data);
                    conn.release_capacity(stream_id, data.len());
                    open -= usize::from(end_stream);
                }
            }
        }
        bodies
            .into_iter()
            .map(|b| String::from_utf8(b).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn alpn_selects_h2() {
        let pki = Pki::new();
        let addr = start(Server::builder().tls(pki.server_config()), describe).await;
        let client = pki.client_config(&["http/1.1", "h2"]);
        let mut io = connect(&addr, client).await.unwrap();
        assert_eq!(io.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        for body in get_all(&mut io, 5).await {
            assert_eq!(body, "Http2 TLSv1_3 Some(\"localhost\") 0 Some(\"https\") ");
        }
    }

    #[tokio::test]
    async fn turned_off() {
        let pki = Pki::new();
        // In either order of the settings.
        for builder in [
            Server::builder().http2(false).tls(pki.server_config()),
            Server::builder().tls(pki.server_config()).http2(false),
        ] {
            let addr = start(builder, describe).await;
            let client = pki.client_config(&["h2", "http/1.1"]);
            let io = connect(&addr, client).await.unwrap();
            assert_eq!(io.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
        }
    }

    /// Over TLS neither the preface nor `Upgrade: h2c` starts HTTP/2.
    #[tokio::test]
    async fn only_alpn_selects_h2() {
        let pki = Pki::new();
        let addr = start(Server::builder().tls(pki.server_config()), describe).await;
        let config = pki.client_config(&["http/1.1"]);
        let mut io = connect(&addr, config).await.unwrap();
        let answer = exchange(&mut io, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
        assert!(answer.starts_with("HTTP/1.1 "), "{answer}");
        let mut io = connect(&addr, pki.client_config(&[])).await.unwrap();
        let upgrade = "GET / HTTP/1.1\r\nHost: localhost\r\n\
                       Connection: upgrade, http2-settings, close\r\nUpgrade: h2c\r\n\
                       HTTP2-Settings: \r\n\r\n";
        let answer = exchange(&mut io, upgrade).await;
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    }

    /// RFC 9113 §9.2.2: a prohibited cipher suite of TLS 1.2.
    #[cfg(feature = "tls12")]
    #[tokio::test]
    async fn inadequate_security() {
        use browntls::crypto::native;
        use browntls::{ClientConfig, ServerConfig, version};
        use whitetext::h2::frame::ErrorCode;
        use whitetext::h2::tls::is_prohibited;

        let pki = Pki::new();
        let provider = |prohibited: bool| {
            let mut provider = native::default_provider();
            provider.cipher_suites = native::ALL_CIPHER_SUITES
                .iter()
                .copied()
                .filter(|s| is_prohibited(s.suite().into()) == prohibited)
                .collect();
            provider.kx_groups = native::COMPAT_KX_GROUPS.to_vec();
            Arc::new(provider)
        };
        for prohibited in [false, true] {
            let mut server = ServerConfig::builder_with_details(
                provider(prohibited),
                pki.server_config().time_provider,
            )
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![pki.server.der.clone()], pki.server.private_key())
            .unwrap();
            server.allow_mac_then_encrypt = true;
            server.alpn_protocols = vec![b"h2".to_vec()];
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let served = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let stream = TlsAcceptor::from(Arc::new(server)).accept(tcp).await;
                let config = Server::builder().config();
                serve_tls_connection(stream.unwrap(), &describe, &config)
                    .await
                    .map(drop)
            });
            let mut client = ClientConfig::builder_with_details(
                provider(prohibited),
                pki.server_config().time_provider,
            )
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_root_certificates(pki.roots())
            .with_no_client_auth();
            client.alpn_protocols = vec![b"h2".to_vec()];
            let mut io = connect(&addr, client).await.unwrap();
            if !prohibited {
                let bodies = get_all(&mut io, 1).await;
                assert!(bodies[0].starts_with("Http2 TLSv1_2 "), "{bodies:?}");
                continue;
            }
            let mut conn = Connection::client(Config::default());
            conn.send_request(&get(), true).unwrap();
            while turn(&mut io, &mut conn).await {}
            let mut goaway = None;
            while let Some(event) = conn.poll_event() {
                if let Event::GoAway { error_code, .. } = event {
                    goaway = Some(error_code);
                }
            }
            assert_eq!(goaway, Some(ErrorCode::INADEQUATE_SECURITY));
            drop(io);
            let error = served.await.unwrap().unwrap_err();
            assert!(
                matches!(
                    error.kind(),
                    ErrorKind::Tls(TlsError::InadequateSecurity(_))
                ),
                "{error}"
            );
        }
    }
}
