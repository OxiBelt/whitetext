//! WebTransport sessions of the high-level client, with a server whose
//! service runs its sessions over the bodies of the request itself.

#![cfg(all(feature = "h1", feature = "webtransport"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod tls_support;
mod webtransport_support;

use std::sync::Arc;

use tls_support::Pki;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use webtransport_support::{accept, echo, exchange, within};
use whitetext::client::{Builder, Client};
use whitetext::h2::{self, Event, SendError, frame::ErrorCode};
use whitetext::server::Server;
use whitetext::tls::TlsError;
use whitetext::tls::browntls::tokio::TlsAcceptor;
use whitetext::webtransport::{
    CloseReason, Config, Limits, Role, Session, WebTransport, available_protocols, check_request,
    protocol_value,
};
use whitetext::{
    Body, Error, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response,
    ResponseHead, StatusCode, Uri,
};

fn builder() -> Builder {
    Client::builder().tls(Pki::new().client_config(&[]))
}

fn head(uri: &str) -> RequestHead {
    RequestHead::from_uri(Method::GET, Uri::from_bytes(uri.as_bytes()).unwrap())
}

/// The settings of an HTTP/2 server that enables WebTransport.
fn http2() -> h2::Config {
    let mut config = h2::Config::default();
    config.webtransport = Some(Config::default().windows);
    config
}

async fn start(config: h2::Config) -> u16 {
    let server = Server::builder().tls(Pki::new().server_config());
    let server = server.http2_config(config).bind("127.0.0.1:0").await;
    let server = server.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(server.serve(service));
    port
}

async fn service(request: Request<Body>) -> Response<Body> {
    assert!(check_request(&request.head), "{:?}", request.head);
    let path = request.head.path.as_ref().unwrap().as_str().to_owned();
    let mut head = ResponseHead::new(StatusCode::OK);
    let protocol = match &*path {
        "/refused" => {
            head.status = StatusCode::FORBIDDEN;
            return Response::new(head, Body::empty());
        }
        "/moved" => {
            head.status = StatusCode::SEE_OTHER;
            let to = HeaderValue::from_static("/echo");
            head.headers.append(HeaderName::LOCATION, to);
            return Response::new(head, Body::empty());
        }
        "/surprise" => Some("surprise".to_owned()),
        _ => available_protocols(&request.head.headers).pop(),
    };
    if let Some(protocol) = protocol {
        let value = protocol_value(&protocol).unwrap();
        head.headers.append(HeaderName::WT_PROTOCOL, value);
    }
    let remote = Limits::from_init(&request.head.headers).unwrap();
    assert_eq!(remote.max_stream_data_uni, 256 << 10);
    let (sender, body) = Body::channel(1);
    let session = carry(request.body, sender, remote);
    tokio::spawn(async move {
        if path == "/greeting" {
            let mut stream = session.open_uni().await.unwrap();
            stream.write_all(b"welcome").await.unwrap();
            stream.finish().unwrap();
        }
        let _session = session.clone();
        echo(session).await;
    });
    Response::new(head, body)
}

/// Runs a session over the bodies of its request and response.
fn carry(mut body: Body, mut sender: whitetext::BodySender, remote: Limits) -> WebTransport {
    let config = Config::default();
    let local = config.windows;
    let session = Session::new(Role::Server, config, local, remote);
    let (io, other) = tokio::io::duplex(16 * 1024);
    let (mut read, mut write) = tokio::io::split(other);
    tokio::spawn(async move {
        while let Some(Ok(data)) = body.data().await {
            if write.write_all(&data).await.is_err() {
                return;
            }
        }
        write.shutdown().await.unwrap();
    });
    tokio::spawn(async move {
        let mut buf = vec![0; 8192];
        while let Ok(n @ 1..) = read.read(&mut buf).await {
            sender.send_data(&buf[..n]).await.unwrap();
        }
        sender.finish();
    });
    WebTransport::new(session, io)
}

#[tokio::test]
async fn sessions_share_a_connection() {
    let port = start(http2()).await;
    let client = builder().build();
    let uri = format!("https://localhost:{port}/greeting");
    let first = within(client.webtransport(&uri)).await.unwrap();
    let second = within(client.webtransport(&uri)).await.unwrap();
    assert_eq!((first.id(), second.id()), (Some(1), Some(3)));
    assert_eq!(first.protocol(), None);
    let data = vec![7; 2 << 20];
    let both = async { tokio::join!(exchange(&first, &data), exchange(&second, &data)) };
    let (a, b) = within(both).await;
    assert!(a == data && b == data);
    assert_eq!(within(accept(&first)).await, b"welcome");
    assert_eq!(within(accept(&second)).await, b"welcome");
    first.close(0, "");
    second.send_datagram(b"ping").await.unwrap();
    assert_eq!(within(second.recv_datagram()).await.unwrap(), b"ping");
}

#[tokio::test]
async fn an_application_protocol_is_chosen() {
    let port = start(http2()).await;
    let client = builder().build();
    let open = |path: &str, protocols: &'static [&'static str]| {
        let client = client.clone();
        let mut head = head(&format!("https://localhost:{port}{path}"));
        let origin = HeaderValue::from_static("https://localhost");
        head.headers.append(HeaderName::ORIGIN, origin);
        async move { within(client.webtransport_with(head, protocols)).await }
    };
    let (session, response) = open("/echo", &["a", "b \"c\""]).await.unwrap();
    assert_eq!(session.protocol(), Some("b \"c\""));
    assert_eq!(response.status, StatusCode::OK);
    // One that was not offered.
    let error = open("/surprise", &["a"]).await.unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::WebTransportProtocol(p) if p == "surprise"),
        "{error}"
    );
    // Without an offer, the field means nothing.
    let (session, _) = open("/surprise", &[]).await.unwrap();
    assert_eq!(session.protocol(), None);
    let error = open("/echo", &["é"]).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::InvalidProtocolName));
}

#[tokio::test]
async fn sessions_can_be_refused() {
    let port = start(http2()).await;
    let client = builder();
    #[cfg(feature = "redirect")]
    let client = client.follow_redirects(5);
    let client = client.build();
    for (path, status) in [("/refused", 403), ("/moved", 303)] {
        let uri = format!("https://localhost:{port}{path}");
        let error = within(client.webtransport(&uri)).await.unwrap_err();
        assert!(
            matches!(error.kind(), ErrorKind::TunnelRefused(h) if h.status.as_u16() == status),
            "{error}"
        );
    }
}

async fn fails(client: &Client, uri: &str) -> Error {
    within(client.webtransport(uri)).await.unwrap_err()
}

#[tokio::test]
async fn servers_have_to_support_it() {
    // Extended CONNECT alone is not enough.
    let mut config = h2::Config::default();
    config.enable_connect_protocol = true;
    let port = start(config).await;
    let uri = format!("https://localhost:{port}/echo");
    let error = fails(&builder().build(), &uri).await;
    assert!(
        matches!(
            error.kind(),
            ErrorKind::Http2Send(SendError::WebTransportDisabled)
        ),
        "{error}"
    );
    let error = fails(&builder().https_http2(false).build(), &uri).await;
    assert!(
        matches!(error.kind(), ErrorKind::Tls(TlsError::UnsupportedProtocol)),
        "{error}"
    );
    let http = builder().http2_prior_knowledge(true).build();
    let error = fails(&http, "http://localhost:1/").await;
    assert!(matches!(error.kind(), ErrorKind::UnsupportedScheme));
    let error = fails(&http, "localhost").await;
    assert!(matches!(error.kind(), ErrorKind::InvalidUri), "{error}");
}

/// Answers the first request with a session, then does what `then` says,
/// and returns the code with which the client resets the stream.
async fn scripted(
    listener: TcpListener,
    then: impl FnOnce(&mut h2::Connection, h2::frame::StreamId),
) -> Option<ErrorCode> {
    let mut tls = Pki::new().server_config();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let (tcp, _) = listener.accept().await.unwrap();
    let mut io = TlsAcceptor::from(Arc::new(tls)).accept(tcp).await.unwrap();
    let mut conn = h2::Connection::server(http2());
    let mut then = Some(then);
    let mut buf = vec![0; 16 * 1024];
    loop {
        while let Some(event) = conn.poll_event() {
            match event {
                Event::Request { stream_id, .. } => {
                    let head = ResponseHead::new(StatusCode::OK);
                    conn.send_response(stream_id, &head, false).unwrap();
                    if let Some(then) = then.take() {
                        then(&mut conn, stream_id);
                    }
                }
                Event::Reset { error_code, .. } => return Some(error_code),
                _ => {}
            }
        }
        while conn.wants_transmit() {
            let n = io.write(conn.pending_transmit()).await.unwrap();
            conn.consume_transmit(n);
        }
        io.flush().await.unwrap();
        match io.read(&mut buf).await {
            Ok(n @ 1..) => drop(conn.recv(&buf[..n])),
            _ => return None,
        }
    }
}

#[tokio::test]
async fn errors_and_ends_of_the_connection_reach_the_session() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!(
        "https://localhost:{}/",
        listener.local_addr().unwrap().port()
    );
    // GOAWAY asks to end, and the session goes on.
    let server = tokio::spawn(scripted(listener, |conn, _| conn.go_away().unwrap()));
    let client = builder().build();
    let session = within(client.webtransport(&uri)).await.unwrap();
    within(session.draining()).await;
    assert_eq!(session.close_reason(), None);
    server.abort();
    assert_eq!(within(session.closed()).await, CloseReason::Aborted);

    // Data on a stream that was never there. The server knows the windows by
    // then, some from the settings and some from the request.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!(
        "https://localhost:{}/",
        listener.local_addr().unwrap().port()
    );
    let server = tokio::spawn(scripted(listener, |conn, stream| {
        let mut windows = Config::default().windows;
        windows.max_data = 5000;
        assert_eq!(conn.webtransport_limits(stream).unwrap().remote, windows);
        let id = whitetext::webtransport::StreamId::from_u64(0).unwrap();
        let mut capsule = Vec::new();
        whitetext::webtransport::encode_stream(id, b"x", false, &mut capsule);
        conn.send_data(stream, &capsule, false).unwrap();
    }));
    let mut config = Config::default();
    config.windows.max_data = 5000;
    let client = builder().webtransport(config).build();
    let session = within(client.webtransport(&uri)).await.unwrap();
    let CloseReason::Error(error) = within(session.closed()).await else {
        panic!("no error");
    };
    let code = whitetext::webtransport::error_code(error.kind());
    assert_eq!(within(server).await.unwrap(), Some(code));
}

#[tokio::test]
async fn keying_material_is_of_the_session() {
    let port = start(http2()).await;
    let client = builder().build();
    let uri = format!("https://localhost:{port}/echo");
    let session = within(client.webtransport(&uri)).await.unwrap();
    let other = within(client.webtransport(&uri)).await.unwrap();
    let export = |s: &WebTransport, label: &'static [u8], context: &'static [u8], len| {
        let s = s.clone();
        async move { within(s.export_keying_material(label, context, len)).await }
    };
    let material = export(&session, b"label", b"", 32).await.unwrap();
    assert_eq!(material.len(), 32);
    assert_eq!(export(&session, b"label", b"", 32).await.unwrap(), material);
    for different in [
        export(&other, b"label", b"", 32).await.unwrap(),
        export(&session, b"lab", b"el", 32).await.unwrap(),
    ] {
        assert_ne!(different, material);
    }
    assert!(export(&session, b"label", b"", 8160).await.is_ok());
    for error in [
        export(&session, b"", b"", 32).await.unwrap_err(),
        export(&session, b"label", b"", 8161).await.unwrap_err(),
    ] {
        assert!(matches!(error.kind(), ErrorKind::Tls(TlsError::NoExporter)));
    }
}
