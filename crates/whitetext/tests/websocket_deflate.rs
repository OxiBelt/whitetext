//! WebSocket compression (`permessage-deflate`, RFC 7692) between the
//! high-level client and server, over HTTP/1.1 and `h2c`, and against a
//! raw TCP client.

#![cfg(all(feature = "h1", feature = "permessage-deflate"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use whitetext::client::Client;
use whitetext::server::Server;
use whitetext::websocket::{Accept, DeflateConfig, Event, Message, Options, WebSocket};
use whitetext::{Body, Method, Request, RequestHead, Response, Uri};

const LIMIT: Duration = Duration::from_secs(10);

/// Echoes messages; accepts `permessage-deflate` on `/deflate` only, and
/// a text message `deflate` asks whether it is on.
async fn echo(request: Request<Body>) -> Response<Body> {
    let path = request.head.path.as_ref().map(|p| p.path().to_owned());
    let accept = match Accept::read(request) {
        Ok(accept) => accept,
        Err(refusal) => return refusal,
    };
    let accept = if path.as_deref() == Some("/deflate") {
        accept.deflate(DeflateConfig::default())
    } else {
        accept
    };
    let (response, upgrade) = accept.accept(None).unwrap();
    tokio::spawn(async move {
        let mut socket = upgrade.await.unwrap();
        while let Some(Ok(event)) = socket.recv().await {
            match event {
                Event::Message(Message::Text(text)) if text == "deflate" => {
                    let on = socket.deflate().is_some().to_string();
                    socket.send_text(on).await.unwrap();
                }
                Event::Message(message) => {
                    if socket.send(message).await.is_err() {
                        return;
                    }
                }
                _ => {}
            }
        }
    });
    response
}

async fn start(builder: whitetext::server::Builder) -> String {
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(echo));
    format!("{addr}")
}

async fn next(socket: &mut WebSocket) -> Message {
    let event = tokio::time::timeout(LIMIT, socket.recv())
        .await
        .expect("an event in time")
        .expect("an event")
        .expect("no error");
    match event {
        Event::Message(m) => m,
        other => panic!("{other:?}"),
    }
}

async fn open(client: &Client, uri: &str, deflate: bool) -> WebSocket {
    open_with(client, uri, deflate.then(DeflateConfig::default)).await
}

async fn open_with(client: &Client, uri: &str, deflate: Option<DeflateConfig>) -> WebSocket {
    let head = RequestHead::from_uri(Method::GET, Uri::from_bytes(uri.as_bytes()).unwrap());
    let mut options = Options::default();
    if let Some(config) = deflate {
        options = options.deflate(config);
    }
    client.websocket_with(head, options).await.unwrap().0
}

/// Long and short messages both ways, and whether both ends agree that
/// compression is on.
async fn exchange(mut socket: WebSocket, on: bool) {
    assert_eq!(socket.deflate().is_some(), on);
    let long = "compress me, compress me, compress me. ".repeat(500);
    let binary: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    for _ in 0..3 {
        socket.send_text(long.clone()).await.unwrap();
        assert_eq!(next(&mut socket).await, Message::Text(long.clone()));
        socket.send_binary(binary.clone()).await.unwrap();
        assert_eq!(next(&mut socket).await, Message::Binary(binary.clone()));
        socket.send_text("hi").await.unwrap();
        assert_eq!(next(&mut socket).await, Message::Text("hi".into()));
    }
    socket.send_text("deflate").await.unwrap();
    assert_eq!(next(&mut socket).await, Message::Text(on.to_string()));
    socket.close(None).await.unwrap();
}

#[tokio::test]
async fn http1_compression() {
    let addr = start(Server::builder()).await;
    let client = Client::new();
    let socket = open(&client, &format!("ws://{addr}/deflate"), true).await;
    exchange(socket, true).await;
    // Declined by the server, or not offered.
    let socket = open(&client, &format!("ws://{addr}/plain"), true).await;
    exchange(socket, false).await;
    let socket = open(&client, &format!("ws://{addr}/deflate"), false).await;
    exchange(socket, false).await;
    // Without context takeover on either side, as the client asks.
    let mut config = DeflateConfig::default();
    config.no_context_takeover = true;
    config.peer_no_context_takeover = true;
    let socket = open_with(&client, &format!("ws://{addr}/deflate"), Some(config)).await;
    let params = *socket.deflate().unwrap();
    assert!(params.client_no_context_takeover && params.server_no_context_takeover);
    exchange(socket, true).await;
}

#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn h2c_compression() {
    let addr = start(Server::builder().extended_connect(true)).await;
    let client = Client::builder().http2_prior_knowledge(true).build();
    let socket = open(&client, &format!("ws://{addr}/deflate"), true).await;
    exchange(socket, true).await;
    let socket = open(&client, &format!("ws://{addr}/plain"), true).await;
    exchange(socket, false).await;
}

#[tokio::test]
async fn raw_peers_see_rsv1() {
    let addr = start(Server::builder()).await;
    let mut stream = TcpStream::connect(&addr).await.unwrap();
    let mut input = format!(
        "GET /deflate HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    )
    .into_bytes();
    // "Hello" compressed (RFC 7692 §7.2.3.1), masked, with RSV1: the echo
    // goes uncompressed, under the server's smallest size.
    let payload = [0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
    let key = [1, 2, 3, 4];
    input.extend([0xc1, 0x80 | payload.len() as u8]);
    input.extend(key);
    input.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    // A long text, uncompressed, which comes back compressed.
    let long = "a".repeat(100);
    input.extend([0x81, 0x80 | long.len() as u8]);
    input.extend(key);
    input.extend(long.bytes().enumerate().map(|(i, b)| b ^ key[i % 4]));
    stream.write_all(&input).await.unwrap();
    let mut got = Vec::new();
    let mut buf = [0; 1024];
    let head_end = loop {
        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            // The head, "Hello" and a short compressed frame.
            if got.len() >= end + 4 + 7 + 2 {
                break end + 4;
            }
        }
        let n = tokio::time::timeout(LIMIT, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        got.extend_from_slice(&buf[..n]);
    };
    let head = String::from_utf8_lossy(&got[..head_end]).to_lowercase();
    assert!(head.starts_with("http/1.1 101 "), "{head}");
    assert!(
        head.contains("\r\nsec-websocket-extensions: permessage-deflate\r\n"),
        "{head}"
    );
    let frames = &got[head_end..];
    assert_eq!(&frames[..7], &[0x81, 5, b'H', b'e', b'l', b'l', b'o']);
    // FIN, RSV1, text, and far fewer than 100 octets.
    assert_eq!(frames[7], 0xc1);
    assert!(frames[8] < 20, "{frames:?}");
}
