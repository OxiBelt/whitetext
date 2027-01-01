//! The WebTransport scenarios (draft-ietf-webtrans-http2-16): sessions over
//! HTTP/2 and TLS, with the peer `tests/e2e/peer/webtransport_peer.py`, an
//! implementation of its own, or with whitetext itself.
//!
//! `webtransport-server <protocol> <port>` accepts sessions at `/` from its
//! own origin and chooses the application protocol `whitetext-e2e`. It sends
//! what comes on a unidirectional stream back on one of its own, and
//! datagrams back as they are. The first byte of a bidirectional stream says
//! what it does with it: `e` sends the rest back, `r` resets it with the
//! code 42, `s` stops it with the code 43, `d` asks to end the session soon,
//! `c` closes the session with the code 9 and `bye`, and `l` sends the code
//! and message with which a client last closed a session.
//!
//! `webtransport-client <protocol> <url>` has the server do each of them. It
//! prints `PASS <check>` or `FAIL <check>: <why>` for each check.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use whitetext::client::Client;
use whitetext::webtransport::{
    Accept, AllowedOrigins, CloseReason, Config, RecvStream, SendStream, StreamError, WebTransport,
};
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, PathAndQuery, Request, RequestHead, Response,
    ResponseHead, StatusCode, Uri,
};

use crate::{strict, transport};

/// How long the client may take for a check.
const TIMEOUT: Duration = Duration::from_secs(30);
/// The application protocol.
const PROTOCOL: &str = "whitetext-e2e";
/// How much a stream carries at most, but for `e`.
const MAX_BODY: usize = 1 << 20;

type Failure = String;

/// Windows that are small next to what the client sends.
fn config() -> Config {
    let mut config = Config::default();
    config.windows.max_data = 100_000;
    config.windows.max_stream_data_uni = 20_000;
    config.windows.max_stream_data_bidi_local = 30_000;
    config.windows.max_stream_data_bidi_remote = 40_000;
    config.windows.max_streams_uni = 2;
    config.windows.max_streams_bidi = 4;
    config
}

fn failed(what: &str) -> impl Fn(whitetext::Error) -> Failure + '_ {
    move |error| format!("{what}: {error}")
}

/// The message with which a client last closed a session.
type LastClose = Arc<Mutex<String>>;

pub(crate) async fn server(protocol: &str, port: u16) -> Result<(), Failure> {
    let server = transport::server(protocol)?
        .webtransport(config())
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("listening on port {port} (webtransport)");
    let last = LastClose::default();
    server
        .serve(move |request: Request<Body>| {
            let response = answer(request, &last);
            async move { response }
        })
        .await
        .map_err(|error| format!("server failed: {error}"))
}

fn answer(request: Request<Body>, last: &LastClose) -> Response<Body> {
    if !whitetext::webtransport::is_request(&request.head) {
        return Response::new(ResponseHead::new(StatusCode::NO_CONTENT), Body::empty());
    }
    let mut accept = match Accept::read(request, &AllowedOrigins::Same) {
        Ok(accept) => accept,
        Err(refusal) => return refusal,
    };
    if accept.head().path.as_ref().map(PathAndQuery::as_str) != Some("/") {
        return Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty());
    }
    accept.choose_protocol(&[PROTOCOL]);
    let (response, upgrade) = accept.accept();
    let last = Arc::clone(last);
    tokio::spawn(async move {
        match upgrade.await {
            Ok(session) => serve(session, last).await,
            Err(error) => eprintln!("no session: {error}"),
        }
    });
    response
}

/// Serves a session until it ends.
async fn serve(session: WebTransport, last: LastClose) {
    let streams = async {
        while let Ok((send, recv)) = session.accept_bi().await {
            let (session, last) = (session.clone(), Arc::clone(&last));
            tokio::spawn(async move {
                if let Err(error) = command(&session, send, recv, &last).await {
                    eprintln!("stream: {error}");
                }
            });
        }
    };
    let one_way = async {
        while let Ok(recv) = session.accept_uni().await {
            let session = session.clone();
            tokio::spawn(async move {
                if let Ok(send) = session.open_uni().await {
                    let _ = copy(recv, send).await;
                }
            });
        }
    };
    let datagrams = async {
        while let Ok(datagram) = session.recv_datagram().await {
            let _ = session.send_datagram(&datagram).await;
        }
    };
    tokio::join!(streams, one_way, datagrams);
    if let CloseReason::Remote { code, reason } = session.closed().await {
        *last.lock().unwrap_or_else(PoisonError::into_inner) = format!("{code} {reason}");
    }
}

async fn copy(mut recv: RecvStream, mut send: SendStream) -> Result<(), std::io::Error> {
    tokio::io::copy(&mut recv, &mut send).await?;
    send.finish().map_err(std::io::Error::other)
}

async fn command(
    session: &WebTransport,
    mut send: SendStream,
    mut recv: RecvStream,
    last: &LastClose,
) -> Result<(), std::io::Error> {
    match recv.read_u8().await? {
        b'e' => return copy(recv, send).await,
        b'r' => {
            send.reset(42);
            return Ok(());
        }
        b's' => recv.stop(43),
        b'd' => session.drain(),
        b'c' => {
            session.close(9, "bye");
            return Ok(());
        }
        b'l' => {
            let last = last.lock().unwrap_or_else(PoisonError::into_inner).clone();
            send.write_all(last.as_bytes()).await?;
        }
        other => return Err(std::io::Error::other(format!("unknown command {other}"))),
    }
    send.finish().map_err(std::io::Error::other)
}

struct Peer<'a> {
    client: Client,
    url: &'a str,
}

impl Peer<'_> {
    fn request(&self, path: &str, origin: &str) -> Result<RequestHead, Failure> {
        let url = format!("{}{path}", self.url);
        let uri = Uri::from_bytes(url.as_bytes()).map_err(|_| format!("invalid URL {url}"))?;
        let mut head = RequestHead::from_uri(Method::GET, uri);
        let origin = HeaderValue::from_bytes(origin.as_bytes()).map_err(|e| e.to_string())?;
        head.headers.append(HeaderName::ORIGIN, origin);
        Ok(head)
    }

    async fn session(&self) -> Result<WebTransport, Failure> {
        let head = self.request("/", self.url)?;
        let opened = self.client.webtransport_with(head, &["other", PROTOCOL]);
        let (session, _) = opened.await.map_err(failed("no session"))?;
        if session.protocol() != Some(PROTOCOL) {
            return Err(format!("protocol {:?}", session.protocol()));
        }
        Ok(session)
    }

    /// The end of a session that the client closed reaches the server, and
    /// the client sees one that the server closed.
    async fn close(&self, session: &WebTransport) -> Result<(), Failure> {
        session.close(7, "done");
        let other = self.session().await?;
        loop {
            let last = exchange(&other, b"l").await?;
            if last == b"7 done" {
                break;
            }
            // The two sessions have a task each in the server.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = exchange(&other, b"c").await;
        match other.closed().await {
            CloseReason::Remote { code: 9, reason } if reason == "bye" => Ok(()),
            reason => Err(format!("closed with {reason:?}")),
        }
    }

    async fn refused(&self) -> Result<(), Failure> {
        for (path, origin, expected) in [
            ("/missing", self.url, StatusCode::NOT_FOUND),
            ("/", "https://other.example", StatusCode::FORBIDDEN),
        ] {
            let head = self.request(path, origin)?;
            match self.client.webtransport_with(head, &[]).await {
                Ok(_) => return Err(format!("{path} for {origin} gave a session")),
                Err(error) => match error.kind() {
                    ErrorKind::TunnelRefused(head) if head.status == expected => {}
                    _ => return Err(format!("{path} for {origin}: {error}")),
                },
            }
        }
        Ok(())
    }
}

/// Sends `data` on a stream, and reads what comes back.
async fn exchange(session: &WebTransport, data: &[u8]) -> Result<Vec<u8>, Failure> {
    let (mut send, recv) = session.open_bi().await.map_err(failed("no stream"))?;
    let write = async {
        send.write_all(data).await?;
        send.finish().map_err(std::io::Error::other)
    };
    let (written, read) = tokio::join!(write, read(recv));
    written.map_err(|error| format!("cannot write: {error}"))?;
    read
}

async fn read(recv: RecvStream) -> Result<Vec<u8>, Failure> {
    let mut data = Vec::new();
    let read = recv.take(MAX_BODY as u64).read_to_end(&mut data).await;
    read.map_err(|error| format!("cannot read: {error}"))?;
    Ok(data)
}

fn same(read: &[u8], expected: &[u8]) -> Result<(), Failure> {
    if read == expected {
        Ok(())
    } else {
        Err(format!("{} bytes, expected {}", read.len(), expected.len()))
    }
}

async fn echo(session: &WebTransport) -> Result<(), Failure> {
    same(&exchange(session, b"ehello").await?, b"hello")
}

/// Three streams at a time, of far more than the windows.
async fn bulk(session: &WebTransport) -> Result<(), Failure> {
    let text = |factor: usize| -> Vec<u8> {
        let bytes = (0..1 << 19).map(|i| u8::try_from(i * factor % 251).unwrap_or(0));
        b"e".iter().copied().chain(bytes).collect()
    };
    let texts = [text(1), text(3), text(7)];
    let [a, b, c] = &texts;
    let read = tokio::try_join!(
        exchange(session, a),
        exchange(session, b),
        exchange(session, c)
    )?;
    for (read, sent) in [read.0, read.1, read.2].iter().zip(&texts) {
        same(read, &sent[1..])?;
    }
    Ok(())
}

async fn unidirectional(session: &WebTransport) -> Result<(), Failure> {
    for number in 0..5 {
        let text = format!("stream {number} ").repeat(2000);
        let mut send = session.open_uni().await.map_err(failed("no stream"))?;
        let write = async {
            send.write_all(text.as_bytes()).await?;
            send.finish().map_err(std::io::Error::other)
        };
        let back = async {
            let recv = session
                .accept_uni()
                .await
                .map_err(failed("no stream back"))?;
            read(recv).await
        };
        let (written, back) = tokio::join!(write, back);
        written.map_err(|error| format!("cannot write: {error}"))?;
        same(&back?, text.as_bytes())?;
    }
    Ok(())
}

async fn datagrams(session: &WebTransport) -> Result<(), Failure> {
    for payload in [&b""[..], b"datagram", &[b'x'; 1200]] {
        let sent = session.send_datagram(payload).await;
        sent.map_err(failed("cannot send"))?;
        let back = session.recv_datagram().await;
        same(&back.map_err(failed("no datagram"))?, payload)?;
    }
    Ok(())
}

async fn reset(session: &WebTransport) -> Result<(), Failure> {
    let (mut send, mut recv) = session.open_bi().await.map_err(failed("no stream"))?;
    send.write_all(b"r").await.map_err(|e| e.to_string())?;
    let read = recv.read_u8().await;
    let error = read.err().ok_or("read from a stream that was reset")?;
    let code = error.get_ref().and_then(|e| e.downcast_ref());
    match code {
        Some(StreamError::Reset(42)) => Ok(()),
        _ => Err(format!("another error: {error}")),
    }
}

async fn stop(session: &WebTransport) -> Result<(), Failure> {
    let (mut send, _recv) = session.open_bi().await.map_err(failed("no stream"))?;
    send.write_all(b"s").await.map_err(|e| e.to_string())?;
    match send.stopped().await {
        Some(43) => Ok(()),
        code => Err(format!("stopped with {code:?}")),
    }
}

async fn drain(session: &WebTransport) -> Result<(), Failure> {
    let (_, ()) = tokio::join!(exchange(session, b"d"), session.draining());
    same(&exchange(session, b"eafter").await?, b"after")
}

async fn within(check: impl Future<Output = Result<(), Failure>>) -> Result<(), Failure> {
    let done = tokio::time::timeout(TIMEOUT, check).await;
    done.unwrap_or_else(|_| Err(format!("not done within {TIMEOUT:?}")))
}

pub(crate) async fn client(protocol: &str, url: &str) -> Result<(), Failure> {
    let client = transport::client(protocol)?.webtransport(config()).build();
    let peer = Peer { client, url };
    let opened = tokio::time::timeout(TIMEOUT, peer.session()).await;
    let session = &opened.unwrap_or_else(|_| Err("no session in time".into()))?;
    strict::print(vec![
        ("session", Ok(())),
        ("echo", within(echo(session)).await),
        ("bulk", within(bulk(session)).await),
        ("unidirectional", within(unidirectional(session)).await),
        ("datagrams", within(datagrams(session)).await),
        ("reset", within(reset(session)).await),
        ("stop", within(stop(session)).await),
        ("drain", within(drain(session)).await),
        ("close", within(peer.close(session)).await),
        ("refused", within(peer.refused()).await),
    ])
}
