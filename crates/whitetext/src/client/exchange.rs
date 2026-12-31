//! One request and its response, driven in a task.

use std::future::poll_fn;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use whitetext_core::{HeaderMap, Method, Request, Response, StatusCode};
use whitetext_h1::conn::ClientEvent;
use whitetext_h1::framing::{Framing, response_framing};

use super::OnInformational;
use super::pool::{Pooled, Slot};
use super::stream::Stream;
use crate::body::{Body, BodySender, Frame};
use crate::error::{Error, ErrorKind};

const BODY_CHANNEL: usize = 4;
const READ_BUF: usize = 16 * 1024;

type HeadSender = oneshot::Sender<Result<Response<Body>, Error>>;

/// Sends `request` on `pooled` and returns the response once its head
/// arrives. The task that drives the exchange returns the connection to
/// `slot` if it persists.
pub(super) async fn run(
    pooled: Pooled,
    request: Request<Body>,
    slot: Slot,
    on_informational: Option<OnInformational>,
) -> Result<Response<Body>, Error> {
    let (tx, rx) = oneshot::channel();
    tokio::spawn(drive(pooled, request, slot, tx, on_informational));
    rx.await
        .map_err(|_| Error::new(ErrorKind::ConnectionClosed))?
}

/// Like [`run`], for a request with `method` that is already sent, whole, on
/// `pooled`: only its response is missing.
#[cfg(feature = "tls")]
pub(super) async fn resume(
    pooled: Pooled,
    method: Method,
    slot: Slot,
    on_informational: Option<OnInformational>,
) -> Result<Response<Body>, Error> {
    let (tx, rx) = oneshot::channel();
    tokio::spawn(follow(pooled, method, None, slot, tx, on_informational));
    rx.await
        .map_err(|_| Error::new(ErrorKind::ConnectionClosed))?
}

/// Whether `error` means that no final response arrived, so that an upload
/// can be resumed, or a request with an idempotency key sent again.
#[cfg(any(feature = "resumable-upload", feature = "idempotency-key"))]
pub(super) fn is_interruption(error: &Error) -> bool {
    match error.kind() {
        ErrorKind::Io(_)
        | ErrorKind::Http1(_)
        | ErrorKind::ConnectionClosed
        | ErrorKind::Timeout
        | ErrorKind::BodyIncomplete => true,
        #[cfg(feature = "h2")]
        ErrorKind::Http2(_) | ErrorKind::Http2Stream(_) | ErrorKind::Http2Send(_) => true,
        _ => false,
    }
}

/// Whether `error` means that a pooled connection was closed by the server
/// before it answered, so that the request can be sent again.
pub(super) fn is_stale(error: &Error) -> bool {
    match error.kind() {
        ErrorKind::ConnectionClosed => true,
        ErrorKind::Http1(error) => error.kind() == whitetext_h1::ErrorKind::UnexpectedEof,
        ErrorKind::Io(error) => matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
        ),
        _ => false,
    }
}

struct Exchange {
    pooled: Pooled,
    method: Method,
    head_tx: Option<HeadSender>,
    on_informational: Option<OnInformational>,
    request_body: Option<Body>,
    response_body: Option<BodySender>,
    pending: Option<Pending>,
    response_done: bool,
    read_buf: Vec<u8>,
    /// Output of the connection not yet written to the transport. It is
    /// written while the response is read, so that a server that answers
    /// while the request is still being sent, and waits for its response
    /// to be read, cannot stall both sides (RFC 10036, incremental
    /// delivery in both directions).
    out: Output,
}

/// Output on its way to the transport.
#[derive(Default)]
struct Output {
    buf: Vec<u8>,
    /// How much of `buf` is already written.
    sent: usize,
    /// Whether the transport may still hold what was written: a TLS stream
    /// does until it is flushed.
    needs_flush: bool,
    /// Why writing failed. The request ends there, but the server may have
    /// answered before it closed the connection, so reading goes on.
    failed: Option<std::io::Error>,
    /// Whether reading goes first the next time both are possible.
    read_first: bool,
}

impl Output {
    /// Gives the rest of the request up.
    fn fail(&mut self, error: std::io::Error) {
        self.buf.clear();
        self.sent = 0;
        self.needs_flush = false;
        self.failed = Some(error);
    }

    /// Whether everything was written and flushed.
    fn is_done(&self) -> bool {
        self.buf.is_empty() && !self.needs_flush
    }

    fn push(&mut self, output: Vec<u8>) {
        if self.buf.is_empty() {
            self.buf = output;
        } else {
            self.buf.extend_from_slice(&output);
        }
    }

    /// Writes some of the output, or flushes `io` once all of it is
    /// written.
    fn poll(&mut self, io: &mut Stream, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let io = Pin::new(io);
        if self.buf.is_empty() {
            return io.poll_flush(cx).map_ok(|()| self.needs_flush = false);
        }
        io.poll_write(cx, &self.buf[self.sent..]).map(|written| {
            match written? {
                0 => return Err(std::io::ErrorKind::WriteZero.into()),
                n => self.sent += n,
            }
            self.needs_flush = true;
            if self.sent == self.buf.len() {
                self.buf.clear();
                self.sent = 0;
            }
            Ok(())
        })
    }
}

enum Pending {
    Data(Vec<u8>),
    End(HeaderMap),
}

enum Woke {
    RequestFrame(Option<Result<Frame, Error>>),
    Room(bool),
    Read(std::io::Result<usize>),
    Wrote(std::io::Result<()>),
    /// The caller dropped the response future or the response body.
    Abandoned,
}

async fn drive(
    mut pooled: Pooled,
    request: Request<Body>,
    slot: Slot,
    head_tx: HeadSender,
    on_informational: Option<OnInformational>,
) {
    let (mut head, body) = request.into_parts();
    let method = head.method.clone();
    pooled.io.authorize(&mut head);
    if let Err(error) = pooled.conn.send_request(head) {
        let _ = head_tx.send(Err(error.into()));
        return;
    }
    // An empty body ends with the head, before the response can arrive.
    let request_body = if body.is_empty() {
        if let Err(error) = pooled.conn.finish(&HeaderMap::new()) {
            let _ = head_tx.send(Err(error.into()));
            return;
        }
        None
    } else {
        Some(body)
    };
    follow(
        pooled,
        method,
        request_body,
        slot,
        head_tx,
        on_informational,
    )
    .await;
}

/// Drives an exchange whose request head went to the connection: sends
/// `request_body`, if there is one, and takes the response.
async fn follow(
    pooled: Pooled,
    method: Method,
    request_body: Option<Body>,
    slot: Slot,
    head_tx: HeadSender,
    on_informational: Option<OnInformational>,
) {
    let mut exchange = Exchange {
        pooled,
        method,
        head_tx: Some(head_tx),
        on_informational,
        request_body,
        response_body: None,
        pending: None,
        response_done: false,
        read_buf: vec![0; READ_BUF],
        out: Output::default(),
    };
    match exchange.run().await {
        Ok(true) => slot.put(exchange.pooled),
        Ok(false) => {}
        Err(error) => {
            // Without an answer, a connection that broke while writing
            // tells more than its end.
            let first = exchange.out.failed.take();
            exchange.fail(match first {
                Some(first) if exchange.head_tx.is_some() && is_stale(&error) => first.into(),
                _ => error,
            });
        }
    }
}

impl Exchange {
    /// Drives the exchange; `Ok(true)` when the connection can be reused.
    async fn run(&mut self) -> Result<bool, Error> {
        loop {
            if self.pooled.conn.has_output() {
                let output = self.pooled.conn.take_output();
                if self.out.failed.is_none() {
                    self.out.push(output);
                }
            }
            if self.response_done {
                if self.request_body.is_some() || self.out.failed.is_some() {
                    // The server answered before the request body was
                    // sent: the rest is not sent and the connection is
                    // not reused.
                    return Ok(false);
                }
                if !self.write_output().await? {
                    // The request's end did not fit in the transport: the
                    // caller already has the whole response and nothing
                    // could bound a wait for a peer that stopped reading,
                    // so the connection is dropped instead.
                    return Ok(false);
                }
                return Ok(self.pooled.conn.is_ready());
            }
            if self.pooled.conn.is_closed() || self.pooled.conn.is_upgraded() {
                // Output left for a connection that ends is not sent.
                if self.pending.is_some() {
                    // The end of a close-delimited body still has to reach
                    // the reader.
                    self.wait_for_room().await?;
                    continue;
                }
                if self.head_tx.is_some() || self.response_body.is_some() {
                    return Err(ErrorKind::ConnectionClosed.into());
                }
                return Ok(false);
            }
            self.process_events()?;
            if self
                .head_tx
                .as_ref()
                .is_some_and(oneshot::Sender::is_closed)
            {
                // The caller gave up on the response.
                return Ok(false);
            }
            if self.response_done || self.pooled.conn.has_output() {
                continue;
            }
            self.wait().await?;
        }
    }

    /// Writes the rest of the output, once the response was read, as far
    /// as the transport takes it without waiting; `Ok(false)` when some is
    /// left.
    async fn write_output(&mut self) -> Result<bool, Error> {
        // Outside Tokio's budget, which may be used up: only the transport
        // decides.
        tokio::task::unconstrained(poll_fn(|cx| {
            while !self.out.is_done() {
                match self.out.poll(&mut self.pooled.io, cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                    Poll::Pending => return Poll::Ready(Ok(false)),
                }
            }
            Poll::Ready(Ok(true))
        }))
        .await
    }

    fn process_events(&mut self) -> Result<(), Error> {
        while self.pending.is_none() && !self.response_done {
            let Some(event) = self.pooled.conn.poll_event()? else {
                return Ok(());
            };
            match event {
                ClientEvent::Informational(head) => {
                    if let Some(on_informational) = &self.on_informational
                        && self.head_tx.as_ref().is_some_and(|tx| !tx.is_closed())
                    {
                        on_informational(head);
                    }
                }
                ClientEvent::Response(head) => {
                    let switched = head.status == StatusCode::SWITCHING_PROTOCOLS
                        || (self.method == Method::CONNECT && head.status.is_success());
                    let length = match response_framing(&self.method, &head) {
                        Ok(Framing::Length(n)) => Some(n),
                        Ok(Framing::Empty) => Some(0),
                        _ => None,
                    };
                    let mut body = if switched {
                        // Protocol switches are not supported by the
                        // high-level client: the connection is dropped.
                        self.response_done = true;
                        self.request_body = None;
                        Body::empty()
                    } else {
                        let (sender, body) = Body::channel_with_length(BODY_CHANNEL, length);
                        self.response_body = Some(sender);
                        body
                    };
                    self.pooled.io.mark(&mut body);
                    if let Some(head_tx) = self.head_tx.take() {
                        let _ = head_tx.send(Ok(Response::new(head, body)));
                    }
                }
                ClientEvent::Data(data) => self.pending = Some(Pending::Data(data)),
                ClientEvent::End(trailers) => self.pending = Some(Pending::End(trailers)),
            }
            if !self.deliver_ready() {
                return Err(ErrorKind::BodyIncomplete.into());
            }
        }
        Ok(())
    }

    /// Delivers the pending piece of the response body if its channel has
    /// room. `false` when the caller dropped the body.
    fn deliver_ready(&mut self) -> bool {
        let Some(pending) = self.pending.take() else {
            return true;
        };
        let Some(sender) = &self.response_body else {
            return true;
        };
        let ended = match sender.channel_sender().try_reserve() {
            Ok(permit) => match pending {
                Pending::Data(data) => {
                    permit.send(Ok(Frame::Data(data)));
                    false
                }
                Pending::End(trailers) => {
                    if !trailers.is_empty() {
                        permit.send(Ok(Frame::Trailers(trailers)));
                    }
                    true
                }
            },
            Err(tokio::sync::mpsc::error::TrySendError::Full(())) => {
                self.pending = Some(pending);
                return true;
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(())) => return false,
        };
        if ended {
            self.response_done = true;
            if let Some(sender) = self.response_body.take() {
                sender.finish();
            }
        }
        true
    }

    async fn wait_for_room(&mut self) -> Result<(), Error> {
        let room = match &self.response_body {
            Some(sender) => sender.channel_sender().reserve().await.is_ok(),
            None => false,
        };
        if !room || !self.deliver_ready() {
            return Err(ErrorKind::BodyIncomplete.into());
        }
        Ok(())
    }

    async fn wait(&mut self) -> Result<(), Error> {
        // The next piece of the request body is taken only once the last
        // one was written, which bounds the output held here.
        let writing = !self.out.is_done();
        let sending = self.request_body.is_some() && self.out.buf.is_empty();
        let has_pending = self.pending.is_some();
        let reading = self.pooled.conn.wants_read() && !has_pending;
        let has_head_tx = self.head_tx.is_some();
        let has_response_body = self.response_body.is_some();
        let woke = {
            let head_tx = &mut self.head_tx;
            let request_body = &mut self.request_body;
            let response_body = &self.response_body;
            let (io, out) = (&mut self.pooled.io, &mut self.out);
            let read_buf = &mut self.read_buf;
            tokio::select! {
                // One transport, so one branch for both directions.
                moved = poll_fn(|cx| {
                    // They take turns, so that neither holds up the other.
                    let read_first = out.read_first;
                    for read in [read_first, !read_first] {
                        if read && reading {
                            let mut buf = ReadBuf::new(read_buf);
                            if let Poll::Ready(read) = Pin::new(&mut *io).poll_read(cx, &mut buf) {
                                out.read_first = false;
                                let read = read.map(|()| buf.filled().len());
                                return Poll::Ready(Woke::Read(read));
                            }
                        } else if !read
                            && writing
                            && let Poll::Ready(written) = out.poll(io, cx)
                        {
                            out.read_first = true;
                            return Poll::Ready(Woke::Wrote(written));
                        }
                    }
                    Poll::Pending
                }), if writing || reading => moved,
                frame = async {
                    match request_body {
                        Some(body) => body.frame().await,
                        None => None,
                    }
                }, if sending => Woke::RequestFrame(frame),
                room = async {
                    match response_body {
                        Some(sender) => sender.channel_sender().reserve().await.is_ok(),
                        None => false,
                    }
                }, if has_pending => Woke::Room(room),
                () = async {
                    match head_tx {
                        Some(head_tx) => head_tx.closed().await,
                        None => std::future::pending().await,
                    }
                }, if has_head_tx => Woke::Abandoned,
                () = async {
                    match response_body {
                        Some(sender) => sender.channel_sender().closed().await,
                        None => std::future::pending().await,
                    }
                }, if has_response_body && !has_pending => Woke::Abandoned,
            }
        };
        match woke {
            Woke::RequestFrame(Some(Ok(Frame::Data(data)))) => {
                self.pooled.conn.send_data(&data)?;
            }
            Woke::RequestFrame(Some(Ok(Frame::Trailers(trailers)))) => {
                self.request_body = None;
                self.pooled.conn.finish(&trailers)?;
            }
            Woke::RequestFrame(None) => {
                self.request_body = None;
                self.pooled.conn.finish(&HeaderMap::new())?;
            }
            Woke::RequestFrame(Some(Err(error))) => return Err(error.of_request_body()),
            Woke::Room(true) => {
                if !self.deliver_ready() {
                    return Err(ErrorKind::BodyIncomplete.into());
                }
            }
            Woke::Room(false) => return Err(ErrorKind::BodyIncomplete.into()),
            Woke::Abandoned => {
                self.pooled.conn.close();
                self.head_tx = None;
                self.response_body = None;
            }
            Woke::Wrote(Ok(())) => {}
            Woke::Wrote(Err(error)) => {
                self.request_body = None;
                self.out.fail(error);
            }
            Woke::Read(read) => match read? {
                0 => self.pooled.conn.receive_eof(),
                n => self.pooled.conn.receive(&self.read_buf[..n]),
            },
        }
        Ok(())
    }

    /// Reports `error` to whoever waits for the response, and drops the
    /// connection.
    fn fail(&mut self, error: Error) {
        if let Some(head_tx) = self.head_tx.take() {
            let _ = head_tx.send(Err(error));
        } else if let Some(sender) = self.response_body.take() {
            sender.fail(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use whitetext_core::{RequestHead, Uri};

    use super::*;
    use crate::client::Client;

    /// Runs a request on a connection that takes no output, whose server
    /// sends `answer` a little later.
    async fn unwritable(answer: &'static [u8]) -> Result<Response<Body>, Error> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut io = TcpStream::connect(addr).await.unwrap();
        io.shutdown().await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            server.write_all(answer).await.unwrap();
            server.shutdown().await.unwrap();
            let _ = server.read(&mut [0; 16]).await;
        });
        let client = Client::new();
        let key = crate::client::Key::new(false, addr.ip().to_string(), addr.port());
        let uri = Uri::from_bytes(format!("http://{addr}/").as_bytes()).unwrap();
        let mut head = RequestHead::from_uri(Method::POST, uri);
        let body = Body::from("content");
        client.prepare(&mut head, &body).unwrap();
        run(
            client.inner.pooled(Stream::Tcp(io)),
            Request::new(head, body),
            client.pool_slot(&key),
            None,
        )
        .await
    }

    #[tokio::test]
    async fn responses_are_read_after_a_write_error() {
        let answer = b"HTTP/1.1 413 Too Large\r\nContent-Length: 2\r\n\r\nno";
        let response = unwritable(answer).await.unwrap();
        assert_eq!(response.status().as_u16(), 413);
        assert_eq!(response.body.collect().await.unwrap(), b"no");
        // Without a response the write error is reported, and an invalid
        // one is an error of its own.
        let error = unwritable(b"").await.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::Io(_)), "{error}");
        let error = unwritable(b"nonsense\r\n\r\n").await.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::Http1(_)), "{error}");
    }
}
