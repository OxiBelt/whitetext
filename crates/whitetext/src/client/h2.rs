//! HTTP/2, over cleartext (`h2c`) with prior knowledge or over TLS (`h2`):
//! one connection per host, shared by concurrent requests.
//!
//! A connection runs in a task of its own, which takes requests through a
//! channel. The task polls the transport, the request bodies and the
//! callers together, and moves what became ready through the sans-I/O
//! `whitetext_h2::Connection`. Requests beyond the server's concurrency
//! limit wait in the task until a stream closes.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, Sleep, sleep_until};
use whitetext_core::{HeaderMap, HeaderName, Method, RequestHead, Response, ResponseHead};
use whitetext_h2::frame::{ErrorCode, StreamId};
use whitetext_h2::{Connection, Event, SendError};

use super::OnInformational;
use super::pool::Key;
use super::stream::Stream;
#[cfg(feature = "tls")]
use super::tls::Reach;
use crate::body::Body;
use crate::error::{Error, ErrorKind};
use crate::http2::{self, BODY_CHANNEL, Inbox, Outbox, Pushed, Transport};

/// A connection that takes requests.
#[derive(Clone, Debug)]
pub(super) struct Live {
    /// Takes requests to the connection task, which ends without one.
    tx: mpsc::Sender<Command>,
    /// Which origins it can be used for, if several can be.
    #[cfg(feature = "tls")]
    pub(super) reach: Option<Arc<Reach>>,
}

impl Live {
    pub(super) fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// Whether it takes requests for `key`, which it was opened for or
    /// which joined it.
    #[cfg(feature = "tls")]
    pub(super) fn takes(&self, key: &Key) -> bool {
        !self.is_closed() && self.reach.as_ref().is_none_or(|reach| reach.allows(key))
    }

    /// Whether requests for `key` share it with those of the origin it was
    /// opened for.
    #[cfg(feature = "tls")]
    pub(super) fn is_shared_by(&self, key: &Key) -> bool {
        self.reach.as_ref().is_some_and(|reach| reach.own() != key)
    }
}

/// The connections of a client by what they are used for.
pub(super) type Map = HashMap<Key, Live>;

type Reply = oneshot::Sender<Outcome>;
/// The connections of a client, for the task of one of them.
#[cfg(feature = "tls")]
pub(super) type WeakMap = std::sync::Weak<Mutex<Map>>;
type Pump = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Requests queued for a connection task.
const COMMANDS: usize = 64;
/// How many connections a request tries when they close before taking it.
const ATTEMPTS: usize = 3;
/// In-memory request bodies up to this size are copied, to send the
/// request again if the server refuses its stream unprocessed.
const RETRY_COPY: u64 = 64 * 1024;

/// A request for a connection task.
pub(super) struct Command {
    head: RequestHead,
    body: Body,
    reply: Reply,
    on_informational: Option<OnInformational>,
    /// The origin of the request, if it is not that of the connection.
    #[cfg(all(feature = "alt-svc", feature = "tls"))]
    origin: Option<String>,
}

/// A request without content that a new connection was opened with.
#[cfg(feature = "tls")]
pub(super) struct First {
    /// The connection, whose output so far was sent.
    pub(super) conn: Connection,
    pub(super) id: StreamId,
    /// Whether the response has no content whatever it says.
    pub(super) no_content: bool,
    pub(super) on_informational: Option<OnInformational>,
}

/// What became of a request.
#[cfg_attr(feature = "tls", derive(Debug))]
pub(super) enum Outcome {
    Done(Result<Response<Body>, Error>),
    /// The connection closed before the request went out: it can go to
    /// another connection as it is.
    Unsent(RequestHead, Body),
}

/// How to open a connection.
#[derive(Clone, Debug)]
pub(super) struct Connector {
    pub(super) connect_timeout: Option<Duration>,
    pub(super) dial: super::dial::Dial,
    pub(super) config: whitetext_h2::Config,
    pub(super) idle_timeout: Duration,
    /// Where alternative services that `ALTSVC` frames advertise go.
    #[cfg(feature = "alt-svc")]
    pub(super) alt_svc: Arc<super::alt_svc::Known>,
    /// The settings of WebTransport sessions.
    #[cfg(feature = "webtransport")]
    pub(super) webtransport: whitetext_core::webtransport::Config,
}

/// The HTTP/2 connections of a client, one per host, or fewer when hosts
/// share them.
#[derive(Debug, Default)]
pub(super) struct Connections {
    live: Arc<Mutex<Map>>,
}

impl Connections {
    /// Sends `head` and `body` on the connection to `key`, opening one when
    /// there is none or it is closing, and returns the response once its
    /// head arrives. A request that the server refused unprocessed is sent
    /// once more if its body is small and in memory.
    pub(super) async fn send(
        &self,
        key: &Key,
        head: RequestHead,
        body: Body,
        connector: &Connector,
        on_informational: Option<OnInformational>,
    ) -> Result<Response<Body>, Error> {
        let copy = copy(&head, &body);
        match self
            .send_once(key, head, body, connector, on_informational.clone())
            .await
        {
            Err(error) if is_refused(&error) => match copy {
                Some((head, body)) => {
                    self.send_once(key, head, body, connector, on_informational)
                        .await
                }
                None => Err(error),
            },
            result => result,
        }
    }

    async fn send_once(
        &self,
        key: &Key,
        mut head: RequestHead,
        mut body: Body,
        connector: &Connector,
        on_informational: Option<OnInformational>,
    ) -> Result<Response<Body>, Error> {
        for _ in 0..ATTEMPTS {
            let live = self.connection(key, connector);
            match self
                .send_on(key, &live, head, body, on_informational.clone())
                .await
            {
                Outcome::Done(result) => return result,
                Outcome::Unsent(unsent_head, unsent_body) => {
                    (head, body) = (unsent_head, unsent_body);
                }
            }
        }
        Err(refused())
    }

    /// Sends `head` and `body` on the connection `live` to `key`, which is
    /// forgotten if it takes no more requests.
    pub(super) async fn send_on(
        &self,
        key: &Key,
        live: &Live,
        head: RequestHead,
        body: Body,
        on_informational: Option<OnInformational>,
    ) -> Outcome {
        let (reply, outcome) = oneshot::channel();
        let command = Command {
            head,
            body,
            reply,
            on_informational,
            #[cfg(all(feature = "alt-svc", feature = "tls"))]
            origin: live.is_shared_by(key).then(|| key.origin()),
        };
        if let Err(mpsc::error::SendError(command)) = live.tx.send(command).await {
            self.forget(key, live);
            return Outcome::Unsent(command.head, command.body);
        }
        match outcome.await {
            Ok(Outcome::Unsent(head, body)) => {
                self.forget(key, live);
                Outcome::Unsent(head, body)
            }
            Ok(done) => done,
            Err(_) => Outcome::Done(Err(Error::new(ErrorKind::ConnectionClosed))),
        }
    }

    /// The connection to `key` that takes requests, if there is one.
    #[cfg(feature = "tls")]
    pub(super) fn live(&self, key: &Key) -> Option<Live> {
        self.lock().get(key).filter(|live| live.takes(key)).cloned()
    }

    /// Makes `io`, on which HTTP/2 was negotiated, the connection to `key`,
    /// unless there is one of its own that takes requests: `io` is closed
    /// then. If it already carries a request, `first`, the connection and
    /// the outcome of that are returned.
    #[cfg(feature = "tls")]
    pub(super) fn adopt(
        &self,
        key: &Key,
        io: Stream,
        connector: Connector,
        reach: Option<Arc<Reach>>,
        first: Option<First>,
    ) -> Option<(Live, oneshot::Receiver<Outcome>)> {
        let mut map = self.lock();
        let own = |live: &Live| live.takes(key) && !live.is_shared_by(key);
        if map.get(key).is_some_and(own) {
            return None;
        }
        map.retain(|_, live| !live.is_closed());
        let (tx, rx) = mpsc::channel(COMMANDS);
        let others = reach
            .clone()
            .map(|reach| (Arc::downgrade(&self.live), reach));
        let live = Live { tx, reach };
        map.insert(key.clone(), live.clone());
        let (conn, streams, outcome) = match first {
            Some(first) => {
                let (reply, outcome) = oneshot::channel();
                let exchange = Exchange {
                    reply: Some(reply),
                    response: None,
                    body: None,
                    pump: None,
                    no_content: first.no_content,
                    connect: false,
                    failed: None,
                    on_informational: first.on_informational,
                    #[cfg(all(feature = "alt-svc", feature = "tls"))]
                    origin: None,
                };
                let streams = BTreeMap::from([(first.id, exchange)]);
                (first.conn, streams, Some(outcome))
            }
            None => (
                Connection::client(connector.config.clone()),
                BTreeMap::new(),
                None,
            ),
        };
        let open = (conn, streams);
        tokio::spawn(drive(key.clone(), connector, io, rx, open, others));
        outcome.map(|outcome| (live, outcome))
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, Map> {
        lock(&self.live)
    }

    /// The connection to `key` that takes requests, started when there is
    /// none: requests sent meanwhile wait for it to connect, so there is
    /// one connection per host (RFC 9113 §9.1).
    fn connection(&self, key: &Key, connector: &Connector) -> Live {
        let mut map = self.lock();
        if let Some(live) = map.get(key)
            && !live.is_closed()
        {
            return live.clone();
        }
        map.retain(|_, live| !live.is_closed());
        let (tx, rx) = mpsc::channel(COMMANDS);
        let live = Live {
            tx,
            #[cfg(feature = "tls")]
            reach: None,
        };
        map.insert(key.clone(), live.clone());
        tokio::spawn(start(key.clone(), connector.clone(), rx));
        live
    }

    /// Forgets the connection to `key` if it is still `live`.
    pub(super) fn forget(&self, key: &Key, live: &Live) {
        let mut map = self.lock();
        if map.get(key).is_some_and(|l| l.tx.same_channel(&live.tx)) {
            map.remove(key);
        }
    }
}

pub(super) fn lock(map: &Mutex<Map>) -> MutexGuard<'_, Map> {
    map.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the driver of a connection that origins can share knows of the
/// others: the connections of the client, and its own part.
#[cfg(feature = "tls")]
type Others = Option<(WeakMap, Arc<Reach>)>;
#[cfg(not(feature = "tls"))]
#[derive(Default)]
struct Others;

/// Connects, then drives the connection; requests that came meanwhile
/// fail with the connection error.
async fn start(key: Key, connector: Connector, mut commands: mpsc::Receiver<Command>) {
    let connect = connector.dial.connect(key.address());
    let io = match connector.connect_timeout {
        Some(timeout) => match tokio::time::timeout(timeout, connect).await {
            Ok(io) => io.map_err(Error::from),
            Err(_) => Err(Error::new(ErrorKind::Timeout)),
        },
        None => connect.await.map_err(Error::from),
    };
    let io = match io {
        Ok(io) => io,
        Err(error) => {
            commands.close();
            while let Ok(command) = commands.try_recv() {
                let _ = command.reply.send(Outcome::Done(Err(copy_error(&error))));
            }
            return;
        }
    };
    let _ = io.set_nodelay(true);
    let conn = Connection::client(connector.config.clone());
    let open = (conn, BTreeMap::new());
    let io = Stream::Tcp(io);
    drive(key, connector, io, commands, open, Default::default()).await;
}

/// Drives a connection, on which streams are open.
async fn drive(
    key: Key,
    connector: Connector,
    io: Stream,
    commands: mpsc::Receiver<Command>,
    (conn, streams): (Connection, BTreeMap<StreamId, Exchange>),
    others: Others,
) {
    #[cfg(not(feature = "alt-svc"))]
    let _ = key;
    #[cfg(not(any(
        all(feature = "origin-frame", feature = "tls"),
        feature = "secondary-certificates"
    )))]
    let _ = others;
    #[cfg(all(feature = "alt-svc", feature = "tls"))]
    let known = Arc::clone(&connector.alt_svc);
    let mut driver = Driver {
        #[cfg(feature = "alt-svc")]
        alt_svc: (connector.alt_svc, key.origin()),
        #[cfg(any(
            all(feature = "origin-frame", feature = "tls"),
            feature = "secondary-certificates"
        ))]
        others,
        transport: Transport::new(io),
        conn,
        commands,
        waiting: VecDeque::new(),
        streams,
        idle_timeout: connector.idle_timeout,
        idle: None,
        closing: false,
        useless: true,
        #[cfg(feature = "webtransport")]
        webtransport: crate::webtransport::Carrier::new(connector.webtransport),
    };
    driver.run().await;
    // An alternative service that ends its connections before they answer
    // anything does not work, whether a request was waiting or not.
    #[cfg(all(feature = "alt-svc", feature = "tls"))]
    if driver.useless {
        known.failed(&key);
    }
    #[cfg(not(all(feature = "alt-svc", feature = "tls")))]
    let _ = (key, driver.useless);
}

/// Closes a connection whose TLS parameters HTTP/2 prohibits, telling the
/// server why (RFC 9113 §9.2).
#[cfg(feature = "tls")]
pub(super) async fn refuse(io: Stream) {
    let mut conn = Connection::client(whitetext_h2::Config::default());
    conn.abort(ErrorCode::INADEQUATE_SECURITY, "TLS parameters");
    let _ = Transport::new(io).close(&mut conn, false).await;
}

/// What it takes to send a request again if the server refuses its stream:
/// only a small body held in memory is kept.
pub(super) fn copy(head: &RequestHead, body: &Body) -> Option<(RequestHead, Body)> {
    if body.length().is_none_or(|n| n > RETRY_COPY) {
        return None;
    }
    Some((head.clone(), body.try_clone()?))
}

/// The error of a request the server did not process, which can be sent
/// again (RFC 9113 §8.7).
pub(super) fn refused() -> Error {
    http2::reset_error(ErrorCode::REFUSED_STREAM)
}

/// Whether `error` means the request was not processed.
pub(super) fn is_refused(error: &Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::Http2Stream(code) if *code == ErrorCode::REFUSED_STREAM
    )
}

/// An error like `error`, for each request it ends.
pub(super) fn copy_error(error: &Error) -> Error {
    match error.kind() {
        ErrorKind::Http2(error) => Error::new(ErrorKind::Http2(error.clone())),
        ErrorKind::Io(error) => Error::new(ErrorKind::Io(std::io::Error::new(
            error.kind(),
            error.to_string(),
        ))),
        #[cfg(feature = "tls")]
        ErrorKind::Tls(error) => Error::new(ErrorKind::Tls(error.clone())),
        ErrorKind::InvalidUri => Error::new(ErrorKind::InvalidUri),
        ErrorKind::Timeout => Error::new(ErrorKind::Timeout),
        _ => Error::new(ErrorKind::ConnectionClosed),
    }
}

/// One request and its response on a stream.
struct Exchange {
    /// Whoever waits for the response head.
    reply: Option<Reply>,
    response: Option<Inbox>,
    /// The request body, fed by `pump`.
    body: Option<Outbox>,
    pump: Option<Pump>,
    /// Whether the response has no content whatever it says.
    no_content: bool,
    /// Whether the request is a `CONNECT`, whose 2xx response carries a
    /// tunnel rather than content.
    connect: bool,
    /// Why the request body failed, for `advance` to act on.
    failed: Option<Error>,
    /// Where interim responses go.
    on_informational: Option<OnInformational>,
    /// The origin of the request, if it is not that of the connection.
    #[cfg(all(feature = "alt-svc", feature = "tls"))]
    origin: Option<String>,
}

struct Driver {
    transport: Transport<Stream>,
    conn: Connection,
    commands: mpsc::Receiver<Command>,
    /// Requests waiting for a stream.
    waiting: VecDeque<Command>,
    streams: BTreeMap<StreamId, Exchange>,
    idle_timeout: Duration,
    idle: Option<Pin<Box<Sleep>>>,
    /// Whether new requests are refused: the connection is closing.
    closing: bool,
    /// Whether the server answered no request, and it was not this side
    /// that closed the connection.
    useless: bool,
    /// The client's alternative services, and the origin of this
    /// connection.
    #[cfg(feature = "alt-svc")]
    alt_svc: (Arc<super::alt_svc::Known>, String),
    #[cfg(any(
        all(feature = "origin-frame", feature = "tls"),
        feature = "secondary-certificates"
    ))]
    others: Others,
    #[cfg(feature = "webtransport")]
    webtransport: crate::webtransport::Carrier,
}

impl Driver {
    async fn run(&mut self) {
        loop {
            self.process_events();
            self.open_streams();
            self.advance();
            if self.conn.is_closed() || self.transport.is_read_closed() {
                return self.finish(None).await;
            }
            if self.closing && self.streams.is_empty() && self.waiting.is_empty() {
                let _ = self.conn.go_away();
                return self.finish(None).await;
            }
            self.update_idle();
            if let Err(error) = poll_fn(|cx| self.poll(cx)).await {
                return self.finish(Some(error)).await;
            }
        }
    }

    /// Ends the connection: requests not sent go elsewhere, responses in
    /// progress fail, and complete responses are still delivered.
    async fn finish(&mut self, error: Option<Error>) {
        self.stop_taking();
        let error = match (error, self.conn.error()) {
            (Some(error), _) => error,
            (None, Some(error)) if error.code != ErrorCode::NO_ERROR => {
                Error::new(ErrorKind::Http2(error.clone()))
            }
            _ => Error::new(ErrorKind::ConnectionClosed),
        };
        let mut complete = BTreeMap::new();
        for (id, mut exchange) in std::mem::take(&mut self.streams) {
            match exchange.response.take() {
                Some(inbox) if inbox.has_ended() => {
                    complete.insert(id, inbox);
                }
                response => {
                    exchange.response = response;
                    fail_exchange(&mut exchange, copy_error(&error));
                }
            }
        }
        if !self.conn.is_closed() {
            self.conn.abort(ErrorCode::NO_ERROR, "closing");
        }
        let _ = self.transport.close(&mut self.conn, false).await;
        // The rest of complete responses goes to their readers.
        let conn = &mut self.conn;
        poll_fn(|cx| {
            complete.retain(|&id, inbox| {
                while inbox.deliver(conn, id) | inbox.poll_room(conn, id, cx) {}
                !inbox.is_done()
            });
            if complete.is_empty() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }

    /// Takes no new request: those queued or waiting go to another
    /// connection.
    fn stop_taking(&mut self) {
        self.closing = true;
        self.commands.close();
        while let Ok(command) = self.commands.try_recv() {
            self.waiting.push_back(command);
        }
        for command in self.waiting.drain(..) {
            let _ = command
                .reply
                .send(Outcome::Unsent(command.head, command.body));
        }
    }

    fn process_events(&mut self) {
        while let Some(event) = self.conn.poll_event() {
            match event {
                Event::Informational { stream_id, head } => {
                    if let Some(Exchange {
                        reply: Some(reply),
                        on_informational: Some(on_informational),
                        ..
                    }) = self.streams.get(&stream_id)
                        && !reply.is_closed()
                    {
                        on_informational(head);
                    }
                }
                Event::Response {
                    stream_id,
                    head,
                    end_stream,
                } => self.on_response(stream_id, head, end_stream),
                Event::Data {
                    stream_id,
                    data,
                    end_stream,
                } => match self.streams.get_mut(&stream_id) {
                    Some(Exchange {
                        response: Some(inbox),
                        ..
                    }) => inbox.push(data, end_stream),
                    _ => self.conn.release_capacity(stream_id, data.len()),
                },
                Event::Trailers {
                    stream_id,
                    trailers,
                } => {
                    if let Some(Exchange {
                        response: Some(inbox),
                        ..
                    }) = self.streams.get_mut(&stream_id)
                    {
                        inbox.push_end(trailers);
                    }
                }
                Event::Reset {
                    stream_id,
                    error_code,
                    ..
                } => self.on_reset(stream_id, error_code),
                // New requests go to a new connection.
                Event::GoAway { .. } => {
                    #[cfg(feature = "webtransport")]
                    self.webtransport.on_goaway();
                    self.stop_taking();
                }
                // On a stream, the frame is for the origin of its request.
                // On stream 0, only the origin that the connection was
                // opened for is taken: a cleartext connection is
                // authoritative for no other (RFC 7838 §4, RFC 9110
                // §4.3.2), and for one over TLS the frames on streams do.
                #[cfg(feature = "alt-svc")]
                Event::AltSvc {
                    stream_id,
                    origin,
                    alt_svc,
                } => {
                    let (known, own) = &self.alt_svc;
                    if stream_id.is_zero() {
                        if origin.as_ref() == Some(own) {
                            known.record(own, &alt_svc);
                        }
                    } else if let Some(exchange) = self.streams.get(&stream_id) {
                        #[cfg(feature = "tls")]
                        let own = exchange.origin.as_ref().unwrap_or(own);
                        #[cfg(not(feature = "tls"))]
                        let _ = exchange;
                        known.record(own, &alt_svc);
                    }
                }
                #[cfg(feature = "secondary-certificates")]
                Event::ServerCertificate { authenticator } => {
                    if let Some((map, reach)) = &self.others {
                        let io = self.transport.get_mut();
                        reach.certify(&authenticator, io, &mut self.conn, map);
                    }
                }
                #[cfg(all(feature = "origin-frame", feature = "tls"))]
                Event::OriginSetChanged => {
                    if let (Some((map, reach)), Some(set)) = (&self.others, self.conn.origin_set())
                    {
                        reach.update(set);
                        if let Some(map) = map.upgrade() {
                            reach.replace(&map);
                        }
                        // An alternative service that is not for its origin
                        // (RFC 8336 §2.3).
                        #[cfg(feature = "alt-svc")]
                        if !reach.allows(reach.own()) {
                            self.alt_svc.0.failed(reach.own());
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn on_response(&mut self, id: StreamId, head: ResponseHead, end_stream: bool) {
        self.useless = false;
        let Some(exchange) = self.streams.get_mut(&id) else {
            return;
        };
        let status = head.status.as_u16();
        let length = if end_stream || exchange.no_content || status == 204 || status == 304 {
            Some(0)
        } else if exchange.connect && head.status.is_success() {
            // The tunnel's data has no length (RFC 9110 §9.3.6).
            None
        } else {
            // The HTTP/2 layer checked the value.
            head.headers
                .get(HeaderName::CONTENT_LENGTH)
                .and_then(|v| std::str::from_utf8(v.as_bytes()).ok()?.parse().ok())
        };
        let (sender, mut body) = Body::channel_with_length(BODY_CHANNEL, length);
        self.transport.get_ref().mark(&mut body);
        #[cfg(feature = "webtransport")]
        if exchange.connect && self.conn.webtransport_limits(id).is_some() {
            self.webtransport.link(id, &mut body);
            self.webtransport.on_response(&self.conn, id);
        }
        let mut inbox = Inbox::new(sender);
        if end_stream {
            inbox.push_end(HeaderMap::new());
        }
        exchange.response = Some(inbox);
        if let Some(reply) = exchange.reply.take() {
            let _ = reply.send(Outcome::Done(Ok(Response::new(head, body))));
        }
    }

    fn on_reset(&mut self, id: StreamId, code: ErrorCode) {
        let Some(exchange) = self.streams.get_mut(&id) else {
            return;
        };
        // A complete response stands; the server only stops the request
        // body (RFC 9113 §8.1), and the rest of the response is delivered.
        exchange.body = None;
        exchange.pump = None;
        if !exchange.response.as_ref().is_some_and(Inbox::has_ended) {
            fail_exchange(exchange, http2::reset_error(code));
            self.streams.remove(&id);
        }
    }

    /// Opens streams for waiting requests while the server allows.
    fn open_streams(&mut self) {
        // Extended CONNECT requests wait for the server's settings, which
        // tell whether it accepts them (RFC 8441 §3).
        let mut held = VecDeque::new();
        while !self.closing {
            let Some(command) = self.waiting.pop_front() else {
                break;
            };
            if command.head.protocol.is_some() && !self.conn.peer_settings_received() {
                held.push_back(command);
                continue;
            }
            let Command {
                mut head,
                mut body,
                reply,
                on_informational,
                #[cfg(all(feature = "alt-svc", feature = "tls"))]
                origin,
            } = command;
            if reply.is_closed() {
                continue;
            }
            #[cfg(feature = "webtransport")]
            if let Err(error) = self.transport.get_ref().check_webtransport(&head) {
                let _ = reply.send(Outcome::Done(Err(error)));
                continue;
            }
            let end_stream = body.is_empty();
            let authorized = self.transport.get_mut().authorize(&mut head);
            let sent = self.conn.send_request(&head, end_stream);
            if authorized {
                // It may still go out on another connection.
                head.headers.remove(HeaderName::AUTHORIZATION);
            }
            let id = match sent {
                Ok(id) => id,
                Err(SendError::ConcurrencyLimit) => {
                    self.waiting.push_front(Command {
                        head,
                        body,
                        reply,
                        on_informational,
                        #[cfg(all(feature = "alt-svc", feature = "tls"))]
                        origin,
                    });
                    break;
                }
                Err(SendError::Closed | SendError::StreamIdsExhausted) => {
                    self.waiting.push_front(Command {
                        head,
                        body,
                        reply,
                        on_informational,
                        #[cfg(all(feature = "alt-svc", feature = "tls"))]
                        origin,
                    });
                    self.stop_taking();
                    break;
                }
                Err(error) => {
                    let _ = reply.send(Outcome::Done(Err(error.into())));
                    continue;
                }
            };
            let (outbox, pump) = if end_stream {
                (None, None)
            } else {
                let (tx, outbox) = http2::outbox();
                let body = std::mem::take(&mut body);
                let pump: Pump = Box::pin(http2::forward(body, tx));
                (Some(outbox), Some(pump))
            };
            self.streams.insert(
                id,
                Exchange {
                    reply: Some(reply),
                    response: None,
                    body: outbox,
                    pump,
                    no_content: head.method == Method::HEAD,
                    connect: head.method == Method::CONNECT,
                    failed: None,
                    on_informational,
                    #[cfg(all(feature = "alt-svc", feature = "tls"))]
                    origin,
                },
            );
        }
        while let Some(command) = held.pop_back() {
            self.waiting.push_front(command);
        }
        if self.closing {
            // What waits goes to another connection.
            self.stop_taking();
        }
    }

    /// Moves what is ready on every stream through the connection, and
    /// forgets the exchanges that are over.
    fn advance(&mut self) {
        let mut over = Vec::new();
        for (&id, exchange) in &mut self.streams {
            if let Some(inbox) = &mut exchange.response {
                inbox.deliver(&mut self.conn, id);
            }
            if let Some(outbox) = &mut exchange.body {
                loop {
                    match outbox.push(&mut self.conn, id) {
                        Ok(Pushed::Some) => continue,
                        Ok(Pushed::Nothing) => break,
                        Ok(Pushed::Done) => {
                            exchange.body = None;
                            break;
                        }
                        // The connection failed, which `finish` tells.
                        Err(_) if self.conn.is_closed() => {
                            exchange.body = None;
                            break;
                        }
                        Err(error) => {
                            exchange.failed = Some(error);
                            break;
                        }
                    }
                }
            }
            let complete = exchange.response.as_ref().is_some_and(Inbox::has_ended);
            if let Some(error) = exchange.failed.take() {
                // The request body failed: the server must not take the
                // request as complete. A complete response still stands.
                let code = http2::reset_code(&error, ErrorCode::CANCEL);
                let _ = self.conn.reset_stream(id, code);
                exchange.body = None;
                exchange.pump = None;
                if !complete {
                    fail_exchange(exchange, error);
                    over.push(id);
                    continue;
                }
            }
            let abandoned = exchange
                .reply
                .as_ref()
                .is_some_and(oneshot::Sender::is_closed)
                || exchange.response.as_ref().is_some_and(Inbox::is_abandoned);
            let answered = exchange.reply.is_none() && exchange.response.is_none();
            if abandoned {
                let _ = self.conn.reset_stream(id, ErrorCode::CANCEL);
                over.push(id);
            } else if answered
                || (exchange.response.as_ref().is_some_and(Inbox::is_done)
                    && exchange.body.is_none())
            {
                over.push(id);
            }
        }
        for id in over {
            self.streams.remove(&id);
        }
    }

    fn update_idle(&mut self) {
        if !self.streams.is_empty() || !self.waiting.is_empty() {
            self.idle = None;
        } else if self.idle.is_none() {
            self.idle = Some(Box::pin(sleep_until(Instant::now() + self.idle_timeout)));
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let mut progress = match self.transport.poll(&mut self.conn, cx) {
            Poll::Ready(Ok(())) => true,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => false,
        };
        // New requests wait here only up to the concurrency limit, so the
        // channel pushes back on callers.
        while !self.closing && self.waiting.len() < COMMANDS {
            match self.commands.poll_recv(cx) {
                Poll::Ready(Some(command)) => {
                    self.waiting.push_back(command);
                    progress = true;
                }
                Poll::Ready(None) => {
                    // The client is gone.
                    self.useless = false;
                    self.closing = true;
                    progress = true;
                }
                Poll::Pending => break,
            }
        }
        #[cfg(feature = "webtransport")]
        self.webtransport.poll_exports(cx, |context, len| {
            self.transport.get_ref().export(context, len)
        });
        for (&id, exchange) in &mut self.streams {
            if let Some(pump) = &mut exchange.pump
                && pump.as_mut().poll(cx).is_ready()
            {
                exchange.pump = None;
                progress = true;
            }
            if let Some(outbox) = &mut exchange.body {
                match outbox.poll_next(cx) {
                    Ok(moved) => progress |= moved,
                    Err(error) => {
                        exchange.failed = Some(error.of_request_body());
                        progress = true;
                    }
                }
            }
            if let Some(reply) = &mut exchange.reply
                && reply.poll_closed(cx).is_ready()
            {
                progress = true;
            }
            if let Some(inbox) = &mut exchange.response {
                progress |= inbox.poll_room(&mut self.conn, id, cx);
                progress |= inbox.poll_abandoned(cx);
            }
        }
        // Callers that gave up while waiting for a stream leave.
        let before = self.waiting.len();
        self.waiting
            .retain_mut(|command| command.reply.poll_closed(cx).is_pending());
        progress |= self.waiting.len() != before;
        if let Some(idle) = &mut self.idle
            && idle.as_mut().poll(cx).is_ready()
        {
            // Idle: new requests go to a new connection.
            self.idle = None;
            self.useless = false;
            self.stop_taking();
            progress = true;
        }
        if progress {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

/// Reports `error` to whoever waits for the exchange.
fn fail_exchange(exchange: &mut Exchange, error: Error) {
    if let Some(reply) = exchange.reply.take() {
        let _ = reply.send(Outcome::Done(Err(error)));
    } else if let Some(inbox) = &mut exchange.response
        && !inbox.has_ended()
    {
        inbox.fail(error);
    }
}
