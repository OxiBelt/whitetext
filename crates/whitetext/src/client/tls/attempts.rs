//! Connections whose protocol the handshake selects, and the attempts to
//! open them that requests share.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tokio::sync::watch;
use tokio::time::Instant;
use whitetext_core::{Request, RequestHead, Response};

use crate::body::Body;
use crate::client::h2::{self, Outcome};
use crate::client::pool::{Key, Pooled, Slot};
use crate::client::stream::Stream;
use crate::client::tls::TlsIo;
use crate::client::tls::early::{InFlight, Sent, is_too_early};
use crate::client::{Client, Inner, OnInformational, exchange};
use crate::error::{Error, ErrorKind};
use crate::tls::{ApplicationProtocol, TlsError};

use super::Ready;

/// How many connections a request tries when they close before taking it.
const TRIES: usize = 3;

/// The connection attempts in progress, one per host.
#[derive(Debug, Default)]
pub(super) struct Attempts {
    active: Mutex<HashMap<Key, Weak<Attempt>>>,
}

impl Attempts {
    fn lock(&self) -> MutexGuard<'_, HashMap<Key, Weak<Attempt>>> {
        self.active.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// An attempt, for the requests that wait for it.
#[derive(Debug)]
pub(super) struct Attempt {
    done: watch::Receiver<Option<Ended>>,
    /// The HTTP/1.1 connection it opened, for the first that takes it.
    spare: Mutex<Option<Pooled>>,
    /// The request that it sent in early data, for the one that started it.
    sent: Mutex<Option<Sent>>,
    /// Where that connection goes if no request takes it.
    client: Weak<Inner>,
    key: Key,
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if let Some(pooled) = self.spare().take() {
            Slot::new(Weak::clone(&self.client), self.key.clone()).put(pooled);
        }
    }
}

/// How an attempt ended.
#[derive(Clone, Debug)]
enum Ended {
    /// The host has an HTTP/2 connection.
    Http2,
    /// The server speaks HTTP/1.1, on a connection for one request.
    Http1,
    Failed(Arc<Error>),
}

/// Whether and how a request can be sent again.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Again {
    No,
    /// The server did not process it.
    Refused,
    /// The connection is for other origins than the request's.
    Alone,
}

/// What a new connection is for the request that it was opened for.
enum Opened {
    /// The HTTP/2 connection of the host.
    Http2,
    Http1(Box<Pooled>),
    /// One that carries the request already, in early data.
    Sent(Sent),
}

/// A request that may go out in early data.
type First<'a> = (&'a RequestHead, Option<&'a OnInformational>);

/// Forgets an attempt when it ends, also when its task is dropped with the
/// runtime.
struct Active {
    inner: Arc<Inner>,
    key: Key,
    attempt: Weak<Attempt>,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.inner.forget(&self.key, &self.attempt);
    }
}

impl Client {
    /// Sends a prepared request over whichever protocol the server
    /// selects. One that an HTTP/2 server refused unprocessed, or that got
    /// a 421 on a connection shared with other origins, is sent once more if
    /// its body is small and in memory.
    pub(super) async fn dispatch_negotiated(
        &self,
        key: &Key,
        first: Option<Ready>,
        head: RequestHead,
        body: Body,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        let copy = h2::copy(&head, &body);
        let mut again = Again::No;
        let result = self
            .send_negotiated(key, first, head, body, on_informational, &mut again)
            .await;
        match copy {
            Some((head, body)) if again != Again::No => {
                drop(result);
                self.send_negotiated(key, None, head, body, on_informational, &mut again)
                    .await
            }
            _ => result,
        }
    }

    /// `again` is why the request is sent again, and becomes whether it can
    /// be once more. The first time, it may go out in early data if it opens
    /// a connection.
    async fn send_negotiated(
        &self,
        key: &Key,
        mut first: Option<Ready>,
        mut head: RequestHead,
        mut body: Body,
        on_informational: Option<&OnInformational>,
        again: &mut Again,
    ) -> Result<Response<Body>, Error> {
        let mut pool = true;
        // A request that was misdirected stays off shared connections.
        let shared = *again != Again::Alone;
        let mut refused = *again == Again::Refused;
        let mut early = *again == Again::No && self.may_go_early(key, &head, &body);
        for _ in 0..TRIES {
            let ready = match first.take() {
                Some(ready) => ready,
                None => {
                    let first = early.then_some((&head, on_informational));
                    match self
                        .ready_negotiated(key, head.protocol.is_some(), pool, shared, first)
                        .await
                    {
                        // The origin can still take it, whatever the method.
                        Err(_) if refused && key.is_alternative() => {
                            return Err(h2::refused());
                        }
                        ready => ready?,
                    }
                }
            };
            let (pooled, reused) = match ready {
                Ready::Http1(pooled, reused) => (pooled, reused),
                Ready::Sent(sent) => {
                    let live = sent.http2().cloned();
                    let result = self.response(key, &head, sent, on_informational).await;
                    match &result {
                        Ok(response) if is_too_early(&head, response) => {}
                        Ok(response) => {
                            if let Some(live) = live {
                                self.is_misdirected(key, &live, response);
                            }
                            return result;
                        }
                        Err(error) => {
                            if h2::is_refused(error) {
                                *again = Again::Refused;
                            }
                            return result;
                        }
                    }
                    // Now after the handshake.
                    early = false;
                    continue;
                }
                Ready::Http2(connection) => {
                    match self
                        .inner
                        .h2
                        .send_on(key, &connection, head, body, on_informational.cloned())
                        .await
                    {
                        Outcome::Done(result) => {
                            *again = match &result {
                                Ok(response) if self.is_misdirected(key, &connection, response) => {
                                    Again::Alone
                                }
                                Err(error) if h2::is_refused(error) => Again::Refused,
                                _ => Again::No,
                            };
                            return result;
                        }
                        Outcome::Unsent(unsent_head, unsent_body) => {
                            (head, body) = (unsent_head, unsent_body);
                            refused = true;
                            continue;
                        }
                    }
                }
            };
            let retry = if reused && head.method.is_idempotent() {
                body.try_clone().map(|body| (head.clone(), body))
            } else {
                None
            };
            let result = self
                .exchange_http1(key, pooled, head, body, on_informational)
                .await;
            match (result, retry) {
                // Once more, on a new connection.
                (Err(error), Some(retry)) if exchange::is_stale(&error) => {
                    (head, body) = retry;
                    pool = false;
                    refused = false;
                }
                (result, _) => return result,
            }
        }
        *again = Again::Refused;
        Err(h2::refused())
    }

    /// A connection to `key` for a request: its HTTP/2 connection, an idle
    /// HTTP/1.1 one with `pool`, the HTTP/2 connection of another origin
    /// only with `shared`, or a new one. With `http2`, for an extended
    /// `CONNECT`, it must be HTTP/2. A new one sends `first` in early data
    /// if possible.
    pub(super) async fn ready_negotiated(
        &self,
        key: &Key,
        http2: bool,
        pool: bool,
        shared: bool,
        first: Option<First<'_>>,
    ) -> Result<Ready, Error> {
        for _ in 0..TRIES {
            let live = self.inner.h2.live(key);
            if let Some(connection) = live.filter(|l| shared || !l.is_shared_by(key)) {
                return Ok(Ready::Http2(connection));
            }
            // An idle HTTP/1.1 connection says nothing of what the server
            // selects now.
            if pool
                && !http2
                && let Some(pooled) = self.inner.pool.take(key)
            {
                return Ok(Ready::Http1(pooled, true));
            }
            // One limit for looking the host up here and connecting.
            let timeout = self.inner.connect_timeout(key);
            let deadline = timeout.map(|timeout| Instant::now() + timeout);
            let mut addresses = Vec::new();
            if shared && let Some(connection) = self.coalesce(key, deadline, &mut addresses).await?
            {
                return Ok(Ready::Http2(connection));
            }
            match self.negotiate(key, &addresses, deadline, first).await? {
                // The new connection is left to other requests.
                Opened::Http1(pooled) if http2 => {
                    self.pool_slot(key).put(*pooled);
                    return Err(TlsError::UnsupportedProtocol.into());
                }
                Opened::Http1(pooled) => return Ok(Ready::Http1(*pooled, false)),
                Opened::Http2 => {}
                Opened::Sent(sent) => return Ok(Ready::Sent(sent)),
            }
        }
        Err(h2::refused())
    }

    /// Runs one exchange over HTTP/1.1.
    async fn exchange_http1(
        &self,
        key: &Key,
        pooled: Pooled,
        head: RequestHead,
        body: Body,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        exchange::run(
            pooled,
            Request::new(head, body),
            self.pool_slot(key),
            on_informational.cloned(),
        )
        .await
    }

    /// Waits for the attempt to connect to `key`, starting one when there
    /// is none, until `deadline`. A new one goes to one of `addresses`, if
    /// the host was looked up before, and sends `first`, a request without
    /// content, in early data if possible.
    async fn negotiate(
        &self,
        key: &Key,
        addresses: &[SocketAddr],
        deadline: Option<Instant>,
        first: Option<First<'_>>,
    ) -> Result<Opened, Error> {
        for _ in 0..TRIES {
            let Some((attempt, started)) = self.attempt(key, addresses, first)? else {
                return Ok(Opened::Http2);
            };
            let mut done = attempt.done.clone();
            // `None` when its task is gone with its runtime.
            let ended = async {
                let ended = done.wait_for(Option::is_some).await;
                ended.ok().and_then(|ended| ended.clone())
            };
            // The attempt has the same limit, but its timer stops with the
            // runtime of the request that started it.
            let ended = match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, ended).await,
                None => Ok(ended.await),
            };
            let Ok(ended) = ended else {
                self.inner.forget(key, &Arc::downgrade(&attempt));
                return Err(ErrorKind::Timeout.into());
            };
            if started && let Some(sent) = attempt.sent().take() {
                return Ok(Opened::Sent(sent));
            }
            match ended {
                Some(Ended::Http2) => return Ok(Opened::Http2),
                Some(Ended::Http1) => {
                    let spare = attempt.spare().take();
                    return match spare {
                        Some(pooled) => Ok(Opened::Http1(Box::new(pooled))),
                        None => self.inner.open(key, addresses).await,
                    };
                }
                Some(Ended::Failed(error)) => return Err(h2::copy_error(&error)),
                // Nothing was sent.
                None => self.inner.forget(key, &Arc::downgrade(&attempt)),
            }
        }
        Err(ErrorKind::ConnectionClosed.into())
    }

    /// The attempt in progress to connect to `key`, or a new one; `None`
    /// when the host has an HTTP/2 connection of its own by now. It runs in
    /// a task of its own, so that it goes on for the others when the request
    /// that started it is dropped. Also tells whether the attempt is a new
    /// one, which then goes to one of `addresses`, if there are any, and
    /// sends `first` in early data if possible.
    pub(super) fn attempt(
        &self,
        key: &Key,
        addresses: &[SocketAddr],
        first: Option<First<'_>>,
    ) -> Result<Option<(Arc<Attempt>, bool)>, Error> {
        let Some(tls) = &self.inner.tls else {
            return Err(ErrorKind::UnsupportedScheme.into());
        };
        let mut active = tls.attempts.lock();
        if let Some(attempt) = active.get(key).and_then(Weak::upgrade) {
            return Ok(Some((attempt, false)));
        }
        // An attempt leaves its connection before it is forgotten.
        let live = self.inner.h2.live(key);
        if live.is_some_and(|live| !live.is_shared_by(key)) {
            return Ok(None);
        }
        let (tx, done) = watch::channel(None);
        let attempt = Arc::new(Attempt {
            done,
            spare: Mutex::new(None),
            sent: Mutex::new(None),
            client: Arc::downgrade(&self.inner),
            key: key.clone(),
        });
        active.insert(key.clone(), Arc::downgrade(&attempt));
        drop(active);
        let task = Active {
            inner: Arc::clone(&self.inner),
            key: key.clone(),
            attempt: Arc::downgrade(&attempt),
        };
        // Within the connect timeout, an attempt goes on without requests,
        // for later ones; else it ends with the last one that waits.
        let timeout = self.inner.connect_timeout(key);
        let kept = timeout.map(|_| Arc::clone(&attempt));
        let first = first.map(|(head, on_informational)| (head.clone(), on_informational.cloned()));
        let addresses = addresses.to_vec();
        tokio::spawn(async move {
            let opened = tokio::select! {
                opened = task.open(&addresses, first) => opened,
                () = tx.closed() => return,
            };
            let ended = match opened {
                Ok(Opened::Http2) => Ended::Http2,
                Ok(Opened::Http1(pooled)) => {
                    if let Some(attempt) = task.attempt.upgrade() {
                        *attempt.spare() = Some(*pooled);
                    }
                    Ended::Http1
                }
                Ok(Opened::Sent(sent)) => {
                    let ended = match sent {
                        Sent::Http1(_) => Ended::Http1,
                        Sent::Http2(..) => Ended::Http2,
                    };
                    if let Some(attempt) = task.attempt.upgrade() {
                        *attempt.sent() = Some(sent);
                    }
                    ended
                }
                Err(error) => {
                    // Maybe no request waits to hear of it.
                    #[cfg(feature = "alt-svc")]
                    task.inner.alt_svc.failed(&task.key);
                    Ended::Failed(Arc::new(error))
                }
            };
            // Requests that find no attempt from here on find what it
            // left: the HTTP/2 connection.
            drop(task);
            let _ = tx.send(Some(ended));
            drop(kept);
        });
        Ok(Some((attempt, true)))
    }
}

impl Attempt {
    fn spare(&self) -> MutexGuard<'_, Option<Pooled>> {
        self.spare.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sent(&self) -> MutexGuard<'_, Option<Sent>> {
        self.sent.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Active {
    /// Opens the connection, with `first` in early data if possible.
    async fn open(
        &self,
        addresses: &[SocketAddr],
        first: Option<(RequestHead, Option<OnInformational>)>,
    ) -> Result<Opened, Error> {
        match first {
            Some((head, on_informational)) => {
                self.inner
                    .open_early(&self.key, addresses, &head, on_informational)
                    .await
            }
            None => self.inner.open(&self.key, addresses).await,
        }
    }
}

impl Inner {
    /// Forgets `attempt`, if it is still the one to connect to `key`.
    fn forget(&self, key: &Key, attempt: &Weak<Attempt>) {
        let Some(tls) = &self.tls else {
            return;
        };
        let mut active = tls.attempts.lock();
        if active.get(key).is_some_and(|a| a.ptr_eq(attempt)) {
            active.remove(key);
        }
    }

    /// Opens a connection to `key`. One for HTTP/2 becomes the host's
    /// unless it has one by now.
    async fn open(&self, key: &Key, addresses: &[SocketAddr]) -> Result<Opened, Error> {
        let io = self.connect_tls(key, addresses).await?;
        self.opened(key, io, None, None).await
    }

    /// Like [`open`](Self::open), and sends `head`, a request without
    /// content, in early data if possible.
    async fn open_early(
        &self,
        key: &Key,
        addresses: &[SocketAddr],
        head: &RequestHead,
        on_informational: Option<OnInformational>,
    ) -> Result<Opened, Error> {
        let (io, in_flight) = self.connect_tls_early(key, addresses, false, head).await?;
        self.opened(key, io, in_flight, on_informational).await
    }

    /// Takes the new connection `io`, which may carry a request already.
    async fn opened(
        &self,
        key: &Key,
        io: Box<TlsIo>,
        in_flight: Option<InFlight>,
        on_informational: Option<OnInformational>,
    ) -> Result<Opened, Error> {
        match (io.info().protocol(), &self.config.https_http2) {
            (ApplicationProtocol::Http11, _) => {
                let mut pooled = self.pooled(Stream::Tls(io));
                Ok(match in_flight {
                    Some(InFlight::Http1(conn)) => {
                        pooled.conn = conn;
                        Opened::Sent(Sent::Http1(Box::new(pooled)))
                    }
                    _ => Opened::Http1(Box::new(pooled)),
                })
            }
            (ApplicationProtocol::Http2, Some(config)) => {
                if let Err(error) = io.info().check_http2() {
                    h2::refuse(Stream::Tls(io)).await;
                    return Err(error.into());
                }
                let first = match in_flight {
                    Some(InFlight::Http2(first)) => Some(h2::First {
                        on_informational,
                        ..*first
                    }),
                    _ => None,
                };
                let mut connector = self.h2_connector(config);
                let reach = self.reach(key, &io, &mut connector.config);
                let io = Stream::Tls(io);
                let sent = self.h2.adopt(key, io, connector, reach, first);
                // Without an outcome, a request that went out is sent again
                // on the connection that the host has.
                Ok(sent.map_or(Opened::Http2, |(live, sent)| {
                    Opened::Sent(Sent::Http2(live, sent))
                }))
            }
            (ApplicationProtocol::Http2, None) => Err(TlsError::UnsupportedProtocol.into()),
        }
    }
}
