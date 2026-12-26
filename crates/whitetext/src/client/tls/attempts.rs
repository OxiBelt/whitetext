//! Connections whose protocol the handshake selects, and the attempts to
//! open them that requests share.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::watch;
use whitetext_core::{Request, RequestHead, Response};

use crate::body::Body;
use crate::client::h2::{self, Outcome};
use crate::client::pool::{Key, Pooled};
use crate::client::stream::Stream;
use crate::client::{Client, Inner, OnInformational, exchange};
use crate::error::{Error, ErrorKind};
use crate::tls::ApplicationProtocol;

/// How many connections a request tries when they close before taking it.
/// Opening one for HTTP/2 and sending on it count separately.
const TRIES: usize = 6;

/// The connection attempts in progress, one per host.
#[derive(Debug, Default)]
pub(super) struct Attempts {
    active: Mutex<HashMap<Key, Arc<Attempt>>>,
}

impl Attempts {
    fn lock(&self) -> MutexGuard<'_, HashMap<Key, Arc<Attempt>>> {
        self.active.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// An attempt, for the requests that wait for it.
#[derive(Debug)]
struct Attempt {
    done: watch::Receiver<Option<Ended>>,
    /// The HTTP/1.1 connection it opened, for the first that takes it.
    spare: Mutex<Option<Pooled>>,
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

/// Forgets an attempt when it ends, also when its task is dropped with the
/// runtime.
struct Active {
    inner: Arc<Inner>,
    key: Key,
    attempt: Arc<Attempt>,
}

impl Drop for Active {
    fn drop(&mut self) {
        let Some(tls) = &self.inner.tls else {
            return;
        };
        let mut active = tls.attempts.lock();
        if active
            .get(&self.key)
            .is_some_and(|attempt| Arc::ptr_eq(attempt, &self.attempt))
        {
            active.remove(&self.key);
        }
    }
}

impl Client {
    /// Sends a prepared request over whichever protocol the server
    /// selects. One that an HTTP/2 server refused unprocessed is sent once
    /// more if its body is small and in memory.
    pub(super) async fn dispatch_negotiated(
        &self,
        key: &Key,
        head: RequestHead,
        body: Body,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        let copy = h2::copy(&head, &body);
        match self
            .send_negotiated(key, head, body, on_informational)
            .await
        {
            Err(error) if h2::is_refused(&error) => match copy {
                Some((head, body)) => {
                    self.send_negotiated(key, head, body, on_informational)
                        .await
                }
                None => Err(error),
            },
            result => result,
        }
    }

    async fn send_negotiated(
        &self,
        key: &Key,
        mut head: RequestHead,
        mut body: Body,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        let mut pool = true;
        for _ in 0..TRIES {
            if let Some(connection) = self.inner.h2.live(key) {
                match self
                    .inner
                    .h2
                    .send_on(key, &connection, head, body, on_informational.cloned())
                    .await
                {
                    Outcome::Done(result) => return result,
                    Outcome::Unsent(unsent_head, unsent_body) => {
                        (head, body) = (unsent_head, unsent_body);
                        continue;
                    }
                }
            }
            let idle = if pool {
                self.inner.pool.take(key)
            } else {
                None
            };
            let reused = idle.is_some();
            let pooled = match idle {
                Some(pooled) => pooled,
                None => match self.negotiate(key).await? {
                    Some(pooled) => pooled,
                    None => continue,
                },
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
                }
                (result, _) => return result,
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
    /// is none. Returns an HTTP/1.1 connection, or `None` when the host
    /// has an HTTP/2 connection now.
    async fn negotiate(&self, key: &Key) -> Result<Option<Pooled>, Error> {
        let attempt = self.attempt(key)?;
        let mut done = attempt.done.clone();
        let ended = match done.wait_for(Option::is_some).await {
            Ok(ended) => ended.clone(),
            // The task of the attempt is gone.
            Err(_) => None,
        };
        match ended {
            Some(Ended::Http2) => Ok(None),
            Some(Ended::Http1) => {
                let spare = attempt.take_spare();
                match spare {
                    Some(pooled) => Ok(Some(pooled)),
                    None => self.inner.open(key).await,
                }
            }
            Some(Ended::Failed(error)) => Err(h2::copy_error(&error)),
            None => Err(ErrorKind::ConnectionClosed.into()),
        }
    }

    /// The attempt in progress to connect to `key`, or a new one. It runs
    /// in a task of its own, so that it does not end with the request that
    /// started it.
    fn attempt(&self, key: &Key) -> Result<Arc<Attempt>, Error> {
        let Some(tls) = &self.inner.tls else {
            return Err(ErrorKind::UnsupportedScheme.into());
        };
        let mut active = tls.attempts.lock();
        if let Some(attempt) = active.get(key) {
            return Ok(Arc::clone(attempt));
        }
        let (tx, done) = watch::channel(None);
        let attempt = Arc::new(Attempt {
            done,
            spare: Mutex::new(None),
        });
        active.insert(key.clone(), Arc::clone(&attempt));
        drop(active);
        let task = Active {
            inner: Arc::clone(&self.inner),
            key: key.clone(),
            attempt: Arc::clone(&attempt),
        };
        tokio::spawn(async move {
            let ended = match task.inner.open(&task.key).await {
                Ok(None) => Ended::Http2,
                Ok(Some(pooled)) => {
                    task.attempt.set_spare(pooled);
                    Ended::Http1
                }
                Err(error) => Ended::Failed(Arc::new(error)),
            };
            // Requests that find no attempt from here on find what it
            // left: the HTTP/2 connection.
            drop(task);
            let _ = tx.send(Some(ended));
        });
        Ok(attempt)
    }
}

impl Attempt {
    fn spare(&self) -> MutexGuard<'_, Option<Pooled>> {
        self.spare.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_spare(&self, pooled: Pooled) {
        *self.spare() = Some(pooled);
    }

    fn take_spare(&self) -> Option<Pooled> {
        self.spare().take()
    }
}

impl Inner {
    /// Opens a connection to `key`: HTTP/1.1, returned, or HTTP/2, which
    /// becomes the host's unless it has one by now.
    async fn open(&self, key: &Key) -> Result<Option<Pooled>, Error> {
        let io = self.connect_tls(key).await?;
        match (io.info().protocol(), &self.config.https_http2) {
            (ApplicationProtocol::Http11, _) => Ok(Some(self.pooled(Stream::Tls(io)))),
            (ApplicationProtocol::Http2, Some(config)) => {
                if let Err(error) = io.info().check_http2() {
                    h2::refuse(Stream::Tls(io)).await;
                    return Err(error.into());
                }
                self.h2
                    .adopt(key, Stream::Tls(io), self.h2_connector(config));
                Ok(None)
            }
            (ApplicationProtocol::Http2, None) => {
                Err(crate::tls::TlsError::UnsupportedProtocol.into())
            }
        }
    }
}
