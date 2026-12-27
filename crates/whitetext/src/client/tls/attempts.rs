//! Connections whose protocol the handshake selects, and the attempts to
//! open them that requests share.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tokio::sync::watch;
use whitetext_core::{Request, RequestHead, Response};

use crate::body::Body;
use crate::client::h2::{self, Outcome};
use crate::client::pool::{Key, Pooled, Slot};
use crate::client::stream::Stream;
use crate::client::{Client, Inner, OnInformational, exchange};
use crate::error::{Error, ErrorKind};
use crate::tls::{ApplicationProtocol, TlsError};

/// How many connections a request tries when they close before taking it.
/// Opening one for HTTP/2 and sending on it count separately.
const TRIES: usize = 6;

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
struct Attempt {
    done: watch::Receiver<Option<Ended>>,
    /// The HTTP/1.1 connection it opened, for the first that takes it.
    spare: Mutex<Option<Pooled>>,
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
            // An idle HTTP/1.1 connection says nothing of what the server
            // selects now, and an extended CONNECT needs HTTP/2.
            let idle = if pool && head.protocol.is_none() {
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
            // The new connection is left to other requests.
            if head.protocol.is_some() {
                self.pool_slot(key).put(pooled);
                return Err(TlsError::UnsupportedProtocol.into());
            }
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
        for _ in 0..TRIES {
            let Some(attempt) = self.attempt(key)? else {
                return Ok(None);
            };
            let mut done = attempt.done.clone();
            // `None` when its task is gone with its runtime.
            let ended = async {
                let ended = done.wait_for(Option::is_some).await;
                ended.ok().and_then(|ended| ended.clone())
            };
            // The attempt has the same limit, but its timer stops with the
            // runtime of the request that started it.
            let ended = match self.inner.config.connect_timeout {
                Some(timeout) => tokio::time::timeout(timeout, ended).await,
                None => Ok(ended.await),
            };
            let Ok(ended) = ended else {
                self.inner.forget(key, &Arc::downgrade(&attempt));
                return Err(ErrorKind::Timeout.into());
            };
            match ended {
                Some(Ended::Http2) => return Ok(None),
                Some(Ended::Http1) => {
                    let spare = attempt.spare().take();
                    return match spare {
                        Some(pooled) => Ok(Some(pooled)),
                        None => self.inner.open(key).await,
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
    /// when the host has an HTTP/2 connection by now. It runs in a task of
    /// its own, so that it goes on for the others when the request that
    /// started it is dropped.
    fn attempt(&self, key: &Key) -> Result<Option<Arc<Attempt>>, Error> {
        let Some(tls) = &self.inner.tls else {
            return Err(ErrorKind::UnsupportedScheme.into());
        };
        let mut active = tls.attempts.lock();
        if let Some(attempt) = active.get(key).and_then(Weak::upgrade) {
            return Ok(Some(attempt));
        }
        // An attempt leaves its connection before it is forgotten.
        if self.inner.h2.live(key).is_some() {
            return Ok(None);
        }
        let (tx, done) = watch::channel(None);
        let attempt = Arc::new(Attempt {
            done,
            spare: Mutex::new(None),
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
        let timeout = self.inner.config.connect_timeout;
        let kept = timeout.map(|_| Arc::clone(&attempt));
        tokio::spawn(async move {
            let opened = tokio::select! {
                opened = task.inner.open(&task.key) => opened,
                () = tx.closed() => return,
            };
            let ended = match opened {
                Ok(None) => Ended::Http2,
                Ok(Some(pooled)) => {
                    if let Some(attempt) = task.attempt.upgrade() {
                        *attempt.spare() = Some(pooled);
                    }
                    Ended::Http1
                }
                Err(error) => Ended::Failed(Arc::new(error)),
            };
            // Requests that find no attempt from here on find what it
            // left: the HTTP/2 connection.
            drop(task);
            let _ = tx.send(Some(ended));
            drop(kept);
        });
        Ok(Some(attempt))
    }
}

impl Attempt {
    fn spare(&self) -> MutexGuard<'_, Option<Pooled>> {
        self.spare.lock().unwrap_or_else(PoisonError::into_inner)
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
            (ApplicationProtocol::Http2, None) => Err(TlsError::UnsupportedProtocol.into()),
        }
    }
}
