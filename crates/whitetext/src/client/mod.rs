//! The high-level HTTP client.
//!
//! A [`Client`] sends requests over HTTP/1.1 and keeps a pool of
//! persistent connections per host. Each exchange runs in a Tokio task
//! that streams the request body out and the response body in, so a
//! response is returned as soon as its head arrives.
//!
//! Content is never buffered whole: each piece of a streamed request body
//! is written when the caller sends it, and each piece of the response is
//! handed out as it is read, while the request is still being sent if the
//! server answers early. Over HTTP/1.1 the response keeps being read while
//! request output waits to be written, so a server that echoes the request
//! cannot stall the exchange. A request and its response can therefore
//! carry a bidirectional exchange, which `Incremental: ?1` (RFC 10036, the
//! `whitetext::incremental` module) asks intermediaries to preserve.
//!
//! Only connecting has a time limit: wrap a request or a body read in
//! `tokio::time::timeout` to bound the rest. Dropping the request future
//! or the response body closes the connection. Idle pooled connections
//! are dropped when a later request to the same host finds them expired.
//!
//! With the `h2` feature, [`Builder::http2_prior_knowledge`] makes the
//! client speak HTTP/2 over cleartext (`h2c`) instead: requests to a host
//! share one connection, which a task of its own drives, and dropping the
//! request future or the response body resets only that request's
//! stream. The connection closes after the idle timeout, or when the
//! server sends `GOAWAY`. The HTTP/1.1 `Upgrade` to `h2c` is not used.
//!
//! With the `tls` feature, [`Builder::tls`] makes the client support
//! `https`: the server selects HTTP/2 or HTTP/1.1 by ALPN, and
//! [`TlsInfo::for_response`](crate::tls::TlsInfo::for_response) tells
//! about the connection of a response. Requests that need a connection to
//! the same host at the same time wait for one handshake, which tells
//! whether they can share it; after HTTP/1.1 was selected, the others open
//! their own. WebSocket connections and tunnels over TLS are HTTP/1.1
//! upgrades on connections of their own, or streams of the HTTP/2
//! connection with `Builder::https_extended_connect`.
//!
//! With the `client-hints` and `tls` features, [`Builder::client_hints`]
//! sends Client Hints to the origins that asked for them with `Accept-CH`
//! (RFC 8942).
//!
//! With HTTP/2 over TLS, [`Builder::coalescing`] lets origins that a server
//! is authoritative for share its connection, and
//! `Builder::secondary_certificates` (feature `secondary-certificates`) also
//! those that it proves to have a certificate for after the handshake.
//!
//! With the `alt-svc` feature, the client keeps the alternative services
//! that servers advertise (RFC 7838), which [`Client::alternatives`]
//! returns. With `tls` too, `Builder::use_alternatives` makes it send the
//! `https` requests of an origin to them.
//!
//! With the `extended-connect` feature and HTTP/2, a `CONNECT` request
//! with a [`RequestHead::protocol`], such as `websocket`, is an extended
//! `CONNECT` (RFC 8441): it waits for the server's settings and fails with
//! `SendError::ExtendedConnectDisabled` if the server does not accept it.
//! After a 2xx response, the request body carries the tunnel's data to
//! the server and the response body the data from it; finishing the
//! request body closes the client's direction. Dropping the response body
//! resets the stream with `CANCEL`, which ends both directions. HTTP/1.1
//! cannot carry a protocol, so the request fails there.
//!
//! With the `basic`, `bearer` and `digest-auth` features,
//! [`BasicAuthenticator`], [`BearerAuthenticator`] and
//! [`DigestAuthenticator`] answer the challenges of those schemes (RFC
//! 7617, RFC 6750, RFC 7616) for one [`ProtectionSpace`] through
//! [`Builder::authenticator`]. An [`Authenticator`] of the `auth` feature
//! that needs several round trips, or checks the server's proof in the
//! final response, drives each request through an [`AuthSession`]: with
//! the `scram` feature, [`ScramAuthenticator`] runs the two round trips
//! of SCRAM (RFC 7804) that way, and fails a request whose exchange
//! started but whose response does not prove that the server holds the
//! user's keys (a response to a request the server never challenged
//! proves nothing). With the `mutual` feature, [`MutualAuthenticator`]
//! does the same for Mutual authentication (RFC 8120), and keeps the
//! sessions it establishes so that later requests in their realm take one
//! round trip. With the `concealed` feature, [`Builder::concealed`] adds
//! credentials of the TLS connection to requests, unasked (RFC 9729).
//! With the `signatures` feature, [`Builder::sign_requests`] signs requests
//! and [`Builder::verify_responses`] requires signatures of responses (RFC
//! 9421). With the `web-bot-auth` and `tls` features,
//! [`Builder::web_bot_auth`] signs them as those of a crawler or another
//! agent. With the `ece` feature, [`Builder::decrypt`] decrypts the content of
//! responses (RFC 8188).
//! With the `hoba` feature, [`HobaAuthenticator`] signs the challenges of
//! HOBA (RFC 7486) with a key of the client, which
//! [`Client::hoba_register`] registers.
//!
//! With the `ratelimit` feature, [`Builder::rate_limits`] makes requests
//! wait until they are within the quotas that servers report
//! (draft-ietf-httpapi-ratelimit-headers-12).
//!
//! With the `ws` feature, [`Client::websocket`] opens WebSocket
//! connections ([`crate::websocket`]); other protocol switches (101
//! responses, plain `CONNECT` tunnels over HTTP/1.1) end the exchange.
//!
//! ```no_run
//! use whitetext::client::Client;
//! use whitetext::{Body, Method, Request, RequestHead, Uri};
//!
//! # async fn run() -> Result<(), whitetext::Error> {
//! let client = Client::new();
//! let uri: Uri = "http://127.0.0.1:8080/upload".parse().map_err(|_| {
//!     whitetext::Error::from(whitetext::ErrorKind::InvalidUri)
//! })?;
//! let request = Request::new(RequestHead::from_uri(Method::POST, uri), Body::from("data"));
//! let response = client.request(request).await?;
//! assert!(response.status().is_success());
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "alt-svc")]
mod alt_svc;
#[cfg(feature = "auth")]
mod auth;
#[cfg(feature = "basic")]
mod basic;
#[cfg(feature = "bearer")]
mod bearer;
#[cfg(feature = "bhttp")]
mod bhttp;
mod builder;
#[cfg(feature = "cache")]
mod cache;
#[cfg(feature = "capsule")]
mod capsule;
#[cfg(all(feature = "client-hints", feature = "tls"))]
mod client_hints;
#[cfg(feature = "compression")]
mod compression;
#[cfg(feature = "concealed")]
mod concealed;
#[cfg(feature = "connect-ip")]
mod connect_ip;
#[cfg(feature = "connect-tcp")]
mod connect_tcp;
#[cfg(feature = "connect-udp")]
mod connect_udp;
#[cfg(feature = "cookie")]
mod cookie;
mod credentials;
mod dial;
#[cfg(feature = "compression-dictionary")]
mod dictionary;
#[cfg(feature = "digest-auth")]
mod digest;
#[cfg(feature = "ece")]
mod encryption;
mod exchange;
#[cfg(feature = "h2")]
mod h2;
#[cfg(feature = "hoba")]
mod hoba;
#[cfg(feature = "hsts")]
mod hsts;
#[cfg(feature = "live-ranges")]
mod live;
mod loopback;
#[cfg(feature = "memento")]
mod memento;
#[cfg(feature = "mutual")]
mod mutual;
mod pool;
#[cfg(feature = "ratelimit")]
mod ratelimit;
#[cfg(feature = "redirect")]
mod redirect;
#[cfg(feature = "scram")]
mod scram;
#[cfg(feature = "signatures")]
mod signatures;
mod source;
#[cfg(any(
    feature = "basic",
    feature = "bearer",
    feature = "concealed",
    feature = "digest-auth",
    feature = "hoba",
    feature = "mutual",
    feature = "scram",
    feature = "signatures"
))]
mod space;
mod stream;
#[cfg(feature = "tls")]
mod tls;
#[cfg(feature = "resumable-upload")]
mod upload;
#[cfg(all(feature = "web-bot-auth", feature = "tls"))]
mod web_bot_auth;
#[cfg(feature = "ws")]
mod websocket;
#[cfg(feature = "webtransport")]
mod webtransport;
#[cfg(feature = "well-known")]
mod well_known;

use std::sync::Arc;

use whitetext_core::date::HttpDate;
use whitetext_core::{
    HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead, Scheme, Uri,
    Version,
};

use crate::body::Body;
use crate::error::{Error, ErrorKind};
use builder::Config;
use pool::{Key, Pool};
use source::Source;
#[cfg(feature = "cache")]
use source::{Commit, Confirmation};
use stream::Stream;

#[cfg(feature = "auth")]
pub use auth::{AuthError, AuthSession, Authenticator, Completed, MAX_ROUNDS, Unauthorized};
#[cfg(feature = "basic")]
pub use basic::BasicAuthenticator;
#[cfg(feature = "bearer")]
pub use bearer::BearerAuthenticator;
pub use builder::Builder;
#[cfg(feature = "cache")]
pub use cache::MemoryCache;
#[cfg(all(feature = "client-hints", feature = "tls"))]
pub use client_hints::ClientHints;
#[cfg(feature = "concealed")]
pub use concealed::ConcealedKeys;
#[cfg(feature = "cookie")]
pub use cookie::CookieJar;
pub use dial::is_public_address;
#[cfg(feature = "compression-dictionary")]
pub(crate) use dictionary::Keeper;
#[cfg(feature = "compression-dictionary")]
pub use dictionary::{DEFAULT_MAX_DICTIONARIES, DEFAULT_MAX_DICTIONARY, Dictionaries};
#[cfg(feature = "digest-auth")]
pub use digest::DigestAuthenticator;
#[cfg(feature = "hoba")]
pub use hoba::HobaAuthenticator;
#[cfg(feature = "hsts")]
pub use hsts::Hsts;
#[cfg(feature = "live-ranges")]
pub use live::LiveResponse;
#[cfg(feature = "memento")]
pub use memento::{MAX_MEMENTO_REQUESTS, MementoResponse};
#[cfg(feature = "mutual")]
pub use mutual::MutualAuthenticator;
#[cfg(feature = "ratelimit")]
pub use ratelimit::RateLimits;
#[cfg(feature = "redirect")]
pub use redirect::{RedirectAttempt, RedirectPolicy};
#[cfg(feature = "scram")]
pub use scram::ScramAuthenticator;
#[cfg(any(
    feature = "basic",
    feature = "bearer",
    feature = "concealed",
    feature = "digest-auth",
    feature = "hoba",
    feature = "mutual",
    feature = "scram",
    feature = "signatures"
))]
pub use space::ProtectionSpace;
#[cfg(all(feature = "h2", feature = "tls"))]
pub use tls::Coalescing;
#[cfg(feature = "resumable-upload")]
pub use upload::{UploadError, UploadOptions};

/// What the caller of [`Client::request_with_informational`] does with
/// interim responses.
type OnInformational = Arc<dyn Fn(ResponseHead) + Send + Sync>;

/// How the client signs one request as an agent.
#[cfg(all(feature = "web-bot-auth", feature = "tls"))]
type Attempt<'a> = web_bot_auth::Attempt<'a>;
#[cfg(not(all(feature = "web-bot-auth", feature = "tls")))]
type Attempt<'a> = &'a std::convert::Infallible;

/// An HTTP client. Cloning it is cheap and shares the connection pool.
#[derive(Clone, Debug)]
pub struct Client {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    config: Config,
    pool: Pool,
    #[cfg(feature = "h2")]
    h2: h2::Connections,
    /// What opens TLS connections, when `https` is supported.
    #[cfg(feature = "tls")]
    tls: Option<tls::Tls>,
    #[cfg(feature = "alt-svc")]
    alt_svc: Arc<alt_svc::Known>,
    /// The addresses that WebSocket handshakes are connecting to.
    #[cfg(feature = "ws")]
    websockets: websocket::Pending,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    /// A client with the default settings.
    pub fn new() -> Self {
        Builder::default().build()
    }

    /// A builder of a client with non-default settings.
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// Sends a `GET` request for `uri`.
    pub async fn get(&self, uri: &str) -> Result<Response<Body>, Error> {
        let uri = Uri::from_bytes(uri.as_bytes()).map_err(|_| ErrorKind::InvalidUri)?;
        let head = RequestHead::from_uri(Method::GET, uri);
        self.request(Request::new(head, Body::empty())).await
    }

    /// Sends a `QUERY` request (RFC 10008) for `uri` whose content, of
    /// media type `content_type`, describes the query.
    ///
    /// QUERY is safe and idempotent: when `content` is held in memory, the
    /// request is sent again on a new connection if a pooled one turns out
    /// to be closed, as [`request`](Self::request) does for any idempotent
    /// request; a streamed `content` is not retried. `Content-Type` is
    /// required: a server must refuse a QUERY request without one
    /// (RFC 10008 §2).
    pub async fn query(
        &self,
        uri: &str,
        content_type: HeaderValue,
        content: impl Into<Body>,
    ) -> Result<Response<Body>, Error> {
        let uri = Uri::from_bytes(uri.as_bytes()).map_err(|_| ErrorKind::InvalidUri)?;
        let mut head = RequestHead::from_uri(Method::QUERY, uri);
        head.headers.insert(HeaderName::CONTENT_TYPE, content_type);
        self.request(Request::new(head, content.into())).await
    }

    /// Submits `form` to `uri` in a `POST` request with
    /// `multipart/form-data` (RFC 7578).
    ///
    /// The form is held in memory. To stream files, or to submit with
    /// another method, see [`form_data`](crate::form_data).
    #[cfg(feature = "form-data")]
    pub async fn post_form(
        &self,
        uri: &str,
        form: &crate::form_data::Form,
    ) -> Result<Response<Body>, Error> {
        let uri = Uri::from_bytes(uri.as_bytes()).map_err(|_| ErrorKind::InvalidUri)?;
        let (content_type, content) = crate::form_data::encode(form)?;
        let mut head = RequestHead::from_uri(Method::POST, uri);
        head.headers.insert(HeaderName::CONTENT_TYPE, content_type);
        self.request(Request::new(head, content.into())).await
    }

    /// Sends `request` and returns the response once its head arrives; its
    /// body streams in as it is read.
    ///
    /// The request needs an authority and the scheme `http`, without
    /// credentials ([`Builder::allow_insecure_credentials`]), or `https`
    /// with `Builder::tls` (feature `tls`). `Host`,
    /// `User-Agent` and the body framing (`Content-Length` for a body of
    /// known length, chunked otherwise) are added when absent. The chunked
    /// coding assumes an HTTP/1.1 server (RFC 9112 §6.1); for a server
    /// that may only speak HTTP/1.0, send a body of known length. A request
    /// whose body is held in memory is sent again, once, on a new
    /// connection when a pooled connection turns out to be closed before
    /// any response arrives, if its method is idempotent (RFC 9110 §9.2.2):
    /// the server may have acted on the first attempt.
    ///
    /// With an authenticator (`Builder::authenticator`, feature `auth`), a
    /// `401` response whose challenges it answers is dropped and the
    /// request sent again with the credentials in `Authorization`: once,
    /// or as many times as the authenticator's session takes, up to four
    /// (`client::MAX_ROUNDS`). A session that refuses the final response
    /// (a wrong proof of the server in `Authentication-Info`, say) fails
    /// the request with `ErrorKind::Authentication`.
    /// With `Builder::follow_redirects` (feature `redirect`), redirects are
    /// followed, each hop answering challenges on its own.
    ///
    /// A `CONNECT` request must have an empty body and no framing fields
    /// (RFC 9110 §9.3.6). Over HTTP/1.1, protocol switches are not taken: a
    /// 101 (Switching Protocols) response or a 2xx response to `CONNECT`
    /// ends the exchange with an empty body and the connection is dropped,
    /// so no data of another protocol is ever sent optimistically
    /// (RFC 9931), and the connection of a refused `CONNECT` is not reused.
    /// With HTTP/2 prior knowledge, `CONNECT` is not supported, except an
    /// extended `CONNECT` with the `extended-connect` feature (RFC 8441),
    /// whose body is the tunnel's data (see the module docs).
    pub async fn request(&self, request: Request<Body>) -> Result<Response<Body>, Error> {
        self.route(request, None).await
    }

    /// Sends `request` as [`request`](Self::request) does, and calls
    /// `on_informational` with each interim (1xx) response that comes
    /// before the final one, such as 103 (Early Hints, RFC 8297), whose
    /// `Link` fields name resources worth loading while the server
    /// prepares its answer.
    ///
    /// `on_informational` runs on the task that drives the connection, so
    /// it should return quickly and must not panic: in HTTP/2 that task
    /// carries every request to the host, and a panic fails them all.
    /// Nothing limits how many interim responses a server sends, so a
    /// callback that keeps them should bound what it keeps (for example
    /// with a bounded channel and `try_send`). 100 (Continue) is passed on
    /// too. When the request is sent again (see [`request`](Self::request):
    /// after a stale connection, a challenge or a redirect), interim
    /// responses to every attempt are passed on; a response the cache
    /// answers has none.
    pub async fn request_with_informational<F>(
        &self,
        request: Request<Body>,
        on_informational: F,
    ) -> Result<Response<Body>, Error>
    where
        F: Fn(ResponseHead) + Send + Sync + 'static,
    {
        let on_informational: OnInformational = Arc::new(on_informational);
        self.route(request, Some(&on_informational)).await
    }

    /// Sends `request` through every layer that the client has.
    async fn route(
        &self,
        mut request: Request<Body>,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        self.protect(&mut request.head)?;
        #[cfg(feature = "compression")]
        return self.decompressed(request, on_informational).await;
        #[cfg(not(feature = "compression"))]
        {
            #[cfg(feature = "ece")]
            let encrypted = self.ask_encrypted(&mut request.head);
            let response = self.redirected(request, on_informational).await?;
            #[cfg(feature = "ece")]
            let response = self.decrypted(encrypted, response)?;
            Ok(response)
        }
    }

    /// Sends `request`, following redirects if they are to be followed.
    async fn redirected(
        &self,
        request: Request<Body>,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        #[cfg(feature = "redirect")]
        if self.inner.config.max_redirects > 0 {
            return self
                .follow(request, self.inner.config.max_redirects, on_informational)
                .await;
        }
        self.authenticated(request, on_informational).await
    }

    /// Sends `request`, answering challenges if an authenticator is set.
    async fn authenticated(
        &self,
        request: Request<Body>,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        #[cfg(feature = "auth")]
        if let Some(authenticator) = &self.inner.config.authenticator {
            return auth::exchange(self, &*authenticator.0, request, on_informational).await;
        }
        let (response, source) = self.send(request, on_informational).await?;
        source.commit();
        Ok(response)
    }

    /// Sends `request` through the cache, if there is one, with where the
    /// response came from.
    async fn send(
        &self,
        request: Request<Body>,
        on_informational: Option<&OnInformational>,
    ) -> Result<(Response<Body>, Source), Error> {
        // Cookies go in before the cache looks at the request, since a
        // stored response may vary on them.
        #[cfg(feature = "cookie")]
        let request = {
            let (mut head, body) = request.into_parts();
            self.add_cookies(&mut head);
            Request::new(head, body)
        };
        // So do Client Hints, for the same reason (RFC 8942 §3.2).
        #[cfg(all(feature = "client-hints", feature = "tls"))]
        let request = {
            let (mut head, body) = request.into_parts();
            self.add_hints(&mut head);
            Request::new(head, body)
        };
        #[cfg(feature = "compression-dictionary")]
        let kept = self.dictionary_request(&request.head);
        let result = self.through_cache(request, on_informational).await;
        #[cfg(feature = "compression-dictionary")]
        let result =
            result.map(|(response, source)| (self.keep_dictionary(kept, response), source));
        result
    }

    /// Answers `request` from the cache, if there is one, or sends it.
    async fn through_cache(
        &self,
        request: Request<Body>,
        on_informational: Option<&OnInformational>,
    ) -> Result<(Response<Body>, Source), Error> {
        #[cfg(feature = "cache")]
        if let Some(cache) = &self.inner.config.cache {
            return cache::send(self, cache, request, on_informational).await;
        }
        self.transmit(request, on_informational)
            .await
            .map(|(response, _)| (response, Source::Network(None)))
    }

    /// Sends `request` to the server, signed as an agent if it is to be; the
    /// response, and when the request was sent.
    #[cfg(all(feature = "web-bot-auth", feature = "tls"))]
    async fn transmit(
        &self,
        request: Request<Body>,
        on_informational: Option<&OnInformational>,
    ) -> Result<(Response<Body>, HttpDate), Error> {
        // Boxed, as in `transmit_once`.
        match self.inner.config.bot.for_request(&request.head) {
            Some(bot) => Box::pin(bot.exchange(self, request, on_informational)).await,
            None => Box::pin(self.transmit_once(request, on_informational, None)).await,
        }
    }

    /// Sends `request` to the server; the response, and when the request was
    /// sent.
    #[cfg(not(all(feature = "web-bot-auth", feature = "tls")))]
    fn transmit(
        &self,
        request: Request<Body>,
        on_informational: Option<&OnInformational>,
    ) -> impl Future<Output = Result<(Response<Body>, HttpDate), Error>> {
        self.transmit_once(request, on_informational, None)
    }

    /// Sends `request` to the server; the response, and when the request was
    /// sent.
    async fn transmit_once(
        &self,
        request: Request<Body>,
        on_informational: Option<&OnInformational>,
        attempt: Option<&mut Attempt<'_>>,
    ) -> Result<(Response<Body>, HttpDate), Error> {
        let (mut head, body) = request.into_parts();
        #[cfg(feature = "cookie")]
        let cookie_target = self.cookie_target(&head);
        #[cfg(all(feature = "client-hints", feature = "tls"))]
        let hint_origin = self.hint_origin(&head);
        #[cfg(feature = "compression-dictionary")]
        let (offered, method) = (self.offer_dictionary(&mut head), head.method.clone());
        let key = self.prepare(&mut head, &body)?;
        // Before the request is signed, which has a time. Boxed, since most
        // requests do not wait.
        #[cfg(feature = "ratelimit")]
        let mut admitted = Box::pin(self.await_quota(&key, &head)).await?;
        let sent = crate::clock::now();
        #[cfg(feature = "signatures")]
        let expected = self.sign(&mut head, &body, attempt)?;
        #[cfg(not(feature = "signatures"))]
        let _ = attempt;
        #[cfg(feature = "ratelimit")]
        if let Some(admitted) = &mut admitted {
            admitted.sending();
        }
        // Boxed, since this is most of the state of a request, which the
        // futures of all layers above, and the caller's, would hold inline.
        let exchange = Box::pin(self.dispatch(&key, head, body, on_informational));
        let response = exchange.await;
        // As the server sent it, whether or not it can be used.
        #[cfg(feature = "ratelimit")]
        if let Some(admitted) = admitted {
            admitted.end(response.as_ref().map(|response| &response.head));
        }
        // Before anything is done with what the response says.
        #[cfg(feature = "signatures")]
        let response = match (&expected, response) {
            (Some(expected), Ok(response)) => expected.check(response),
            (_, response) => response,
        };
        #[cfg(feature = "compression-dictionary")]
        let response = match offered {
            Some(offered) => response.map(|r| self.decode_dictionary(&method, r, &offered)),
            None => response,
        };
        #[cfg(feature = "cookie")]
        if let Ok(response) = &response {
            self.store_cookies(cookie_target.as_ref(), &response.head);
        }
        #[cfg(feature = "hsts")]
        if let Ok(response) = &response {
            self.note_policy(&key, &response.head);
        }
        #[cfg(all(feature = "client-hints", feature = "tls"))]
        if let Ok(response) = &response {
            self.note_opt_in(hint_origin.as_ref(), &response.head);
        }
        // A 419 (Purpose Declined) is not for display: its content, which
        // should be empty, is discarded (draft-ietf-httpbis-pre-denied-01
        // §2). Dropping a body the server did send closes the connection.
        #[cfg(feature = "pre-denied")]
        let response = response.map(|mut response| {
            if whitetext_core::pre_denied::discards_content(response.status()) {
                let mut empty = Body::empty();
                empty.inherit(&response.body);
                response.body = empty;
            }
            response
        });
        #[cfg(feature = "alt-svc")]
        if let Ok(response) = &response {
            self.inner
                .alt_svc
                .record_response(&key.origin(), &response.head);
        }
        response.map(|response| (response, sent))
    }

    /// Sends a prepared request to the server.
    async fn dispatch(
        &self,
        key: &Key,
        head: RequestHead,
        body: Body,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        #[cfg(feature = "tls")]
        if key.secure {
            return self.dispatch_tls(key, head, body, on_informational).await;
        }
        #[cfg(feature = "h2")]
        if let Some(config) = &self.inner.config.http2 {
            let connector = self.inner.h2_connector(config);
            return self
                .inner
                .h2
                .send(key, head, body, &connector, on_informational.cloned())
                .await;
        }
        self.dispatch_http1(key, None, head, body, on_informational)
            .await
    }

    /// Sends a prepared request over HTTP/1.1, on `first`, with whether it
    /// was used before, or on an idle connection if there is one.
    async fn dispatch_http1(
        &self,
        key: &Key,
        first: Option<(pool::Pooled, bool)>,
        head: RequestHead,
        body: Body,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        let retry = if head.method.is_idempotent() {
            body.try_clone()
        } else {
            None
        };
        let idle = || Some((self.inner.pool.take(key)?, true));
        let (pooled, reused) = match first.or_else(idle) {
            Some(first) => first,
            None => (self.connect(key).await?, false),
        };
        let retry_head = retry.as_ref().map(|_| head.clone());
        let result = exchange::run(
            pooled,
            Request::new(head, body),
            self.pool_slot(key),
            on_informational.cloned(),
        )
        .await;
        match (result, retry, retry_head) {
            (Err(error), Some(body), Some(head)) if reused && exchange::is_stale(&error) => {
                let pooled = self.connect(key).await?;
                let request = Request::new(head, body);
                exchange::run(
                    pooled,
                    request,
                    self.pool_slot(key),
                    on_informational.cloned(),
                )
                .await
            }
            (result, _, _) => result,
        }
    }

    fn pool_slot(&self, key: &Key) -> pool::Slot {
        pool::Slot::new(Arc::downgrade(&self.inner), key.clone())
    }

    /// Checks the target and adds the fields the request needs.
    fn prepare(&self, head: &mut RequestHead, body: &Body) -> Result<Key, Error> {
        let scheme = head.scheme.as_ref().ok_or(ErrorKind::InvalidUri)?;
        if !self.supports(scheme) {
            return Err(ErrorKind::UnsupportedScheme.into());
        }
        let secure = *scheme == Scheme::HTTPS;
        let authority = head.authority.as_ref().ok_or(ErrorKind::InvalidUri)?;
        let host = pool::unbracketed(authority.host());
        let default_port = if secure { 443 } else { 80 };
        let port = authority.port().unwrap_or(default_port);
        let key = Key::new(secure, host.to_ascii_lowercase(), port);
        head.version = Version::Http11;
        if let Some(agent) = &self.inner.config.user_agent
            && !head.headers.contains(HeaderName::USER_AGENT)
        {
            head.headers.append(HeaderName::USER_AGENT, agent.clone());
        }
        // A CONNECT request has no content (RFC 9110 §9.3.6); data meant for
        // the tunnel waits for the 2xx response (RFC 9931 §8), which this
        // client does not take: it is refused before any connection. An
        // extended CONNECT (RFC 8441) is HTTP/2 only, where the stream's
        // DATA frames carry the tunnel (RFC 9113 §8.5); HTTP/1.1, which
        // RFC 9931 is about, refuses its protocol.
        if head.method == Method::CONNECT
            && head.protocol.is_none()
            && (body.length() != Some(0)
                || head.headers.contains(HeaderName::CONTENT_LENGTH)
                || head.headers.contains(HeaderName::TRANSFER_ENCODING))
        {
            return Err(whitetext_h1::Error::from(whitetext_h1::ErrorKind::User(
                whitetext_h1::UserError::InvalidHead,
            ))
            .into());
        }
        if !head.headers.contains(HeaderName::CONTENT_LENGTH)
            && !head.headers.contains(HeaderName::TRANSFER_ENCODING)
        {
            match body.length() {
                // Methods without body semantics send no framing fields
                // for an empty body (RFC 9110 §8.6).
                Some(0)
                    if matches!(
                        head.method,
                        Method::GET
                            | Method::HEAD
                            | Method::DELETE
                            | Method::OPTIONS
                            | Method::TRACE
                            | Method::CONNECT
                    ) => {}
                Some(length) => head
                    .headers
                    .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(length)),
                None => head.headers.append(
                    HeaderName::TRANSFER_ENCODING,
                    HeaderValue::from_static("chunked"),
                ),
            }
        }
        Ok(key)
    }

    /// Whether the client sends requests for `scheme`.
    fn supports(&self, scheme: &Scheme) -> bool {
        #[cfg(feature = "tls")]
        if *scheme == Scheme::HTTPS {
            return self.inner.tls.is_some();
        }
        *scheme == Scheme::HTTP
    }

    /// Whether tunnels and WebSocket connections to `scheme` are extended
    /// `CONNECT` requests over HTTP/2 rather than HTTP/1.1 upgrades.
    #[cfg(all(feature = "h2", any(feature = "ws", feature = "capsule")))]
    fn tunnels_over_http2(&self, scheme: Option<&Scheme>) -> bool {
        let config = &self.inner.config;
        #[cfg(feature = "tls")]
        if scheme == Some(&Scheme::HTTPS) {
            #[cfg(feature = "extended-connect")]
            return config.https_extended_connect;
            #[cfg(not(feature = "extended-connect"))]
            return false;
        }
        let _ = scheme;
        config.http2.is_some()
    }

    /// Opens a connection for HTTP/1.1.
    async fn connect(&self, key: &Key) -> Result<pool::Pooled, Error> {
        #[cfg(feature = "tls")]
        if key.secure {
            return self.connect_tls(key).await;
        }
        let connect = self.inner.config.dial.connect(key.address());
        let stream = match self.inner.config.connect_timeout {
            Some(timeout) => tokio::time::timeout(timeout, connect)
                .await
                .map_err(|_| ErrorKind::Timeout)??,
            None => connect.await?,
        };
        let _ = stream.set_nodelay(true);
        Ok(self.inner.pooled(Stream::Tcp(stream)))
    }
}

impl Inner {
    /// A new HTTP/1.1 connection over `io`.
    fn pooled(&self, io: Stream) -> pool::Pooled {
        pool::Pooled {
            io,
            conn: self.http1(),
        }
    }

    /// How to open and run an HTTP/2 connection with `config`.
    #[cfg(feature = "h2")]
    fn h2_connector(&self, config: &whitetext_h2::Config) -> h2::Connector {
        h2::Connector {
            connect_timeout: self.config.connect_timeout,
            dial: self.config.dial.clone(),
            config: config.clone(),
            idle_timeout: self.config.idle_timeout,
            #[cfg(feature = "alt-svc")]
            alt_svc: self.alt_svc.clone(),
            #[cfg(feature = "webtransport")]
            webtransport: self.config.webtransport.clone().unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod tests;
