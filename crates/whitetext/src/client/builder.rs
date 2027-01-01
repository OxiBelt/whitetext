//! The settings of a [`Client`] and what builds one.

use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "compression")]
use whitetext_compression::DecodeOptions;
use whitetext_core::HeaderValue;
use whitetext_h1::Limits;

#[cfg(feature = "auth")]
use super::Authenticator;
#[cfg(all(feature = "client-hints", feature = "tls"))]
use super::ClientHints;
#[cfg(feature = "concealed")]
use super::ConcealedKeys;
#[cfg(feature = "cookie")]
use super::CookieJar;
#[cfg(feature = "compression-dictionary")]
use super::Dictionaries;
#[cfg(feature = "hsts")]
use super::Hsts;
#[cfg(feature = "cache")]
use super::MemoryCache;
#[cfg(feature = "redirect")]
use super::RedirectPolicy;
#[cfg(feature = "alt-svc")]
use super::alt_svc;
#[cfg(feature = "auth")]
use super::auth;
#[cfg(feature = "h2")]
use super::h2;
use super::pool::Pool;
#[cfg(feature = "redirect")]
use super::redirect;
#[cfg(feature = "signatures")]
use super::signatures::Signatures;
#[cfg(feature = "tls")]
use super::tls;
#[cfg(feature = "ws")]
use super::websocket;
use super::{Client, Inner};
#[cfg(all(
    feature = "datagram-compression",
    any(feature = "connect-ip", feature = "connect-udp")
))]
use crate::datagram_compression::DatagramCompression;
#[cfg(feature = "ece")]
use crate::encryption::Decryption;

/// Client settings.
#[derive(Clone, Debug)]
pub(super) struct Config {
    pub(super) limits: Limits,
    pub(super) connect_timeout: Option<Duration>,
    /// Opens TCP connections.
    pub(super) dial: super::dial::Dial,
    pub(super) idle_timeout: Duration,
    pub(super) max_idle_per_host: usize,
    pub(super) user_agent: Option<HeaderValue>,
    /// Whether credentials may go out in cleartext.
    pub(super) insecure_credentials: bool,
    /// The HTTP/2 settings, when requests use `h2c` with prior knowledge.
    #[cfg(feature = "h2")]
    pub(super) http2: Option<whitetext_h2::Config>,
    /// The TLS settings, with a configuration when `https` is supported.
    #[cfg(feature = "tls")]
    pub(super) tls: tls::Settings,
    /// The HTTP/2 settings of `https` connections, when they offer it.
    #[cfg(all(feature = "h2", feature = "tls"))]
    pub(super) https_http2: Option<whitetext_h2::Config>,
    /// Whether `https` origins share HTTP/2 connections.
    #[cfg(all(feature = "h2", feature = "tls"))]
    pub(super) coalescing: tls::Coalescing,
    /// Whether tunnels to `https` targets use HTTP/2.
    #[cfg(all(feature = "extended-connect", feature = "tls"))]
    pub(super) https_extended_connect: bool,
    /// The settings of WebTransport sessions.
    #[cfg(feature = "webtransport")]
    pub(super) webtransport: Option<whitetext_core::webtransport::Config>,
    /// Answers `401` challenges.
    #[cfg(feature = "auth")]
    pub(super) authenticator: Option<auth::Shared>,
    /// Authenticates requests on their TLS connections.
    #[cfg(feature = "concealed")]
    pub(super) concealed: ConcealedKeys,
    /// Signs requests and verifies responses.
    #[cfg(feature = "signatures")]
    pub(super) signatures: Signatures,
    /// Signs requests as those of an agent.
    #[cfg(all(feature = "web-bot-auth", feature = "tls"))]
    pub(super) bot: super::web_bot_auth::Bot,
    /// The most redirects a request follows; 0 follows none.
    #[cfg(feature = "redirect")]
    pub(super) max_redirects: usize,
    /// Decides which redirects are followed.
    #[cfg(feature = "redirect")]
    pub(super) redirect_policy: Option<redirect::Shared>,
    /// Answers requests from stored responses.
    #[cfg(feature = "cache")]
    pub(super) cache: Option<MemoryCache>,
    /// How many origins the cache of alternative services holds.
    #[cfg(feature = "alt-svc")]
    pub(super) alt_svc_origins: usize,
    /// Whether requests go to alternative services.
    #[cfg(all(feature = "alt-svc", feature = "tls"))]
    pub(super) use_alternatives: bool,
    /// Stores the cookies of responses and adds them to requests.
    #[cfg(feature = "cookie")]
    pub(super) cookie_jar: Option<CookieJar>,
    /// The hosts to reach over TLS only.
    #[cfg(feature = "hsts")]
    pub(super) hsts: Option<Hsts>,
    /// Sends hints to the origins that opted in to them.
    #[cfg(all(feature = "client-hints", feature = "tls"))]
    pub(super) client_hints: Option<ClientHints>,
    /// Asks for encoded responses and decodes them.
    #[cfg(feature = "compression")]
    pub(super) decompress: Option<DecodeOptions>,
    /// Decrypts responses.
    #[cfg(feature = "ece")]
    pub(super) decryption: Option<Decryption>,
    /// Keeps compression dictionaries and offers them.
    #[cfg(feature = "compression-dictionary")]
    pub(super) dictionaries: Option<Dictionaries>,
    /// Compresses the datagrams of tunnels.
    #[cfg(all(
        feature = "datagram-compression",
        any(feature = "connect-ip", feature = "connect-udp")
    ))]
    pub(super) datagram_compression: Option<DatagramCompression>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            limits: Limits::DEFAULT,
            connect_timeout: Some(Duration::from_secs(10)),
            dial: Default::default(),
            idle_timeout: Duration::from_secs(90),
            max_idle_per_host: 8,
            user_agent: Some(HeaderValue::from_static(concat!(
                "whitetext/",
                env!("CARGO_PKG_VERSION")
            ))),
            insecure_credentials: false,
            #[cfg(feature = "h2")]
            http2: None,
            #[cfg(feature = "tls")]
            tls: tls::Settings::default(),
            #[cfg(all(feature = "h2", feature = "tls"))]
            https_http2: Some(tls::http2_config(Default::default())),
            #[cfg(all(feature = "h2", feature = "tls"))]
            coalescing: tls::Coalescing::Off,
            #[cfg(all(feature = "extended-connect", feature = "tls"))]
            https_extended_connect: false,
            #[cfg(feature = "webtransport")]
            webtransport: None,
            #[cfg(feature = "auth")]
            authenticator: None,
            #[cfg(feature = "concealed")]
            concealed: ConcealedKeys::new(),
            #[cfg(feature = "signatures")]
            signatures: Signatures::default(),
            #[cfg(all(feature = "web-bot-auth", feature = "tls"))]
            bot: Default::default(),
            #[cfg(feature = "redirect")]
            max_redirects: 0,
            #[cfg(feature = "redirect")]
            redirect_policy: None,
            #[cfg(feature = "cache")]
            cache: None,
            #[cfg(feature = "alt-svc")]
            alt_svc_origins: 256,
            #[cfg(all(feature = "alt-svc", feature = "tls"))]
            use_alternatives: false,
            #[cfg(feature = "cookie")]
            cookie_jar: None,
            #[cfg(feature = "hsts")]
            hsts: None,
            #[cfg(all(feature = "client-hints", feature = "tls"))]
            client_hints: None,
            #[cfg(feature = "compression")]
            decompress: None,
            #[cfg(feature = "ece")]
            decryption: None,
            #[cfg(feature = "compression-dictionary")]
            dictionaries: None,
            #[cfg(all(
                feature = "datagram-compression",
                any(feature = "connect-ip", feature = "connect-udp")
            ))]
            datagram_compression: None,
        }
    }
}

/// Builds a [`Client`].
#[derive(Debug, Default)]
pub struct Builder {
    pub(super) config: Config,
}

impl Builder {
    /// The limits on what a server can make a connection buffer.
    pub fn limits(mut self, limits: Limits) -> Self {
        self.config.limits = limits;
        self
    }

    /// How long connecting may take, with the TLS handshake for `https`
    /// (default 10 s; `None` for no limit). Without a limit, a connection
    /// attempt that hangs lasts as long as a request waits for it.
    /// For a WebSocket over HTTP/1.1, which resolves the host itself to
    /// open one connection at a time to each address (RFC 6455 §4.1), it
    /// bounds resolving and each address's attempt separately.
    pub fn connect_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.config.connect_timeout = timeout;
        self
    }

    /// How long an idle connection stays in the pool (default 90 s).
    pub fn idle_timeout(mut self, timeout: Duration) -> Self {
        self.config.idle_timeout = timeout;
        self
    }

    /// The most idle connections kept per host (default 8; 0 disables
    /// reuse).
    pub fn max_idle_per_host(mut self, max: usize) -> Self {
        self.config.max_idle_per_host = max;
        self
    }

    /// The `User-Agent` added to requests that have none (default
    /// `whitetext/<version>`; `None` to add none).
    pub fn user_agent(mut self, value: Option<HeaderValue>) -> Self {
        self.config.user_agent = value;
        self
    }

    /// Whether requests use HTTP/2 over cleartext (`h2c`) with prior
    /// knowledge (default off): the client sends the HTTP/2 preface at
    /// once, so every server it talks to must speak HTTP/2. Requests to a
    /// host share one connection, as many at a time as the server allows.
    /// `limits`, `max_idle_per_host` and the HTTP/1.1 retry do not apply.
    /// A request that a closing connection did not send goes to a new one,
    /// and a request the server refused unprocessed (`REFUSED_STREAM`, or
    /// above the last stream of `GOAWAY`) is sent once more if its body is
    /// in memory and at most 64 KiB.
    #[cfg(feature = "h2")]
    pub fn http2_prior_knowledge(mut self, enabled: bool) -> Self {
        let current = self.config.http2.take();
        self.config.http2 = if enabled {
            Some(current.unwrap_or_default())
        } else {
            None
        };
        self
    }

    /// The HTTP/2 settings and limits, and turns HTTP/2 with prior
    /// knowledge on. Over `h2c` a client MUST ignore `ORIGIN` frames
    /// (RFC 8336 §2.2), so `Config::initial_origin` is cleared.
    #[cfg_attr(
        feature = "secondary-certificates",
        doc = "So is `Config::server_certificates`: they are for TLS."
    )]
    #[cfg(feature = "h2")]
    #[cfg_attr(
        not(any(feature = "origin-frame", feature = "secondary-certificates")),
        allow(unused_mut)
    )]
    pub fn http2_config(mut self, mut config: whitetext_h2::Config) -> Self {
        #[cfg(feature = "origin-frame")]
        {
            config.initial_origin = None;
        }
        #[cfg(feature = "secondary-certificates")]
        {
            config.server_certificates = false;
        }
        self.config.http2 = Some(config);
        self
    }

    /// Follows up to `max` redirects (`301`, `302`, `303`, `307`, `308`,
    /// RFC 9110 §15.4) for each request, returning the last response; 0,
    /// the default, follows none. A request that ran out of redirects
    /// returns the last redirect response.
    ///
    /// A redirect to a scheme the client does not support, a `Location`
    /// that is missing or invalid, and a `307` or `308` for a request whose
    /// body is not held in memory are not followed: the redirect response
    /// is returned. When the origin changes, `Authorization`,
    /// `Proxy-Authorization`, cookies and `Host` are not sent to the new
    /// one; a `303` (and a `301` or `302` for `POST`) turns the request
    /// into a `GET` without content
    /// ([`Redirect::apply`](crate::redirect::Redirect::apply)). Other
    /// fields are sent on: a [`RedirectPolicy`] removes the ones that must
    /// not reach another origin. With redirects on, a body held in memory
    /// is kept for sending it again, shared until it is sent.
    #[cfg(feature = "redirect")]
    pub fn follow_redirects(mut self, max: usize) -> Self {
        self.config.max_redirects = max;
        self
    }

    /// Asks `policy` before following each redirect
    /// ([`follow_redirects`](Self::follow_redirects)): it can refuse it or
    /// change the next request. Without one, every redirect to a
    /// scheme the client supports is followed, up to the limit, even from
    /// `https` to `http` (without credentials in cleartext,
    /// [`allow_insecure_credentials`](Self::allow_insecure_credentials)).
    #[cfg(feature = "redirect")]
    pub fn redirect_policy(mut self, policy: impl RedirectPolicy + 'static) -> Self {
        self.config.redirect_policy = Some(redirect::Shared(Arc::new(policy)));
        self
    }

    /// Answers the challenges of `401 Unauthorized` responses: the request
    /// is sent again with the credentials `authenticator` returns (RFC
    /// 9110 §11.6.2), if its body is held in memory: once, or over as many
    /// round trips as the authenticator's
    /// [`AuthSession`](super::AuthSession) takes. Off by default.
    ///
    /// The authenticator must scope its credentials to the origin and realm
    /// they are for ([`Authenticator`]). With an authenticator, the client
    /// keeps a reference to every body held in memory until the response
    /// head arrives, so that it can send it again; the data is shared
    /// while it is kept and copied when it is sent.
    #[cfg(feature = "auth")]
    pub fn authenticator(mut self, authenticator: impl Authenticator + 'static) -> Self {
        self.config.authenticator = Some(auth::Shared(Arc::new(authenticator)));
        self
    }

    /// Keeps cookies in `jar` (draft-ietf-httpbis-rfc6265bis-22): the
    /// cookies that responses set, interim ones excepted, are stored, and
    /// each request that has no `Cookie` field gets one with the jar's
    /// cookies for its target. Each redirect hop and each attempt after a
    /// challenge stores and gets cookies on its own; responses from the
    /// cache set none. WebSocket handshakes use the jar too, including
    /// the cookies of a valid 101 (Switching Protocols) response;
    /// tunnels (`open_tunnel` and `connect_udp`, and any other `CONNECT`
    /// request) do not. Binary requests (`send_binary`) do, as they
    /// use the client's other settings: a gateway that relays requests of
    /// several parties should send them with a client without a jar.
    ///
    /// Who clears the jar must forget the opt-ins to Client Hints too, if
    /// the client has any (`Builder::client_hints`, RFC 8942 §4.1).
    #[cfg(feature = "cookie")]
    pub fn cookie_jar(mut self, jar: CookieJar) -> Self {
        self.config.cookie_jar = Some(jar);
        self
    }

    /// Answers requests from `cache` when it can, revalidating and storing
    /// responses as RFC 9111 allows ([`MemoryCache`]). Off by default.
    /// Each hop of a redirect and each attempt after a challenge goes
    /// through the cache on its own.
    #[cfg(feature = "cache")]
    pub fn cache(mut self, cache: MemoryCache) -> Self {
        self.config.cache = Some(cache);
        self
    }

    /// How many origins the client keeps the alternative services of
    /// (RFC 7838, default 256; 0 keeps none). See [`Client::alternatives`].
    #[cfg(feature = "alt-svc")]
    pub fn alt_svc_origins(mut self, max: usize) -> Self {
        self.config.alt_svc_origins = max;
        self
    }

    /// The client.
    #[cfg_attr(not(feature = "webtransport"), allow(unused_mut))]
    pub fn build(mut self) -> Client {
        #[cfg(feature = "webtransport")]
        self.config.announce_webtransport();
        Client {
            inner: Arc::new(Inner {
                pool: Pool::new(self.config.max_idle_per_host, self.config.idle_timeout),
                #[cfg(feature = "h2")]
                h2: h2::Connections::default(),
                #[cfg(feature = "tls")]
                tls: tls::Tls::new(&self.config),
                #[cfg(feature = "alt-svc")]
                alt_svc: Arc::new(alt_svc::Known::new(self.config.alt_svc_origins)),
                #[cfg(feature = "ws")]
                websockets: websocket::Pending::default(),
                config: self.config,
            }),
        }
    }
}
