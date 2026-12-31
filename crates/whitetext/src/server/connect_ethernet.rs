//! A service that proxies Ethernet frames
//! (draft-ietf-masque-connect-ethernet-18).

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use whitetext_core::connect_ethernet::{self, Link, Template, UPGRADE_TOKEN};
use whitetext_core::proxy_status::ErrorType;
use whitetext_core::{HeaderName, Request, RequestHead, Response, StatusCode};

use super::Service;
use super::refusal::{failure, refuse};
use crate::body::Body;
use crate::capsule::{Accept, Config, Upgrade};
use crate::connect_ethernet::{EthernetTunnel, FrameDevice, driver};
use crate::error::Error;
use crate::tls::TlsInfo;

/// Where the tunnels of an [`EthernetProxy`] lead: an Ethernet segment that
/// gives each client a port of its own.
///
/// A port is a [`FrameDevice`], such as a new TAP interface that the
/// application adds to a bridge of the operating system, and the [`Link`]
/// that says which frames of the client get to it. The proxy drops the
/// device when the tunnel ends.
///
/// The proxy is no bridge: it does not pass frames from one client to
/// another. What the devices lead to has to forward broadcasts, learn
/// addresses and prevent loops, for example with the Spanning Tree
/// Protocol (§7).
///
/// Implemented for functions of an [`EthernetClient`] that give such a
/// future.
pub trait EthernetSegment: Send + Sync + 'static {
    /// The port of a client.
    type Device: FrameDevice + 'static;

    /// Attaches `client` to the segment, or refuses its request with an
    /// error, such as [`ErrorType::HttpRequestDenied`] (403) or
    /// [`ErrorType::ConnectionLimitReached`] (503). The client gets its
    /// answer only once the future completes, so give it a limit.
    fn attach(
        &self,
        client: EthernetClient,
    ) -> impl Future<Output = Result<(Self::Device, Link), ErrorType>> + Send;
}

impl<F, A, D> EthernetSegment for F
where
    F: Fn(EthernetClient) -> A + Send + Sync + 'static,
    A: Future<Output = Result<(D, Link), ErrorType>> + Send,
    D: FrameDevice + 'static,
{
    type Device = D;

    fn attach(
        &self,
        client: EthernetClient,
    ) -> impl Future<Output = Result<(D, Link), ErrorType>> + Send {
        self(client)
    }
}

/// A client that asks an [`EthernetProxy`] for a tunnel.
#[derive(Clone, Debug)]
pub struct EthernetClient {
    head: RequestHead,
    variables: BTreeMap<String, String>,
    tls: Option<TlsInfo>,
}

impl EthernetClient {
    /// Its request.
    pub fn head(&self) -> &RequestHead {
        &self.head
    }

    /// The values that it gave the variables of the proxy's template, such
    /// as one that names a VLAN (§9.2). They can be any text: see
    /// [`Template::match_variables`].
    pub fn variables(&self) -> &BTreeMap<String, String> {
        &self.variables
    }

    /// The TLS connection of the request, with the client's certificates;
    /// `None` for one in cleartext, which
    /// [`allow_cleartext`](EthernetProxy::allow_cleartext) let through.
    pub fn tls(&self) -> Option<&TlsInfo> {
        self.tls.as_ref()
    }
}

/// Wraps a [`Service`] so that `connect-ethernet` requests
/// (draft-ietf-masque-connect-ethernet-18) are served as an Ethernet proxy
/// on an [`EthernetSegment`] and the others reach the service.
///
/// A request for `connect-ethernet` (an HTTP/1.1 `Upgrade` or, with
/// [`Builder::extended_connect`](super::Builder::extended_connect), an
/// HTTP/2 extended `CONNECT`) has to come over TLS (§4) and match the
/// proxy's [`Template`]: one in cleartext gets 403, one that breaks §4.2 or
/// §4.4 gets 400, one outside the template 404, and one that was sent in TLS
/// early data 425. Then the segment attaches the client or refuses it.
/// Refusals of the segment and of cleartext have a `Proxy-Status` member,
/// named after the template's host unless [`name`](Self::name) says
/// otherwise. Over HTTP/1.1, every refusal closes the connection.
///
/// Frames go both ways until the client ends the tunnel, the device
/// closes or fails, or [`idle_timeout`](Self::idle_timeout) says. Those
/// that the client's [`Link`] does not take are dropped, and
/// [`FrameDevice::dropped`] learns of them.
///
/// Whoever gets a tunnel can do what a host that is plugged into the
/// segment can: reach its hosts, pass for one of them, and take part in its
/// bridges' protocols. So serve authenticated clients only (§10): with a
/// client certificate, or with a service such as `RequireBasic` around this
/// one. Give a client that is one host a
/// [`SourceFilter`](connect_ethernet::SourceFilter), and let the bridge
/// drop the protocols of bridges from it (on Linux, `bpdu_guard`).
///
/// ```no_run
/// # struct Tap;
/// # impl whitetext::connect_ethernet::FrameDevice for Tap {
/// #     async fn recv(&self, _: &mut [u8]) -> std::io::Result<usize> { Ok(0) }
/// #     async fn send(&self, _: &[u8]) -> std::io::Result<()> { Ok(()) }
/// # }
/// # impl Tap {
/// #     async fn on_bridge(_: &str) -> std::io::Result<Self> { Ok(Self) }
/// # }
/// # async fn run(
/// #     tls: whitetext::tls::browntls::ServerConfig,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::connect_ethernet::{Link, SourceFilter, Template};
/// use whitetext::proxy_status::ErrorType;
/// use whitetext::server::{EthernetClient, EthernetProxy, Server};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// /// A TAP interface of its own for each client, which is one host.
/// async fn attach(client: EthernetClient) -> Result<(Tap, Link), ErrorType> {
///     let certificates = client.tls().map(|tls| tls.peer_certificates());
///     if certificates.is_none_or(<[_]>::is_empty) {
///         return Err(ErrorType::HttpRequestDenied);
///     }
///     let tap = Tap::on_bridge("br0")
///         .await
///         .map_err(|_| ErrorType::DestinationUnavailable)?;
///     Ok((tap, Link::new().mtu(1500).sources(SourceFilter::first(1))))
/// }
///
/// let template = Template::parse("https://proxy.example/.well-known/masque/ethernet/")?;
/// let proxy = EthernetProxy::new(template, attach, |_: Request<Body>| async {
///     Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty())
/// });
/// // HTTP/1.1 upgrades only; for HTTP/2 add `Builder::extended_connect(true)`.
/// let server = Server::builder().tls(tls).bind("0.0.0.0:443").await?;
/// server.serve(proxy).await?;
/// # Ok(())
/// # }
/// ```
pub struct EthernetProxy<G, S> {
    proxy: Proxy,
    segment: Arc<G>,
    inner: S,
}

#[derive(Clone, Debug)]
struct Proxy {
    template: Arc<Template>,
    name: Arc<str>,
    allow_cleartext: bool,
    idle_timeout: Option<Duration>,
}

impl<G, S: Clone> Clone for EthernetProxy<G, S> {
    fn clone(&self) -> Self {
        Self {
            proxy: self.proxy.clone(),
            segment: Arc::clone(&self.segment),
            inner: self.inner.clone(),
        }
    }
}

impl<G, S: fmt::Debug> fmt::Debug for EthernetProxy<G, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EthernetProxy")
            .field("proxy", &self.proxy)
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<G, S> EthernetProxy<G, S> {
    /// Serves `connect-ethernet` requests that match `template` on
    /// `segment`, and passes every other request to `inner`.
    pub fn new(template: Template, segment: G, inner: S) -> Self {
        let host = template.authority().host();
        let name = host.trim_start_matches('[').trim_end_matches(']');
        let proxy = Proxy {
            name: name.into(),
            template: Arc::new(template),
            allow_cleartext: false,
            idle_timeout: None,
        };
        Self {
            proxy,
            segment: Arc::new(segment),
            inner,
        }
    }

    /// The name of the proxy in `Proxy-Status` members (RFC 9209 §2).
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.proxy.name = name.into().into();
        self
    }

    /// Whether to serve requests that came in cleartext, which it does not
    /// by default, since Ethernet proxying must run over TLS or an
    /// equivalent (§4). Only for a server behind a proxy that ends the TLS
    /// connections, on a network where nobody else reaches it.
    pub fn allow_cleartext(mut self, allow: bool) -> Self {
        self.proxy.allow_cleartext = allow;
        self
    }

    /// Ends a tunnel after `timeout` without a frame either way; `None`,
    /// the default, never does. Frames that are dropped do not count. Few
    /// segments are ever idle for long, since their hosts send broadcasts.
    ///
    /// It also ends the tunnel of a client that no longer reads. Without
    /// it, such a client keeps its device until its connection fails.
    pub fn idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.proxy.idle_timeout = timeout;
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<G: EthernetSegment, S: Service> Service for EthernetProxy<G, S> {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let route = if connect_ethernet::is_connect_ethernet(&request.head) {
            Err((request, self.proxy.clone(), Arc::clone(&self.segment)))
        } else {
            Ok(self.inner.call(request))
        };
        async move {
            match route {
                Ok(answer) => answer.await,
                Err((request, proxy, segment)) => proxy.answer(request, &*segment).await,
            }
        }
    }
}

impl Proxy {
    /// Answers a `connect-ethernet` request and starts its tunnel.
    async fn answer<G: EthernetSegment>(
        &self,
        request: Request<Body>,
        segment: &G,
    ) -> Response<Body> {
        let version = request.head.version;
        let tls = TlsInfo::for_request(&request).cloned();
        if !self.allow_cleartext && tls.is_none() {
            return failure(&self.name, ErrorType::HttpRequestDenied, version);
        }
        // Each replay of a request in TLS early data, which only a proxy in
        // front can have accepted, would open a tunnel (RFC 8470 §5.2).
        if request.head.headers.contains(HeaderName::EARLY_DATA) {
            return refuse(StatusCode::TOO_EARLY, version);
        }
        let variables = match connect_ethernet::check_request(&request.head, &self.template) {
            Ok(variables) => variables,
            Err(error) => return refuse(error.status(), version),
        };
        let accept = match Accept::read(request, UPGRADE_TOKEN) {
            Ok(accept) => accept.config(Config::default()),
            Err(refusal) => return refusal,
        };
        let client = EthernetClient {
            head: accept.head().clone(),
            variables,
            tls,
        };
        let (device, link) = match segment.attach(client).await {
            Ok(port) => port,
            Err(error) => return failure(&self.name, error, version),
        };
        let (response, upgrade) = accept.accept();
        tokio::spawn(serve(upgrade, device, link, self.idle_timeout));
        response
    }
}

/// Runs the tunnel of a client until either end ends it.
async fn serve<D: FrameDevice>(
    upgrade: Upgrade,
    device: D,
    link: Link,
    idle: Option<Duration>,
) -> Result<(), Error> {
    let tunnel = EthernetTunnel::new(upgrade.await?, link);
    driver::run(tunnel, &device, idle).await
}
