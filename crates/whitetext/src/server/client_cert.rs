//! Services that pass on and read the client certificate of a reverse
//! proxy's TLS connections (RFC 9440).

use std::future::Future;

use whitetext_core::client_cert::{self, ClientCert};
use whitetext_core::{Request, Response, ResponseHead, StatusCode};

use super::Service;
use super::auth::AuthenticatedService;
use crate::body::Body;

/// Wraps the [`Service`] of a reverse proxy that terminates TLS, so that
/// the requests it forwards tell the server behind it the client's
/// certificate, in `Client-Cert` (RFC 9440).
///
/// The service gets each request with the certificate of its TLS
/// connection (feature `tls`), which the verifier of the TLS configuration
/// accepted, as the request's only `Client-Cert`. Whatever the client sent
/// in `Client-Cert` or `Client-Cert-Chain` is removed first, also from
/// requests on connections without a client certificate and in cleartext,
/// which then reach the service without the fields (§2.4). A response
/// that varies on the fields gets `Vary: *` on its way back, since the
/// client does not know them.
///
/// It has to see the requests as the server got them, before any wrapper
/// replaces their heads or bodies. The head in
/// [`Upgraded::request`](super::Upgraded::request) is the one that the
/// client sent: a proxy that forwards from there calls
/// [`client_cert::remove`] on it, or keeps the head that its service got.
///
/// It only prepares the request: the service forwards it, over a
/// connection that nobody else can read or write (§4). The server behind
/// the proxy must take requests from the proxy only, or clients could send
/// it a `Client-Cert` of their own.
///
/// The field is marked sensitive, so the crate's client sends it in
/// cleartext to loopback hosts only. If the server is on another host and
/// the network between is protected otherwise, the client of the proxy
/// needs `client::Builder::allow_insecure_credentials`; without it, those
/// requests fail before they connect.
///
/// ```no_run
/// # #[cfg(feature = "tls")]
/// # async fn run(
/// #     tls: whitetext::tls::browntls::ServerConfig,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::client::Client;
/// use whitetext::server::{ForwardClientCert, Server};
/// use whitetext::{
///     Authority, Body, HeaderName, Request, Response, ResponseHead, Scheme, StatusCode,
/// };
///
/// let client = Client::new();
/// let backend = Authority::from_bytes(b"127.0.0.1:8080")?;
/// let service = ForwardClientCert::new(move |mut request: Request<Body>| {
///     let (client, backend) = (client.clone(), backend.clone());
///     async move {
///         request.head.scheme = Some(Scheme::HTTP);
///         request.head.authority = Some(backend);
///         request.head.headers.remove(HeaderName::HOST);
///         client.request(request).await.unwrap_or_else(|_| {
///             Response::new(ResponseHead::new(StatusCode::BAD_GATEWAY), Body::empty())
///         })
///     }
/// });
/// // `tls` asks clients for certificates, and verifies them.
/// Server::builder().tls(tls).bind("0.0.0.0:443").await?.serve(service).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct ForwardClientCert<S> {
    inner: S,
    chain: bool,
    refuse_forged: bool,
}

impl<S> ForwardClientCert<S> {
    /// Wraps `inner`, which forwards the requests it gets.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            chain: false,
            refuse_forged: false,
        }
    }

    /// Whether to add `Client-Cert-Chain` too, with the other certificates
    /// that the client sent, in its order (default off, §2.3). The trust
    /// anchor is among them only if the client sent it.
    pub fn chain(mut self, enabled: bool) -> Self {
        self.chain = enabled;
        self
    }

    /// Whether to refuse a request that already has one of the fields,
    /// or their names in `Connection`, with 400 (Bad Request) instead of
    /// losing them (default off, §2.4).
    pub fn refuse_forged(mut self, enabled: bool) -> Self {
        self.refuse_forged = enabled;
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// The certificate of the connection of `request`.
    #[cfg(feature = "tls")]
    fn certificate(&self, request: &Request<Body>) -> Option<ClientCert> {
        let certificates = crate::tls::TlsInfo::for_request(request)?.peer_certificates();
        let (first, chain) = certificates.split_first()?;
        // The TLS library parsed the first one, so it is DER; the others
        // may be anything the client sent.
        let cert = ClientCert::new(first.as_ref()).ok()?;
        if !self.chain {
            return Some(cert);
        }
        let chain = chain.iter().map(|certificate| certificate.to_vec());
        Some(cert.clone().with_chain(chain).unwrap_or(cert))
    }

    #[cfg(not(feature = "tls"))]
    fn certificate(&self, _: &Request<Body>) -> Option<ClientCert> {
        None
    }
}

impl<S: Service> Service for ForwardClientCert<S> {
    fn call(&self, mut request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let forged = client_cert::remove(request.headers_mut());
        let answer = if forged && self.refuse_forged {
            None
        } else {
            let cert = self.certificate(&request);
            client_cert::replace(request.headers_mut(), cert.as_ref());
            Some(self.inner.call(request))
        };
        async move {
            let Some(answer) = answer else {
                return bad_request();
            };
            let mut response = answer.await;
            client_cert::hide_vary(response.headers_mut());
            response
        }
    }
}

/// Wraps the [`AuthenticatedService`] of a server behind a reverse proxy,
/// which gets with each request the client certificate that the proxy put
/// into `Client-Cert` (RFC 9440), or `None` for a client that did not
/// authenticate with one.
///
/// Only for a server that nobody but a trusted proxy can send requests to,
/// one that removes the fields from what its clients send, as
/// [`ForwardClientCert`] does: the certificate is what the request says,
/// and anyone else could write one (§4). It is not parsed or validated,
/// which the proxy did by its own policy. What the certificate allows is
/// the service's decision; it may answer 403 (Forbidden) (§2.4).
///
/// A request whose fields are malformed gets 400 (Bad Request). Every
/// response of the service gets `Vary: Client-Cert`, unless it already has
/// it, so that no cache serves it to another client.
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::client_cert::ClientCert;
/// use whitetext::server::{AcceptClientCert, Server};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let service = AcceptClientCert::new(
///     |_request: Request<Body>, cert: Option<ClientCert>| async move {
///         match cert {
///             Some(cert) => {
///                 let text = format!("{} bytes of DER\n", cert.certificate().len());
///                 Response::new(ResponseHead::new(StatusCode::OK), Body::from(text))
///             }
///             None => Response::new(ResponseHead::new(StatusCode::FORBIDDEN), Body::empty()),
///         }
///     },
/// );
/// // Where only the proxy reaches it.
/// Server::bind("127.0.0.1:8080").await?.serve(service).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct AcceptClientCert<S> {
    inner: S,
}

impl<S> AcceptClientCert<S> {
    /// Wraps `inner`, which gets the certificate with each request.
    pub fn new(inner: S) -> Self {
        Self { inner }
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AuthenticatedService<Option<ClientCert>>> Service for AcceptClientCert<S> {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let answer = ClientCert::from_headers(request.headers())
            .ok()
            .map(|cert| self.inner.call(request, cert));
        async move {
            let Some(answer) = answer else {
                return bad_request();
            };
            let mut response = answer.await;
            client_cert::vary(response.headers_mut());
            response
        }
    }
}

fn bad_request() -> Response<Body> {
    Response::new(ResponseHead::new(StatusCode::BAD_REQUEST), Body::empty())
}
