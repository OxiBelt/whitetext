//! Services that check the `Concealed` authentication scheme (RFC 9729),
//! or let the server behind them check it.

use std::future::Future;
use std::sync::Arc;

use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Request, RequestHead, Response, field};
use whitetext_security::concealed::{Export, Proof, PublicKey, SCHEME, Target};

use super::Service;
use super::auth::{AuthenticatedService, authorization};
use crate::body::Body;

/// Wraps an [`AuthenticatedService`], which gets with each request who
/// proved to have a known key by the `Concealed` scheme (RFC 9729), or
/// `None`.
///
/// The proof is a signature of keying material of the TLS connection that
/// the request came on, so the server never asks for it, and nobody can
/// tell that it would accept one. That is the purpose of the scheme, and
/// up to the service: it should answer a request with `None` for something
/// that only some may know of exactly as it answers one for something that
/// does not exist, with 404 (Not Found), not 401 or 403 (§6.4).
///
/// `lookup` gets the parsed credentials, not verified yet, and returns the
/// key that the server knows by [`Proof::key_id`] and whom it belongs to;
/// it may also look at [`Proof::realm`]. If there is none, if the proof is
/// wrong, or if the credentials are malformed, the service gets the request
/// without them, as if the client had not sent any (§6.1, §6.3).
/// `Authorization` fields of other schemes are left alone, and
/// `Proxy-Authorization` is not looked at.
///
/// An attacker can time the answers. A request with a known key ID takes
/// longer than others by the lookup and the check of a signature, so key
/// IDs should be as hard to guess as the attacker's gain asks for. RFC 9729
/// §6.4 also suggests to delay some of the answers for what does not exist.
///
/// Credentials work for as long as the TLS connection lives. To make a
/// client prove its key again, close the connection
/// (`Connection: close`).
///
/// It has to see the requests as the server got them, before any wrapper
/// replaces their bodies or changes `Authorization`.
///
/// ```no_run
/// # async fn run(
/// #     tls: whitetext::tls::browntls::ServerConfig,
/// #     key: whitetext::security::concealed::PublicKey,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// use std::collections::HashMap;
/// use std::sync::Arc;
///
/// use whitetext::security::concealed::Proof;
/// use whitetext::server::{AcceptConcealed, Server};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let keys = Arc::new(HashMap::from([(
///     b"basement".to_vec(),
///     (Arc::new(key), "alice"),
/// )]));
/// let service = AcceptConcealed::new(
///     move |proof: Proof| {
///         let known = keys.get(proof.key_id()).cloned();
///         async move { known }
///     },
///     |request: Request<Body>, user: Option<&'static str>| async move {
///         let path = request.head.path.as_ref().map(|path| path.path());
///         match (path, user) {
///             (Some("/secret"), Some(user)) => Response::new(
///                 ResponseHead::new(StatusCode::OK),
///                 Body::from(format!("hello {user}\n")),
///             ),
///             // The same for /secret without a key as for all else.
///             _ => Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty()),
///         }
///     },
/// );
/// Server::builder().tls(tls).bind("0.0.0.0:443").await?.serve(service).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct AcceptConcealed<L, S> {
    lookup: L,
    inner: S,
    behind_frontend: bool,
}

impl<L, S> AcceptConcealed<L, S> {
    /// Wraps `inner`; `lookup` finds the key and the identity of a key ID.
    pub fn new(lookup: L, inner: S) -> Self {
        Self {
            lookup,
            inner,
            behind_frontend: false,
        }
    }

    /// Whether the TLS connections of the clients end at another server,
    /// a frontend such as [`ForwardConcealed`], and requests carry the
    /// keying material in `Concealed-Auth-Export` (default off, §6.2).
    ///
    /// Only for a server that nobody but a trusted frontend can send
    /// requests to, one that removes the field from what its clients send:
    /// who can write it can use credentials that they saw on any
    /// connection. When off, the field is ignored; the service never sees
    /// it.
    pub fn behind_frontend(mut self, enabled: bool) -> Self {
        self.behind_frontend = enabled;
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Who made the request with `headers`, by the keying material
    /// `export`.
    async fn verify<I, Fut>(&self, headers: &HeaderMap, export: Option<Arc<Export>>) -> Option<I>
    where
        L: Fn(Proof) -> Fut,
        Fut: Future<Output = Option<(Arc<PublicKey>, I)>>,
    {
        let export = export?;
        let proof = proof(headers)?;
        let (key, identity) = (self.lookup)(proof.clone()).await?;
        proof.verify(&key, &export).ok()?;
        Some(identity)
    }
}

impl<L, Fut, I, S> Service for AcceptConcealed<L, S>
where
    L: Fn(Proof) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Option<(Arc<PublicKey>, I)>> + Send,
    I: Send + 'static,
    S: AuthenticatedService<Option<I>>,
{
    async fn call(&self, mut request: Request<Body>) -> Response<Body> {
        let export = if self.behind_frontend {
            // A malformed field is as good as none.
            let export = Export::from_headers(request.headers());
            export.ok().flatten().map(Arc::new)
        } else {
            request.body.concealed().cloned()
        };
        Export::remove(request.headers_mut());
        let identity = self.verify(request.headers(), export).await;
        if identity.is_none() {
            request
                .headers_mut()
                .retain(|name, value| *name != HeaderName::AUTHORIZATION || !is_ours(value));
        }
        self.inner.call(request, identity).await
    }
}

/// Wraps the [`Service`] of a reverse proxy that terminates TLS, a
/// *frontend*, so that the server behind it can check the `Concealed`
/// scheme (RFC 9729 §6.2).
///
/// A request with well-formed `Concealed` credentials reaches the service
/// with the keying material of its TLS connection in
/// `Concealed-Auth-Export`. The field is removed from what clients send,
/// always, and its name from `Connection`. The service forwards the request
/// with both fields unchanged, over a connection that nobody else can read
/// or write, to a server such as [`AcceptConcealed`] with
/// [`behind_frontend`](AcceptConcealed::behind_frontend). The crate's client
/// sends these fields in cleartext to loopback hosts only: if the server is
/// on another host and the network between is protected otherwise, the
/// client of the frontend needs
/// `client::Builder::allow_insecure_credentials`.
///
/// It has to see the requests as the server got them, before any wrapper
/// replaces their bodies or changes `Authorization`. The head in
/// [`Upgraded::request`](super::Upgraded::request) is the one that the
/// client sent: a proxy that forwards from there calls [`Export::remove`]
/// on it, or keeps the head that its service got.
#[derive(Clone, Debug)]
pub struct ForwardConcealed<S> {
    inner: S,
}

impl<S> ForwardConcealed<S> {
    /// Wraps `inner`, which forwards the requests it gets.
    pub fn new(inner: S) -> Self {
        Self { inner }
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Service> Service for ForwardConcealed<S> {
    fn call(&self, mut request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let export = request.body.concealed().cloned();
        Export::replace(request.headers_mut(), export.as_deref());
        self.inner.call(request)
    }
}

/// The keying material for the `Concealed` credentials of `head`, a request
/// as the server got it, from `exporter`, which takes the context. `None`
/// without well-formed credentials.
pub(super) fn export(
    head: &RequestHead,
    exporter: impl FnOnce(&[u8]) -> Option<Export>,
) -> Option<Arc<Export>> {
    let proof = proof(&head.headers)?;
    let target = Target::of(head)?;
    exporter(&proof.context(&target)).map(Arc::new)
}

/// The `Concealed` credentials in `headers`, if they are well-formed and
/// the only ones.
fn proof(headers: &HeaderMap) -> Option<Proof> {
    let credentials = authorization(headers).ok()??;
    Proof::from_credentials(&credentials).ok()
}

/// Whether an `Authorization` value is of the `Concealed` scheme, however
/// malformed the rest is.
fn is_ours(value: &HeaderValue) -> bool {
    let value = field::trim_ows(value.as_bytes());
    let end = value.iter().position(|&b| !field::is_token(&[b]));
    value[..end.unwrap_or(value.len())].eq_ignore_ascii_case(SCHEME.as_bytes())
}
