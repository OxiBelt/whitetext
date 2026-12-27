//! A service of an HSTS Host (RFC 6797 §7).

use std::fmt;
use std::future::Future;

use whitetext_core::hsts::{Policy, https_location};
use whitetext_core::{
    HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead, StatusCode,
};

use super::Service;
use super::channel::Channel;
use crate::body::Body;

/// Wraps a [`Service`] so that clients use it over TLS only: HTTP Strict
/// Transport Security (RFC 6797 §7).
///
/// - Responses to requests that came over TLS carry the policy in
///   `Strict-Transport-Security`, in place of any such field of the
///   service, so that there is one (§7.1). A client that knows the field
///   sends its later requests over TLS from then on.
/// - Requests in cleartext do not reach the service. They are answered
///   with 308 (Permanent Redirect) to the same resource over `https`
///   (§7.2), without the field: a client ignores it in cleartext. Other
///   than 301, 308 keeps the method and the content. Requests without
///   an `https` URI are refused: `CONNECT` with 403, and those of HTTP/1.0
///   without `Host` with 400.
///
/// Clones of one wrapped service serve both ports, that of `Builder::tls`
/// and the cleartext one that redirects.
///
/// The redirect goes to the host that the client asked for, on
/// [`https_port`](Self::https_port). It does not undo what the cleartext
/// request gave away: a request with credentials exposed them, and a
/// client that follows the redirect hides that from its user (RFC 10095
/// §1). A server of an HTTP API refuses such requests before it redirects,
/// with `ProtectCredentials` (feature `credential-protection`) around this.
///
/// ```no_run
/// # async fn run(
/// #     tls: whitetext::tls::browntls::ServerConfig,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::hsts::Policy;
/// use whitetext::server::{Server, StrictTransport};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let year = 365 * 24 * 60 * 60;
/// let service = StrictTransport::new(
///     |_request: Request<Body>| async {
///         Response::new(ResponseHead::new(StatusCode::OK), Body::from("page"))
///     },
///     Policy::new(year).with_subdomains(true),
/// );
/// let cleartext = Server::bind("0.0.0.0:80").await?;
/// tokio::spawn(cleartext.serve(service.clone()));
/// let secure = Server::builder().tls(tls).bind("0.0.0.0:443").await?;
/// secure.serve(service).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct StrictTransport<S> {
    inner: S,
    field: HeaderValue,
    https_port: u16,
    channel: Channel,
}

impl<S> StrictTransport<S> {
    /// Wraps `inner`, with `policy` for the hosts it serves.
    ///
    /// A policy cannot be taken back at will: a client that got it does not
    /// reach the host without TLS, nor past a certificate error, until
    /// `max-age` ends or a policy with `max-age=0` replaces it (§11). Begin
    /// with a short one, and use
    /// [`with_subdomains`](Policy::with_subdomains) only if every subdomain
    /// serves `https`.
    pub fn new(inner: S, policy: Policy) -> Self {
        Self {
            inner,
            field: policy.to_header_value(),
            https_port: 443,
            channel: Channel::default(),
        }
    }

    /// The port that cleartext requests are redirected to; 443 by default.
    pub fn https_port(mut self, port: u16) -> Self {
        self.https_port = port;
        self
    }

    /// Takes the requests for which `secure` returns `true` as ones that
    /// came over TLS, besides those of this server's own TLS connections.
    ///
    /// For a server behind a reverse proxy that ends TLS and says so in a
    /// field, such as `Forwarded: proto=https`. Any client can write that
    /// field, so this is safe only if every request passes the proxy, and
    /// the proxy replaces the field.
    pub fn secure_if<F>(mut self, secure: F) -> Self
    where
        F: Fn(&RequestHead) -> bool + Send + Sync + 'static,
    {
        self.channel.secure_if(secure);
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// The answer to a request in cleartext.
    fn redirect(&self, request: &RequestHead) -> ResponseHead {
        let location = https_location(request, self.https_port)
            .and_then(|location| HeaderValue::from_bytes(location.as_bytes()).ok());
        match location {
            Some(location) => {
                let mut head = ResponseHead::new(StatusCode::PERMANENT_REDIRECT);
                head.headers.insert(HeaderName::LOCATION, location);
                head
            }
            None if request.method == Method::CONNECT => ResponseHead::new(StatusCode::FORBIDDEN),
            None => ResponseHead::new(StatusCode::BAD_REQUEST),
        }
    }
}

impl<S: fmt::Debug> fmt::Debug for StrictTransport<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StrictTransport")
            .field("inner", &self.inner)
            .field("field", &self.field)
            .field("https_port", &self.https_port)
            .finish_non_exhaustive()
    }
}

impl<S: Service> Service for StrictTransport<S> {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let answer = if self.channel.is_secure(&request) {
            Ok((self.inner.call(request), self.field.clone()))
        } else {
            Err(self.redirect(&request.head))
        };
        async move {
            match answer {
                Ok((answer, field)) => {
                    let mut response = answer.await;
                    let headers = &mut response.head.headers;
                    headers.insert(HeaderName::STRICT_TRANSPORT_SECURITY, field);
                    response
                }
                Err(head) => Response::new(head, Body::empty()),
            }
        }
    }
}
