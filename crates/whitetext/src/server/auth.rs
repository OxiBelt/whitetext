//! What the services that authenticate requests share (RFC 9110 §11).

use std::future::Future;

use whitetext_core::{Request, Response};

use crate::body::Body;

#[cfg(any(
    feature = "basic",
    feature = "bearer",
    feature = "digest-auth",
    feature = "mutual",
    feature = "scram"
))]
pub(super) use schemes::{authorization, challenge};

/// Answers requests whose credentials were verified, with the identity
/// that the verification gave.
///
/// The wrappers that require an authentication scheme, such as
/// `RequireBasic`, call it with each request they let through and what
/// their caller's check returned for it (a user name, an account, the
/// claims of a token). Those that let every request through, such as
/// `AcceptClientCert`, call it with an [`Option`]. Any `Fn(Request<Body>,
/// I) -> impl Future<Output = Response<Body>>` closure that is `Send +
/// Sync + 'static` is one.
///
/// ```
/// use whitetext::server::AuthenticatedService;
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// fn check(_service: impl AuthenticatedService<String>) {}
///
/// check(|_request: Request<Body>, user: String| async move {
///     Response::new(ResponseHead::new(StatusCode::OK), Body::from(format!("hello {user}")))
/// });
/// ```
pub trait AuthenticatedService<I>: Send + Sync + 'static {
    /// Answers `request`, made by `identity`.
    fn call(
        &self,
        request: Request<Body>,
        identity: I,
    ) -> impl Future<Output = Response<Body>> + Send;
}

impl<F, Fut, I> AuthenticatedService<I> for F
where
    F: Fn(Request<Body>, I) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<Body>> + Send,
{
    fn call(
        &self,
        request: Request<Body>,
        identity: I,
    ) -> impl Future<Output = Response<Body>> + Send {
        self(request, identity)
    }
}

/// Reading credentials and writing challenges.
#[cfg(any(
    feature = "basic",
    feature = "bearer",
    feature = "digest-auth",
    feature = "mutual",
    feature = "scram"
))]
mod schemes {
    use whitetext_core::auth::{Challenge, Credentials};
    use whitetext_core::{HeaderMap, HeaderName, Response, ResponseHead, StatusCode};

    use crate::body::Body;

    /// The credentials of the request's `Authorization` field: `Ok(None)`
    /// without the field, and `Err(())` if it does not parse or appears more
    /// than once.
    pub(in crate::server) fn authorization(headers: &HeaderMap) -> Result<Option<Credentials>, ()> {
        let mut values = headers.get_all(HeaderName::AUTHORIZATION);
        let Some(value) = values.next() else {
            return Ok(None);
        };
        if values.next().is_some() {
            return Err(());
        }
        Credentials::parse(value.as_bytes())
            .map(Some)
            .map_err(|_| ())
    }

    /// A response with `status`, `challenges` in `WWW-Authenticate` and no
    /// content.
    pub(in crate::server) fn challenge(
        status: StatusCode,
        challenges: &[Challenge],
    ) -> Response<Body> {
        let mut head = ResponseHead::new(status);
        for challenge in challenges {
            head.headers
                .append(HeaderName::WWW_AUTHENTICATE, challenge.to_header_value());
        }
        Response::new(head, Body::empty())
    }
}
