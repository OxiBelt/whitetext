//! Following redirects (RFC 9110 §15.4).

use std::fmt;
use std::sync::Arc;

use whitetext_core::redirect::{Redirect, request_target};
use whitetext_core::uri::Reference;
use whitetext_core::{Request, RequestHead, Response, ResponseHead, Scheme};

use super::Client;
use crate::body::Body;

/// Decides whether the client follows a redirect, and may change the next
/// request.
///
/// The client asks it for each redirect it would follow, after building
/// the next request with [`Redirect::apply`] (which drops credentials and
/// cookies across origins). A policy can refuse redirects to some origins
/// or for some methods, remove fields of its own that hold secrets, or
/// record [`Redirect::target`] to learn the final target of a request. If
/// it changes the target of `next`, later redirects resolve against the
/// new target, whose scheme the client must support. A
/// closure `Fn(&RedirectAttempt<'_>, &mut RequestHead) -> bool` is a
/// policy.
pub trait RedirectPolicy: Send + Sync {
    /// Whether to send `next`, the request that follows `attempt`;
    /// `false` returns the redirect response to the caller.
    fn follow(&self, attempt: &RedirectAttempt<'_>, next: &mut RequestHead) -> bool;
}

impl<F> RedirectPolicy for F
where
    F: Fn(&RedirectAttempt<'_>, &mut RequestHead) -> bool + Send + Sync,
{
    fn follow(&self, attempt: &RedirectAttempt<'_>, next: &mut RequestHead) -> bool {
        self(attempt, next)
    }
}

/// A redirect the client is about to follow, for a [`RedirectPolicy`].
///
/// More context may be added later, so the struct cannot be built outside
/// the client.
#[derive(Debug)]
#[non_exhaustive]
pub struct RedirectAttempt<'a> {
    /// The request that was redirected, as the client built it (without
    /// credentials an authenticator added).
    pub request: &'a RequestHead,
    /// The head of the redirect response.
    pub response: &'a ResponseHead,
    /// What the redirect asks for.
    pub redirect: &'a Redirect,
    /// How many redirects this request followed before this one.
    pub followed: usize,
}

/// A policy held by the client settings.
#[derive(Clone)]
pub(super) struct Shared(pub(super) Arc<dyn RedirectPolicy>);

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedirectPolicy")
    }
}

impl Client {
    /// Whether the client supports the scheme of `target`.
    fn reaches(&self, target: &Reference) -> bool {
        target
            .scheme()
            .and_then(|scheme| Scheme::from_bytes(scheme.as_bytes()).ok())
            .is_some_and(|scheme| self.supports(&scheme))
    }

    /// Sends `request`, following up to `max` redirects.
    pub(super) async fn follow(
        &self,
        request: Request<Body>,
        max: usize,
        on_informational: Option<&super::OnInformational>,
    ) -> Result<Response<Body>, crate::Error> {
        let (mut head, mut body) = request.into_parts();
        let Some(mut base) = request_target(&head) else {
            // `send` reports the missing scheme or authority.
            return self
                .authenticated(Request::new(head, body), on_informational)
                .await;
        };
        let mut followed = 0;
        loop {
            let replay = body.try_clone();
            let sent = head.clone();
            let response = self
                .authenticated(Request::new(head, body), on_informational)
                .await?;
            // The answer to an extended CONNECT is the protocol's to judge.
            if followed == max || sent.protocol.is_some() {
                return Ok(response);
            }
            let Some(Ok(redirect)) = Redirect::from_response(&base, &sent.method, &response.head)
            else {
                return Ok(response);
            };
            if !self.reaches(&redirect.target) {
                return Ok(response);
            }
            let mut next = sent.clone();
            if redirect.apply(&mut next).is_err() {
                return Ok(response);
            }
            // The policy sees where the request would go.
            #[cfg(feature = "hsts")]
            self.upgrade(&mut next);
            if let Some(policy) = &self.inner.config.redirect_policy {
                let attempt = RedirectAttempt {
                    request: &sent,
                    response: &response.head,
                    redirect: &redirect,
                    followed,
                };
                if !policy.0.follow(&attempt, &mut next) {
                    return Ok(response);
                }
            }
            if self.protect(&mut next).is_err() {
                return Ok(response);
            }
            // The policy may have changed the target: the next base is the
            // request that is sent, which the client must still support.
            let Some(next_base) = request_target(&next) else {
                return Ok(response);
            };
            if !self.reaches(&next_base) {
                return Ok(response);
            }
            body = if redirect.keep_content {
                match replay {
                    Some(body) => body,
                    None => return Ok(response),
                }
            } else {
                Body::empty()
            };
            drop(response);
            head = next;
            base = next_base;
            followed += 1;
        }
    }
}
