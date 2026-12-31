//! Keeping credentials off insecure channels (RFC 10095 §3).

use whitetext_core::{HeaderName, RequestHead, Scheme};

use super::loopback::is_loopback;
use super::{Builder, Client};
use crate::error::{Error, ErrorKind};

impl Builder {
    /// Whether requests may carry credentials in cleartext (default
    /// `false`, RFC 10095 §3.3).
    ///
    /// Anyone on the way of an `http` or `ws` request can read and reuse
    /// what it carries. Without this, the client does not send a request
    /// in cleartext that has an `Authorization` or `Proxy-Authorization`
    /// field, or a value marked sensitive
    /// ([`HeaderValue::set_sensitive`](crate::HeaderValue::set_sensitive)):
    /// it fails with
    /// [`ErrorKind::InsecureCredentials`]
    /// before it connects. A redirect to such a request is not followed,
    /// and a challenge gets no answer unless the authenticator allows it
    /// (`Authenticator::allows_insecure_http`): the response goes to the
    /// caller.
    ///
    /// Mark the values of other fields that hold secrets, such as an API
    /// key, so that the client knows them. It cannot tell secrets in the
    /// URI or the content. `Cookie` is not refused, since a cookie has the
    /// `Secure` attribute to say that it needs a secure channel, and neither
    /// is `Idempotency-Key`, which names a request but does not say that
    /// its client may do anything.
    ///
    /// Requests to `localhost` and loopback addresses may always carry
    /// credentials: they do not leave the machine.
    pub fn allow_insecure_credentials(mut self, allowed: bool) -> Self {
        self.config.insecure_credentials = allowed;
        self
    }
}

impl Client {
    /// Makes `head` ready to go out: over TLS if its host is known to ask
    /// for it, and refused if it would expose credentials.
    pub(super) fn protect(&self, head: &mut RequestHead) -> Result<(), Error> {
        #[cfg(feature = "hsts")]
        self.upgrade(head);
        if !self.takes_credentials(head) && has_credentials(head) {
            return Err(ErrorKind::InsecureCredentials.into());
        }
        Ok(())
    }

    /// Whether the channel of `head` may carry credentials.
    pub(super) fn takes_credentials(&self, head: &RequestHead) -> bool {
        // Another scheme than `http` and `https` is refused later on.
        let authority = head.authority.as_ref();
        head.scheme != Some(Scheme::HTTP)
            || self.inner.config.insecure_credentials
            || authority.is_some_and(|authority| is_loopback(authority.host()))
    }
}

/// Whether a field of `head` holds credentials (§3.2).
fn has_credentials(head: &RequestHead) -> bool {
    head.headers.iter().any(|(name, value)| {
        *name == HeaderName::AUTHORIZATION
            || *name == HeaderName::PROXY_AUTHORIZATION
            || (value.is_sensitive()
                && *name != HeaderName::COOKIE
                && *name != HeaderName::IDEMPOTENCY_KEY)
    })
}
