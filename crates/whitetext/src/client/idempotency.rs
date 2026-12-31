//! Requests with an `Idempotency-Key`
//! (draft-ietf-httpapi-idempotency-key-header-09), sent again until their
//! response arrives.

use whitetext_core::idempotency::{Retries, RetryPolicy};
use whitetext_core::{HeaderName, Request, Response};

use super::Client;
use super::exchange::is_interruption;
use crate::body::Body;
use crate::error::{Error, ErrorKind};

impl Client {
    /// Sends `request` as [`request`](Self::request) does, with an
    /// `Idempotency-Key`, and sends it again with the same key, as `policy`
    /// says, when no response arrives or the response says to try later.
    /// Each try follows redirects and answers challenges by itself.
    ///
    /// Only for a resource that is documented to honor the key: another one
    /// processes the request every time that it arrives (§2.5.1).
    ///
    /// A request that already has the field keeps it as it is: set it with
    /// [`IdempotencyKey::apply`] to know the key, and store that key with the
    /// request if it is to be sent again after this program ends, or after
    /// the content of the response was cut short, which is not retried here.
    /// Otherwise, the key is a [`random_key`].
    ///
    /// The content must be in memory to be sent again: a request with a
    /// streamed body gets a key, but is sent once.
    ///
    /// Returns the last response, also when it is one after which `policy`
    /// would have the request sent again but its retries are over, or the
    /// error of the last try. After such an error, whether the resource
    /// processed the request is not known.
    ///
    /// ```no_run
    /// use whitetext::client::Client;
    /// use whitetext::idempotency::RetryPolicy;
    /// use whitetext::{Body, Method, Request, RequestHead, Uri};
    ///
    /// # async fn run(uri: Uri) -> Result<(), whitetext::Error> {
    /// let client = Client::new();
    /// let head = RequestHead::from_uri(Method::POST, uri);
    /// let payment = Request::new(head, Body::from("amount=10"));
    /// let policy = RetryPolicy::default();
    /// let response = client.request_idempotent(payment, &policy).await?;
    /// assert!(response.status().is_success());
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// [`IdempotencyKey::apply`]: crate::idempotency::IdempotencyKey::apply
    /// [`random_key`]: crate::idempotency::random_key
    pub async fn request_idempotent(
        &self,
        request: Request<Body>,
        policy: &RetryPolicy,
    ) -> Result<Response<Body>, Error> {
        let (mut head, mut body) = request.into_parts();
        if !head.headers.contains(HeaderName::IDEMPOTENCY_KEY) {
            crate::idempotency::random_key()?.apply(&mut head.headers);
        }
        let mut retries = Retries::new(policy.clone());
        loop {
            let again = body.try_clone();
            let request = Request::new(head.clone(), body);
            let result = match policy.timeout {
                Some(timeout) => tokio::time::timeout(timeout, self.request(request))
                    .await
                    .unwrap_or_else(|_| Err(ErrorKind::Timeout.into())),
                None => self.request(request).await,
            };
            let Some(again) = again else {
                return result;
            };
            let wait = match &result {
                Ok(response) => retries.after_response(&response.head, Some(crate::clock::now())),
                Err(error) if may_have_arrived(error) => retries.after_failure(),
                Err(_) => None,
            };
            let Some(wait) = wait else {
                return result;
            };
            // Not kept during the wait, nor is its connection.
            drop(result);
            tokio::time::sleep(wait).await;
            body = again;
        }
    }
}

/// Whether another try may do better than the one that failed with `error`:
/// not if the request itself cannot be sent.
fn may_have_arrived(error: &Error) -> bool {
    match error.kind() {
        ErrorKind::Http1(error) => !matches!(error.kind(), whitetext_h1::ErrorKind::User(_)),
        #[cfg(feature = "h2")]
        ErrorKind::Http2Send(error) => matches!(
            error,
            whitetext_h2::SendError::Closed
                | whitetext_h2::SendError::ConcurrencyLimit
                | whitetext_h2::SendError::StreamIdsExhausted
        ),
        // The connection broke, or something in the server did. Others are
        // there to stay, such as a certificate that one side does not trust.
        #[cfg(feature = "tls")]
        ErrorKind::Tls(crate::tls::TlsError::Library(error)) => matches!(
            error,
            browntls::Error::DecryptError
                | browntls::Error::AlertReceived(
                    browntls::AlertDescription::BadRecordMac
                        | browntls::AlertDescription::InternalError
                        | browntls::AlertDescription::UserCanceled
                )
        ),
        _ => is_interruption(error),
    }
}

#[cfg(all(test, feature = "tls"))]
mod tests {
    use super::may_have_arrived;
    use crate::error::{Error, ErrorKind};
    use crate::tls::TlsError;

    #[test]
    fn which_tls_errors_are_tried_again() {
        for (error, again) in [
            (browntls::Error::DecryptError, true),
            (
                browntls::Error::AlertReceived(browntls::AlertDescription::InternalError),
                true,
            ),
            (
                browntls::Error::AlertReceived(browntls::AlertDescription::UnknownCA),
                false,
            ),
            (browntls::Error::NoCertificatesPresented, false),
        ] {
            let error = Error::from(ErrorKind::Tls(TlsError::Library(error)));
            assert_eq!(may_have_arrived(&error), again, "{error}");
        }
    }
}
