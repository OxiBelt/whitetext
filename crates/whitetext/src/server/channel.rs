//! Whether a request came over a secure channel.

use std::sync::Arc;

use whitetext_core::{Request, RequestHead};

use crate::body::Body;

/// Tells whether a request that reached the server in cleartext was
/// protected on its way from the client.
type SecureIf = dyn Fn(&RequestHead) -> bool + Send + Sync;

/// How a wrapper tells secure channels from insecure ones: TLS on this
/// server's connection, or what the application says.
#[derive(Clone, Default)]
pub(super) struct Channel {
    secure_if: Option<Arc<SecureIf>>,
}

impl Channel {
    pub(super) fn secure_if<F>(&mut self, secure: F)
    where
        F: Fn(&RequestHead) -> bool + Send + Sync + 'static,
    {
        self.secure_if = Some(Arc::new(secure));
    }

    pub(super) fn is_secure(&self, request: &Request<Body>) -> bool {
        #[cfg(feature = "tls")]
        if crate::tls::TlsInfo::for_request(request).is_some() {
            return true;
        }
        let secure_if = self.secure_if.as_ref();
        secure_if.is_some_and(|secure| secure(&request.head))
    }
}
