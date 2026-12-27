//! What the server knows of the security of a connection's transport.

use whitetext_core::RequestHead;

use crate::body::Body;

/// The TLS connection under an HTTP connection, or none.
#[derive(Clone, Debug, Default)]
pub(crate) struct Security {
    #[cfg(feature = "tls")]
    tls: Option<std::sync::Arc<crate::tls::TlsInfo>>,
}

impl Security {
    pub(crate) fn cleartext() -> Self {
        Self::default()
    }

    #[cfg(feature = "tls")]
    pub(crate) fn tls(info: crate::tls::TlsInfo) -> Self {
        Self {
            tls: Some(std::sync::Arc::new(info)),
        }
    }

    #[cfg_attr(not(any(feature = "h2", feature = "tls")), allow(dead_code))]
    pub(crate) fn is_tls(&self) -> bool {
        #[cfg(feature = "tls")]
        return self.tls.is_some();
        #[cfg(not(feature = "tls"))]
        false
    }

    /// Gives an HTTP/1.1 request that came over TLS without a scheme the
    /// scheme `https` (RFC 9112 §3.3). A `CONNECT` request has none.
    pub(crate) fn set_scheme(&self, head: &mut RequestHead) {
        #[cfg(feature = "tls")]
        if self.is_tls() && head.scheme.is_none() && head.method != whitetext_core::Method::CONNECT
        {
            head.scheme = Some(whitetext_core::Scheme::HTTPS);
        }
        #[cfg(not(feature = "tls"))]
        let _ = head;
    }

    /// Lets the service of a request ask about the connection.
    pub(crate) fn mark(&self, body: &mut Body) {
        #[cfg(feature = "tls")]
        if let Some(tls) = &self.tls {
            body.set_tls(std::sync::Arc::clone(tls));
        }
        #[cfg(not(feature = "tls"))]
        let _ = body;
    }
}
