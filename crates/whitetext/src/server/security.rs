//! What the server knows of the security of a connection's transport.

use std::marker::PhantomData;

use whitetext_core::RequestHead;

use crate::body::Body;

/// Exports the keying material of the TLS connection under a transport for
/// a context of the `Concealed` scheme (RFC 9729 §3).
#[cfg(feature = "concealed")]
type Exporter<T> = fn(&T, &[u8]) -> Option<whitetext_security::concealed::Export>;

/// Exports keying material of the TLS connection under a transport for a
/// context of a WebTransport session (draft-ietf-webtrans-http2-16 §5.3).
#[cfg(feature = "webtransport")]
type SessionExporter<T> = fn(&T, &[u8], usize) -> Option<Vec<u8>>;

/// Makes the authenticators of certificates on the TLS connection under a
/// transport.
#[cfg(feature = "secondary-certificates")]
type Authenticate<T> = fn(&mut T, &crate::tls::SecondaryCertificates) -> Vec<Vec<u8>>;

/// The TLS connection under an HTTP connection over the transport `T`, or
/// none.
pub(crate) struct Security<T> {
    #[cfg(feature = "tls")]
    tls: Option<std::sync::Arc<crate::tls::TlsInfo>>,
    #[cfg(feature = "concealed")]
    exporter: Option<Exporter<T>>,
    #[cfg(feature = "webtransport")]
    session_exporter: Option<SessionExporter<T>>,
    #[cfg(feature = "secondary-certificates")]
    authenticate: Option<Authenticate<T>>,
    transport: PhantomData<fn(&T)>,
}

impl<T> Security<T> {
    pub(crate) fn cleartext() -> Self {
        Self {
            #[cfg(feature = "tls")]
            tls: None,
            #[cfg(feature = "concealed")]
            exporter: None,
            #[cfg(feature = "webtransport")]
            session_exporter: None,
            #[cfg(feature = "secondary-certificates")]
            authenticate: None,
            transport: PhantomData,
        }
    }

    #[cfg_attr(not(any(feature = "h2", feature = "tls")), allow(dead_code))]
    pub(crate) fn is_tls(&self) -> bool {
        #[cfg(feature = "tls")]
        return self.tls.is_some();
        #[cfg(not(feature = "tls"))]
        false
    }

    /// Exports `len` bytes of keying material for a WebTransport session with
    /// `context`, if there is a TLS connection with some of its own.
    #[cfg(feature = "webtransport")]
    pub(crate) fn export(&self, transport: &T, context: &[u8], len: usize) -> Option<Vec<u8>> {
        self.session_exporter?(transport, context, len)
    }

    /// Proves on `transport` that the server has `certificates`; nothing in
    /// cleartext.
    #[cfg(feature = "secondary-certificates")]
    pub(crate) fn authenticators(
        &self,
        transport: &mut T,
        certificates: &crate::tls::SecondaryCertificates,
    ) -> Vec<Vec<u8>> {
        self.authenticate
            .map(|authenticate| authenticate(transport, certificates))
            .unwrap_or_default()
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

    /// Lets the service of the request with `head` and `body`, which came
    /// on `transport`, ask about the connection.
    pub(crate) fn mark(&self, transport: &T, head: &RequestHead, body: &mut Body) {
        #[cfg(feature = "tls")]
        if let Some(tls) = &self.tls {
            body.set_tls(std::sync::Arc::clone(tls));
        }
        #[cfg(feature = "concealed")]
        if let Some(exporter) = self.exporter
            && let Some(export) =
                super::concealed::export(head, |context| exporter(transport, context))
        {
            body.set_concealed(export);
        }
        #[cfg(not(feature = "concealed"))]
        let _ = (transport, head);
        #[cfg(not(feature = "tls"))]
        let _ = body;
    }
}

#[cfg(feature = "tls")]
impl<T> Security<browntls::tokio::server::TlsStream<T>> {
    pub(crate) fn tls(info: crate::tls::TlsInfo) -> Self {
        Self {
            tls: Some(std::sync::Arc::new(info)),
            #[cfg(feature = "concealed")]
            exporter: Some(|stream, context| {
                use whitetext_security::concealed::{EXPORT_LEN, EXPORTER_LABEL, Export};
                let label = EXPORTER_LABEL.as_bytes();
                // Fails for TLS 1.2 without the extended master secret, on
                // which the scheme must not be used (§7).
                let connection = stream.get_ref().1;
                connection
                    .export_keying_material([0; EXPORT_LEN], label, Some(context))
                    .ok()
                    .map(Export::new)
            }),
            #[cfg(feature = "webtransport")]
            session_exporter: Some(|stream, context, len| {
                let label = whitetext_core::webtransport::EXPORTER_LABEL.as_bytes();
                let connection = stream.get_ref().1;
                connection
                    .export_keying_material(vec![0; len], label, Some(context))
                    .ok()
            }),
            #[cfg(feature = "secondary-certificates")]
            authenticate: Some(|stream, certificates| {
                certificates.authenticators(stream.get_mut().1)
            }),
            transport: PhantomData,
        }
    }
}
