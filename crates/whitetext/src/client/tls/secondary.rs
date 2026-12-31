//! Certificates that servers prove to have after the handshake, for more
//! origins to share an HTTP/2 connection
//! (draft-ietf-httpbis-secondary-server-certs-03).

use std::sync::Arc;

use browntls::client::danger::ServerCertVerifier;
use browntls::pki_types::ServerName;
use whitetext_h2::Connection;
use whitetext_h2::frame::ErrorCode;

use super::coalescing::Reach;
use crate::client::Builder;
use crate::client::h2::WeakMap;
use crate::client::stream::Stream;
use crate::tls::{SecondaryCertificate, SecondaryVerifier};

/// The most authenticators that browntls validates on a connection.
const MAX_VALIDATED: u32 = 256;

impl Builder {
    /// Whether `https` origins may also share an HTTP/2 connection by a
    /// certificate that its server proves to have after the handshake
    /// (draft-ietf-httpbis-secondary-server-certs-03), and the verifier of
    /// all server certificates then. `None` (the default) takes the
    /// certificate of the handshake only.
    ///
    /// It widens [`coalescing`](Self::coalescing), and does nothing while
    /// that is off or has no effect: another origin still has to be at the
    /// address of the connection, or to be listed by the server as
    /// `Coalescing::OriginSet` allows. That one matters more here: with it,
    /// whoever has the key of a certificate can answer for its hosts on a
    /// connection to any other host of theirs, unseen by those hosts (§7.1).
    ///
    /// `verifier` **takes the place of the one** in the configuration of
    /// [`tls`](Self::tls), which cannot be read from it, for the
    /// certificates of handshakes too. So it should do all that one did,
    /// such as checks for revoked certificates. It verifies a secondary
    /// certificate for the host of each origin that is about to join the
    /// connection, and one that it refuses is not used on the connection
    /// any more. An authenticator that proves nothing ends the connection
    /// with `SERVER_CERTIFICATE_INVALID` (§5.3).
    ///
    /// The client takes as many certificates on a connection as
    /// `Config::max_server_certificates` of
    /// [`https_http2_config`](Self::https_http2_config) says, but at most
    /// 256. The draft has no code points yet, so only servers that use the
    /// same experimental ones support it.
    pub fn secondary_certificates(mut self, verifier: Option<Arc<dyn ServerCertVerifier>>) -> Self {
        self.config.tls.secondary = verifier;
        self
    }
}

/// Agrees in `config` on secondary certificates.
pub(super) fn enable(config: &mut whitetext_h2::Config) {
    config.server_certificates = true;
    config.max_server_certificates = config.max_server_certificates.min(MAX_VALIDATED);
}

/// The secondary certificates of a connection.
#[derive(Debug, Default)]
pub(super) struct Proven(Vec<Arc<SecondaryCertificate>>);

impl Reach {
    /// Takes `authenticator`, which came on `conn` over `io`: the
    /// connection can then be used for the hosts of the certificate in it
    /// too. One that is not genuine ends the connection.
    pub(in crate::client) fn certify(
        &self,
        authenticator: &[u8],
        io: &mut Stream,
        conn: &mut Connection,
        map: &WeakMap,
    ) {
        let (Some(verifier), Stream::Tls(io)) = (&self.verifier, io) else {
            return;
        };
        match verifier.validate(io.stream().get_mut().1, authenticator) {
            Ok(certificate) => self.state().proven.0.push(Arc::new(certificate)),
            // The server did nothing wrong, but it cannot be used.
            Err(error) if SecondaryVerifier::is_unsupported(&error) => return,
            Err(_) => {
                let code = ErrorCode::SERVER_CERTIFICATE_INVALID;
                return conn.abort(code, "invalid authenticator");
            }
        }
        // It may cover the origins of another connection now (RFC 8336
        // §2.4).
        #[cfg(feature = "origin-frame")]
        if let Some(map) = map.upgrade() {
            self.replace(&mut crate::client::h2::lock(&map));
        }
        #[cfg(not(feature = "origin-frame"))]
        let _ = map;
    }

    /// Whether the server proved to have a certificate that is good for
    /// `name`. One that names the host but is refused is forgotten, so that
    /// the server cannot have it verified again and again.
    pub(super) fn is_proven_for(&self, name: &ServerName<'_>) -> bool {
        let Some(verifier) = &self.verifier else {
            return false;
        };
        // Verifying them takes longer than the lock should.
        let mut certificates = self.state().proven.0.clone();
        certificates.retain(|certificate| certificate.names(name));
        certificates.iter().any(|certificate| {
            let good = verifier.verify(certificate, name).is_ok();
            if !good {
                let mut state = self.state();
                state.proven.0.retain(|c| !Arc::ptr_eq(c, certificate));
            }
            good
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use browntls::{ClientConfig, RootCertStore};

    use super::*;
    use crate::client::pool::Key;
    use crate::client::{Client, Coalescing};

    fn builder() -> Builder {
        let provider = Arc::new(browntls::crypto::native::default_provider());
        let mut roots = RootCertStore::empty();
        // Any anchor will do: nothing is verified here.
        roots.roots.push(browntls::pki_types::TrustAnchor {
            subject: b"".as_slice().into(),
            subject_public_key_info: b"".as_slice().into(),
            name_constraints: None,
        });
        let roots = Arc::new(roots);
        let verifier = browntls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::clone(&roots),
            provider,
        );
        let tls = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Client::builder()
            .tls(tls)
            .coalescing(Coalescing::SameAddress)
            .secondary_certificates(Some(verifier.build().unwrap()))
    }

    /// The settings of a connection to `key`.
    fn config(builder: Builder, key: &Key) -> whitetext_h2::Config {
        let inner = builder.build().inner;
        let mut config = inner.config.https_http2.clone().unwrap();
        inner.prepare_sharing(key, ([127, 0, 0, 1], 443).into(), &mut config);
        config
    }

    #[test]
    fn only_connections_that_origins_share_take_certificates() {
        let key = Key::new(true, "a.example".into(), 443);
        let taken = config(builder(), &key);
        assert!(taken.server_certificates);
        assert_eq!(taken.max_server_certificates, 100);

        for builder in [
            builder().coalescing(Coalescing::Off),
            builder().secondary_certificates(None),
        ] {
            assert!(!config(builder, &key).server_certificates);
        }
        #[cfg(feature = "alt-svc")]
        {
            let alternative = whitetext_core::alt_svc::Alternative::new("h2", None, 1);
            let mut key = key.clone();
            key.via = Some(Arc::new(alternative.unwrap()));
            assert!(!config(builder(), &key).server_certificates);
        }

        // What the application sets, but no more than browntls takes, and
        // never in cleartext.
        let mut given = whitetext_h2::Config::default();
        given.server_certificates = true;
        given.max_server_certificates = 1000;
        let limited = config(builder().https_http2_config(given.clone()), &key);
        assert_eq!(limited.max_server_certificates, 256);
        let cleartext = builder().http2_config(given).config.http2.unwrap();
        assert!(!cleartext.server_certificates);
    }
}
