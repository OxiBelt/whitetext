//! Secondary certificates of servers
//! (draft-ietf-httpbis-secondary-server-certs-03) on a TLS connection.
//!
//! The certificates travel in exported authenticators (RFC 9261), which
//! HTTP/2 carries in `SERVER_CERTIFICATE` frames. browntls makes and checks
//! them, but verifies their certificates for the server name of the
//! connection only, and a secondary certificate is for another one. So
//! [`SecondaryVerifier`] splits the check in the two steps of the draft: is
//! the authenticator genuine (§5.3), and is the certificate acceptable for
//! a host (§6.2).

use std::cell::Cell;
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};

use browntls::client::danger::{
    CertificateIdentity, HandshakeSignatureValid, ServerCertVerificationContext,
    ServerCertVerified, ServerCertVerifier, ServerCertificateVerification,
};
use browntls::client::verify_server_name;
use browntls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use browntls::revocation::{PeerEvidence, RevocationCheck, RevocationResponse};
use browntls::server::ParsedCertificate;
use browntls::sign::CertifiedKey;
use browntls::time_provider::TimeProvider;
use browntls::transparency::TransparencyStatus;
use browntls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, DistinguishedName, Error,
    ServerConnection, SignatureScheme,
};

/// The certificates that a server proves to have besides that of the TLS
/// handshake (draft-ietf-httpbis-secondary-server-certs-03).
///
/// Clones share the certificates, so that a server can
/// [replace](Self::replace) them while it runs, when they are renewed say.
///
/// Clients may send requests for every host of these certificates, so they
/// should be for origins that the server answers for (§3.2), and it should
/// have nothing against clients that learn of all these hosts.
#[derive(Clone, Default)]
pub struct SecondaryCertificates {
    keys: Arc<RwLock<Arc<[CertifiedKey]>>>,
}

impl SecondaryCertificates {
    /// Takes certificate chains with their keys, such as
    /// `CertifiedKey::from_der` makes.
    pub fn new(keys: impl IntoIterator<Item = CertifiedKey>) -> Self {
        Self {
            keys: Arc::new(RwLock::new(keys.into_iter().collect())),
        }
    }

    /// Uses `keys` on the connections that ask from now on. Those that have
    /// the old certificates keep them.
    pub fn replace(&self, keys: impl IntoIterator<Item = CertifiedKey>) {
        let keys = keys.into_iter().collect();
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = keys;
    }

    fn keys(&self) -> Arc<[CertifiedKey]> {
        Arc::clone(&self.keys.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Makes an authenticator with each certificate for the client of
    /// `connection`, whose handshake is complete, to be sent with
    /// `whitetext_h2::Connection::send_server_certificate`. Each takes a
    /// signature.
    ///
    /// Leaves out the certificates whose key has no signature scheme that
    /// the client knows, and all of them on a connection that cannot have
    /// authenticators: with TLS 1.2 and no extended master secret (RFC 9261
    /// §5.1).
    pub fn authenticators(&self, connection: &mut ServerConnection) -> Vec<Vec<u8>> {
        self.keys()
            .iter()
            .filter_map(|key| connection.authenticator(None, Some(key)).ok())
            .collect()
    }
}

impl fmt::Debug for SecondaryCertificates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecondaryCertificates")
            .field("len", &self.keys().len())
            .finish()
    }
}

/// A certificate that a server proved to have the key of, besides that of
/// the TLS handshake.
///
/// That alone makes it trusted for no host: it may be expired, or from an
/// authority that nobody trusts. [`SecondaryVerifier::verify`] tells.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecondaryCertificate {
    chain: Vec<CertificateDer<'static>>,
}

impl SecondaryCertificate {
    /// The certificates as the server sent them, its own first.
    pub fn chain(&self) -> &[CertificateDer<'static>] {
        &self.chain
    }

    /// One that nothing proved.
    #[cfg(all(test, feature = "h1"))]
    pub(crate) fn unproven(certificate: Vec<u8>) -> Self {
        Self {
            chain: vec![certificate.into()],
        }
    }

    /// Whether the certificate names `host`.
    #[cfg(feature = "h1")]
    pub(crate) fn names(&self, host: &ServerName<'_>) -> bool {
        self.chain.first().is_some_and(|c| {
            ParsedCertificate::try_from(c).is_ok_and(|c| verify_server_name(&c, host).is_ok())
        })
    }
}

/// Checks the secondary certificates that servers send to a client
/// (draft-ietf-httpbis-secondary-server-certs-03 §5.3).
///
/// ```
/// use std::sync::Arc;
///
/// use whitetext::tls::browntls::client::WebPkiServerVerifier;
/// use whitetext::tls::browntls::pki_types::ServerName;
/// use whitetext::tls::browntls::{ClientConfig, ClientConnection, Error, RootCertStore};
/// use whitetext::tls::SecondaryVerifier;
///
/// # fn configure(roots: Arc<RootCertStore>) -> Result<(), Box<dyn std::error::Error>> {
/// let mut tls = ClientConfig::builder()
///     .with_root_certificates(Arc::clone(&roots))
///     .with_no_client_auth();
/// let verifier = WebPkiServerVerifier::builder(roots).build()?;
/// let secondary = SecondaryVerifier::install(&mut tls, verifier);
/// # Ok(())
/// # }
/// // With the authenticator of an `Event::ServerCertificate`:
/// fn may_ask(
///     secondary: &SecondaryVerifier,
///     connection: &mut ClientConnection,
///     authenticator: &[u8],
/// ) -> Result<bool, Error> {
///     // An error ends the connection.
///     let certificate = secondary.validate(connection, authenticator)?;
///     // Another certificate is only not used.
///     let host = ServerName::try_from("other.example").unwrap();
///     Ok(secondary.verify(&certificate, &host).is_ok())
/// }
/// ```
#[derive(Clone, Debug)]
pub struct SecondaryVerifier {
    verifier: Arc<dyn ServerCertVerifier>,
    time: Arc<dyn TimeProvider>,
}

impl SecondaryVerifier {
    /// Makes `verifier` the one of all server certificates of `config`,
    /// those of handshakes and secondary ones.
    ///
    /// It **takes the place of the verifier** that `config` was built with,
    /// which cannot be read from it: pass one that does all that the
    /// connections need, such as checks for revoked certificates.
    pub fn install(config: &mut ClientConfig, verifier: Arc<dyn ServerCertVerifier>) -> Self {
        let this = Self {
            verifier,
            time: Arc::clone(&config.time_provider),
        };
        let deferring = Arc::new(Deferring(Arc::clone(&this.verifier)));
        config.dangerous().set_certificate_verifier(deferring);
        this
    }

    /// Checks that the server at the other end of `connection`, whose
    /// configuration this was installed in, has the key of the certificate
    /// in `authenticator`, and made it for this connection.
    ///
    /// If this fails, the client MUST end the HTTP/2 connection with
    /// `SERVER_CERTIFICATE_INVALID` (§5.3), except for
    /// `PeerMisbehaved::UnsolicitedCertExtension`: the server may add an
    /// OCSP response or the like to the certificate, which browntls does not
    /// read here. Such a certificate cannot be used, but the server did
    /// nothing wrong ([`is_unsupported`](Self::is_unsupported)).
    pub fn validate(
        &self,
        connection: &mut ClientConnection,
        authenticator: &[u8],
    ) -> Result<SecondaryCertificate, Error> {
        let chain = {
            let _deferred = Deferred::start();
            connection.validate_authenticator(None, authenticator)?
        };
        let chain = chain.ok_or(Error::NoCertificatesPresented)?;
        Ok(SecondaryCertificate { chain })
    }

    /// Whether `error`, which [`validate`](Self::validate) returned, is for
    /// an authenticator that browntls does not support, rather than an
    /// invalid one.
    pub fn is_unsupported(error: &Error) -> bool {
        use browntls::PeerMisbehaved::UnsolicitedCertExtension;
        matches!(error, Error::PeerMisbehaved(UnsolicitedCertExtension))
    }

    /// Whether `certificate` is acceptable for `host`: it names the host,
    /// and the verifier takes it as it would in a handshake with that host,
    /// at this time and without fetching anything. If not, the certificate
    /// is not used for the host, which is no error of the connection (§6.2).
    ///
    /// There is less to go by than in a handshake: no OCSP response came
    /// with the certificate and none is fetched. So a verifier that lets
    /// certificates pass when it cannot tell whether they are revoked lets
    /// every revoked one pass here, and one that requires evidence takes
    /// none. A verifier can tell the two cases apart in
    /// `ServerCertVerifier::verify_server_cert_with_context`; one that does
    /// not implement that is asked by `verify_server_cert` alone.
    ///
    /// The certificate alone is no reason to send requests for the host to
    /// this server: like for the certificate of the handshake, the DNS
    /// should agree (§7.1), or an `ORIGIN` frame (RFC 8336).
    pub fn verify(
        &self,
        certificate: &SecondaryCertificate,
        host: &ServerName<'_>,
    ) -> Result<(), Error> {
        let (end_entity, intermediates) = certificate
            .chain
            .split_first()
            .ok_or(Error::NoCertificatesPresented)?;
        // Cheaper than the signatures of the chain, and whatever the
        // verifier does.
        verify_server_name(&ParsedCertificate::try_from(end_entity)?, host)?;
        let now = self
            .time
            .current_time()
            .ok_or(Error::FailedToGetCurrentTime)?;
        let mut check = self
            .verifier
            .verify_server_cert_with_context(
                end_entity,
                intermediates,
                CertificateIdentity::Name(host),
                &[],
                now,
                ServerCertVerificationContext::ExportedAuthenticator,
            )?
            .revocation;
        // The verifier decides whether it can do without what it would
        // have to fetch.
        while let RevocationCheck::Pending(pending) = check {
            check = pending.resolve(RevocationResponse::Unavailable)?;
        }
        Ok(())
    }
}

thread_local! {
    /// Whether this thread is in [`SecondaryVerifier::validate`].
    static DEFERRED: Cell<bool> = const { Cell::new(false) };
}

/// Defers the verification of certificates in authenticators on this
/// thread, as long as it lives.
struct Deferred;

impl Deferred {
    fn start() -> Self {
        DEFERRED.set(true);
        Self
    }
}

impl Drop for Deferred {
    fn drop(&mut self) {
        DEFERRED.set(false);
    }
}

/// The verifier of a configuration that has a [`SecondaryVerifier`]: the
/// one given, except that it takes any certificate in an authenticator that
/// [`SecondaryVerifier::validate`] checks. browntls still checks that the
/// server has the key.
#[derive(Debug)]
struct Deferring(Arc<dyn ServerCertVerifier>);

impl ServerCertVerifier for Deferring {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_server_cert_with_evidence(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<RevocationCheck, Error> {
        self.0.verify_server_cert_with_evidence(
            end_entity,
            intermediates,
            server_name,
            evidence,
            now,
        )
    }

    fn verify_server_cert_with_transparency(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<(RevocationCheck, Option<TransparencyStatus>), Error> {
        self.0.verify_server_cert_with_transparency(
            end_entity,
            intermediates,
            server_name,
            evidence,
            now,
        )
    }

    fn verify_server_cert_with_identity(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        identity: CertificateIdentity<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
        allow_live: bool,
    ) -> Result<ServerCertificateVerification, Error> {
        self.0.verify_server_cert_with_identity(
            end_entity,
            intermediates,
            identity,
            evidence,
            now,
            allow_live,
        )
    }

    fn verify_server_cert_with_context(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        identity: CertificateIdentity<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
        context: ServerCertVerificationContext,
    ) -> Result<ServerCertificateVerification, Error> {
        if context == ServerCertVerificationContext::ExportedAuthenticator && DEFERRED.get() {
            return Ok(ServerCertificateVerification {
                revocation: RevocationCheck::Complete(None),
                transparency: None,
                matched_reference: Some(0),
            });
        }
        self.0.verify_server_cert_with_context(
            end_entity,
            intermediates,
            identity,
            evidence,
            now,
            context,
        )
    }

    fn requests_transparency_info(&self) -> bool {
        self.0.requests_transparency_info()
    }

    fn revocation_enabled(&self) -> bool {
        self.0.revocation_enabled()
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.0.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.0.root_hint_subjects()
    }

    fn verify_tls13_signature_with_delegated_key(
        &self,
        message: &[u8],
        public_key: &SubjectPublicKeyInfoDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0
            .verify_tls13_signature_with_delegated_key(message, public_key, dss)
    }
}
