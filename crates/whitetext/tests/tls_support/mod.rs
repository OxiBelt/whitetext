//! Certificates and TLS configurations of the TLS tests: a certificate
//! authority, server and client certificates, made when the tests run.

#![allow(dead_code, clippy::unwrap_used)]

use std::net::IpAddr;
use std::sync::Arc;

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use whitetext::tls::browntls::client::WebPkiServerVerifier;
use whitetext::tls::browntls::crypto::native;
use whitetext::tls::browntls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use whitetext::tls::browntls::server::WebPkiClientVerifier;
use whitetext::tls::browntls::sign::CertifiedKey;
use whitetext::tls::browntls::{ClientConfig, RootCertStore, ServerConfig};

/// One DER element.
fn der(tag: u8, contents: &[&[u8]]) -> Vec<u8> {
    let contents = contents.concat();
    let mut out = vec![tag];
    match u16::try_from(contents.len()).unwrap().to_be_bytes() {
        [0, n] if n < 0x80 => out.push(n),
        [0, n] => out.extend([0x81, n]),
        [a, b] => out.extend([0x82, a, b]),
    }
    out.extend(contents);
    out
}

const SEQUENCE: u8 = 0x30;
const OID: u8 = 0x06;
const OCTET_STRING: u8 = 0x04;
const TRUE: &[u8] = &[0x01, 0x01, 0xff];

/// A distinguished name with one common name.
fn name(cn: &str) -> Vec<u8> {
    let attribute = [
        der(OID, &[&[0x55, 0x04, 0x03]]),
        der(0x0c, &[cn.as_bytes()]),
    ]
    .concat();
    der(SEQUENCE, &[&der(0x31, &[&der(SEQUENCE, &[&attribute])])])
}

/// A certificate and its key.
pub(crate) struct Certified {
    cn: String,
    key: SigningKey,
    pub(crate) der: CertificateDer<'static>,
}

impl Certified {
    /// Signs a certificate for `cn` with `issuer`, or with its own key. A
    /// certificate without `names` is one of an authority.
    fn issue(cn: &str, seed: u8, names: &[&str], issuer: Option<&Certified>) -> Self {
        let key = SigningKey::from_slice(&[seed; 32]).unwrap();
        let algorithm = der(
            SEQUENCE,
            // ecdsa-with-SHA256
            &[&der(
                OID,
                &[&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]],
            )],
        );
        let extension = if names.is_empty() {
            // basicConstraints, critical: cA.
            let value = der(SEQUENCE, &[TRUE]);
            let id = der(OID, &[&[0x55, 0x1d, 0x13]]);
            der(SEQUENCE, &[&id, TRUE, &der(OCTET_STRING, &[&value])])
        } else {
            // subjectAltName: dNSName [2] and iPAddress [7].
            let names: Vec<u8> = names
                .iter()
                .flat_map(|name| match name.parse() {
                    Ok(IpAddr::V4(ip)) => der(0x87, &[&ip.octets()]),
                    Ok(IpAddr::V6(ip)) => der(0x87, &[&ip.octets()]),
                    Err(_) => der(0x82, &[name.as_bytes()]),
                })
                .collect();
            let id = der(OID, &[&[0x55, 0x1d, 0x11]]);
            let value = der(SEQUENCE, &[&names]);
            der(SEQUENCE, &[&id, &der(OCTET_STRING, &[&value])])
        };
        let tbs = der(
            SEQUENCE,
            &[
                &der(0xa0, &[&[0x02, 0x01, 0x02]]),
                &der(0x02, &[&[seed]]),
                &algorithm,
                &name(issuer.map_or(cn, |i| &i.cn)),
                &der(
                    SEQUENCE,
                    &[
                        &der(0x17, &[b"200101000000Z"]),
                        &der(0x17, &[b"491231235959Z"]),
                    ],
                ),
                &name(cn),
                key.verifying_key().to_public_key_der().unwrap().as_bytes(),
                &der(0xa3, &[&der(SEQUENCE, &[&extension])]),
            ],
        );
        let signer = issuer.map_or(&key, |i| &i.key);
        let signature: DerSignature = signer.sign(&tbs);
        let signature = der(0x03, &[&[0], signature.as_bytes()]);
        let der = der(SEQUENCE, &[&tbs, &algorithm, &signature]).into();
        Self {
            cn: cn.into(),
            key,
            der,
        }
    }

    pub(crate) fn private_key(&self) -> PrivateKeyDer<'static> {
        let der = self.key.to_pkcs8_der().unwrap();
        PrivatePkcs8KeyDer::from(der.as_bytes().to_vec()).into()
    }
}

/// An authority, a server for `localhost` and the loopback addresses, and
/// a client.
pub(crate) struct Pki {
    pub(crate) ca: Certified,
    pub(crate) server: Certified,
    pub(crate) client: Certified,
}

impl Pki {
    pub(crate) fn new() -> Self {
        let ca = Certified::issue("Test CA", 1, &[], None);
        let names = ["localhost", "127.0.0.1", "::1"];
        Self {
            server: Certified::issue("server", 2, &names, Some(&ca)),
            client: Certified::issue("client", 3, &["client.example"], Some(&ca)),
            ca,
        }
    }

    pub(crate) fn roots(&self) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.der.clone()).unwrap();
        Arc::new(roots)
    }

    pub(crate) fn server_config(&self) -> ServerConfig {
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![self.server.der.clone()], self.server.private_key())
            .unwrap()
    }

    /// A server with a certificate for `names`.
    pub(crate) fn server_config_for(&self, names: &[&str]) -> ServerConfig {
        let server = Certified::issue("server", 4, names, Some(&self.ca));
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![server.der.clone()], server.private_key())
            .unwrap()
    }

    /// A certificate for `names` with its key, besides those that servers
    /// have otherwise.
    pub(crate) fn certified_key(&self, names: &[&str]) -> CertifiedKey {
        let other = Certified::issue("other", 5, names, Some(&self.ca));
        let provider = native::default_provider();
        CertifiedKey::from_der(vec![other.der.clone()], other.private_key(), &provider).unwrap()
    }

    /// Like [`certified_key`](Self::certified_key), from an authority that
    /// nobody trusts.
    pub(crate) fn untrusted_key(&self, names: &[&str]) -> CertifiedKey {
        let ca = Certified::issue("Other CA", 6, &[], None);
        let pki = Self { ca, ..Self::new() };
        pki.certified_key(names)
    }

    /// The verifier of a client that trusts the authority.
    pub(crate) fn verifier(&self) -> Arc<WebPkiServerVerifier> {
        let provider = Arc::new(native::default_provider());
        WebPkiServerVerifier::builder_with_provider(self.roots(), provider)
            .build()
            .unwrap()
    }

    /// A server that requires a client certificate.
    pub(crate) fn mutual_server_config(&self) -> ServerConfig {
        let provider = Arc::new(native::default_provider());
        // `builder` alone accepts no signature scheme until the process has
        // a default provider.
        let verifier = WebPkiClientVerifier::builder_with_provider(self.roots(), provider)
            .build()
            .unwrap();
        ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.server.der.clone()], self.server.private_key())
            .unwrap()
    }

    /// A client that trusts the authority and offers `alpn`.
    pub(crate) fn client_config(&self, alpn: &[&str]) -> ClientConfig {
        let mut config = ClientConfig::builder()
            .with_root_certificates(self.roots())
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        config
    }

    /// A client with a certificate.
    pub(crate) fn mutual_client_config(&self, alpn: &[&str]) -> ClientConfig {
        let mut config = ClientConfig::builder()
            .with_root_certificates(self.roots())
            .with_client_auth_cert(vec![self.client.der.clone()], self.client.private_key())
            .unwrap();
        config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        config
    }
}
