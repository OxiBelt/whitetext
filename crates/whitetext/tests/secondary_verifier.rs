//! Secondary certificates of servers
//! (draft-ietf-httpbis-secondary-server-certs-03) with the low-level API:
//! a TLS connection and an HTTP/2 connection in memory, without a runtime.

#![cfg(feature = "secondary-certificates")]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod tls_support;

use std::sync::Arc;

use tls_support::Pki;
use whitetext::h2::frame::ErrorCode;
use whitetext::h2::{Config, Connection, Event};
use whitetext::tls::browntls::pki_types::ServerName;
use whitetext::tls::browntls::sign::CertifiedKey;
use whitetext::tls::browntls::{ClientConfig, ClientConnection, Error, ServerConnection};
use whitetext::tls::{SecondaryCertificates, SecondaryVerifier};

/// Both ends of a TLS connection after the handshake.
fn handshake(client: ClientConfig) -> (ClientConnection, ServerConnection) {
    let name = ServerName::try_from("localhost").unwrap();
    let mut c = ClientConnection::new(Arc::new(client), name).unwrap();
    let mut s = ServerConnection::new(Arc::new(Pki::new().server_config())).unwrap();
    while c.is_handshaking() || s.is_handshaking() {
        let mut bytes = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut bytes).unwrap();
        }
        let mut input = &bytes[..];
        while !input.is_empty() {
            s.read_tls(&mut input).unwrap();
            s.process_new_packets().unwrap();
        }
        let mut bytes = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut bytes).unwrap();
        }
        let mut input = &bytes[..];
        while !input.is_empty() {
            c.read_tls(&mut input).unwrap();
            c.process_new_packets().unwrap();
        }
    }
    (c, s)
}

/// A client that takes secondary certificates, connected to a server.
fn connected() -> (SecondaryVerifier, ClientConnection, ServerConnection) {
    let mut config = Pki::new().client_config(&[]);
    let secondary = SecondaryVerifier::install(&mut config, Pki::new().verifier());
    let (c, s) = handshake(config);
    (secondary, c, s)
}

fn host(name: &str) -> ServerName<'static> {
    ServerName::try_from(name.to_owned()).unwrap()
}

/// The one authenticator for `key`.
fn authenticator(connection: &mut ServerConnection, key: CertifiedKey) -> Vec<u8> {
    let mut all = SecondaryCertificates::new([key]).authenticators(connection);
    assert_eq!(all.len(), 1);
    all.remove(0)
}

#[test]
fn certificates_are_for_the_hosts_that_they_name() {
    let (secondary, mut c, mut s) = connected();
    let key = Pki::new().certified_key(&["a.example", "*.b.example", "192.0.2.1"]);
    let chain = key.cert.clone();
    let authenticator = authenticator(&mut s, key);
    let certificate = secondary.validate(&mut c, &authenticator).unwrap();
    assert_eq!(certificate.chain(), chain);
    for name in ["a.example", "x.b.example", "192.0.2.1"] {
        secondary.verify(&certificate, &host(name)).unwrap();
    }
    // That of the handshake is no more one of them than another.
    for name in ["localhost", "b.example", "x.a.example", "192.0.2.2"] {
        let error = secondary.verify(&certificate, &host(name)).unwrap_err();
        assert!(matches!(error, Error::InvalidCertificate(_)), "{error}");
    }
}

#[test]
fn a_genuine_certificate_need_not_be_trusted() {
    let (secondary, mut c, mut s) = connected();
    let authenticator = authenticator(&mut s, Pki::new().untrusted_key(&["a.example"]));
    let certificate = secondary.validate(&mut c, &authenticator).unwrap();
    let error = secondary.verify(&certificate, &host("a.example"));
    assert!(matches!(error, Err(Error::InvalidCertificate(_))));
}

#[test]
fn only_genuine_authenticators_are_valid() {
    let key = Pki::new().certified_key(&["a.example"]);
    let (secondary, mut c, mut s) = connected();
    let good = authenticator(&mut s, key.clone());
    let mut bad = vec![Vec::new(), good[..good.len() - 1].to_vec()];
    // In the context, the certificate, the signature and the MAC.
    for i in [10, good.len() / 2, good.len() - 40, good.len() - 1] {
        let mut changed = good.clone();
        changed[i] ^= 1;
        bad.push(changed);
    }
    // One for another connection.
    let (_, _, mut other) = connected();
    bad.push(authenticator(&mut other, key));
    for bad in bad {
        let error = secondary.validate(&mut c, &bad).unwrap_err();
        assert!(!SecondaryVerifier::is_unsupported(&error), "{error}");
    }
    // Those did not use it up, but it is good only once.
    secondary.validate(&mut c, &good).unwrap();
    secondary.validate(&mut c, &good).unwrap_err();
}

/// The certificates of authenticators go unverified only to
/// `SecondaryVerifier::validate`.
#[test]
fn the_verifier_of_the_configuration_is_otherwise_the_one_given() {
    let (_, mut c, mut s) = connected();
    let authenticator = authenticator(&mut s, Pki::new().certified_key(&["a.example"]));
    let error = c.validate_authenticator(None, &authenticator).unwrap_err();
    assert!(matches!(error, Error::InvalidCertificate(_)), "{error}");

    // The configuration trusts nothing any more that it did.
    let mut config = Pki::new().client_config(&[]);
    let pki = Pki::new();
    let strange = Pki {
        ca: pki.client,
        ..Pki::new()
    };
    SecondaryVerifier::install(&mut config, strange.verifier());
    let name = ServerName::try_from("localhost").unwrap();
    let mut c = ClientConnection::new(Arc::new(config), name).unwrap();
    let mut s = ServerConnection::new(Arc::new(Pki::new().server_config())).unwrap();
    let mut bytes = Vec::new();
    c.write_tls(&mut bytes).unwrap();
    s.read_tls(&mut &bytes[..]).unwrap();
    s.process_new_packets().unwrap();
    let mut bytes = Vec::new();
    while s.wants_write() {
        s.write_tls(&mut bytes).unwrap();
    }
    c.read_tls(&mut &bytes[..]).unwrap();
    let error = c.process_new_packets().unwrap_err();
    assert!(matches!(error, Error::InvalidCertificate(_)), "{error}");
}

#[test]
fn servers_renew_their_certificates() {
    let (secondary, mut c, mut s) = connected();
    let certificates = SecondaryCertificates::default();
    assert!(certificates.authenticators(&mut s).is_empty());
    let shared = certificates.clone();
    shared.replace([
        Pki::new().certified_key(&["a.example"]),
        Pki::new().certified_key(&["b.example"]),
    ]);
    let authenticators = certificates.authenticators(&mut s);
    for (authenticator, name) in authenticators.iter().zip(["a.example", "b.example"]) {
        let certificate = secondary.validate(&mut c, authenticator).unwrap();
        secondary.verify(&certificate, &host(name)).unwrap();
    }
    assert_eq!(authenticators.len(), 2);
    assert_eq!(format!("{shared:?}"), "SecondaryCertificates { len: 2 }");
}

/// Moves what `from` has to say to `to`.
fn transfer(from: &mut Connection, to: &mut Connection) {
    let bytes = from.pending_transmit().to_vec();
    from.consume_transmit(bytes.len());
    let _ = to.recv(&bytes);
}

/// The whole exchange, as an application with an own runtime does it.
#[test]
fn http2_carries_the_certificates() {
    let (secondary, mut c_tls, mut s_tls) = connected();
    let mut config = Config::default();
    config.server_certificates = true;
    let mut c = Connection::client(config.clone());
    let mut s = Connection::server(config);
    transfer(&mut c, &mut s);
    assert!(s.takes_server_certificates());
    let certificates = SecondaryCertificates::new([Pki::new().certified_key(&["a.example"])]);
    for authenticator in certificates.authenticators(&mut s_tls) {
        s.send_server_certificate(&authenticator).unwrap();
    }
    s.send_server_certificate(b"no authenticator").unwrap();
    transfer(&mut s, &mut c);
    let mut trusted = 0;
    while let Some(event) = c.poll_event() {
        let Event::ServerCertificate { authenticator } = event else {
            continue;
        };
        match secondary.validate(&mut c_tls, &authenticator) {
            Ok(certificate) => {
                secondary.verify(&certificate, &host("a.example")).unwrap();
                trusted += 1;
            }
            Err(error) => {
                c.abort(ErrorCode::SERVER_CERTIFICATE_INVALID, &error.to_string());
            }
        }
    }
    assert_eq!(trusted, 1);
    transfer(&mut c, &mut s);
    let told = std::iter::from_fn(|| s.poll_event()).any(|event| {
        matches!(event, Event::GoAway { error_code, .. }
            if error_code == ErrorCode::SERVER_CERTIFICATE_INVALID)
    });
    assert!(told);
}
