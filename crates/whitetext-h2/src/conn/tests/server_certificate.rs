//! Secondary certificates (draft-ietf-httpbis-secondary-server-certs-03):
//! the agreement on them, and `SERVER_CERTIFICATE` frames.

use super::*;
use crate::conn::SendError;
use crate::frame::{Setting, SettingId};

fn enabled() -> Config {
    Config {
        server_certificates: true,
        ..Config::default()
    }
}

/// Writes a `SERVER_CERTIFICATE` frame on `stream`.
fn raw(out: &mut Vec<u8>, stream: u8, payload: &[u8]) {
    let len = u8::try_from(payload.len()).unwrap();
    out.extend_from_slice(&[0, 0, len, 0xf5, 0, 0, 0, 0, stream]);
    out.extend_from_slice(payload);
}

/// Writes `SETTINGS_HTTP_SERVER_CERT_AUTH`.
fn setting(out: &mut Vec<u8>, value: u32) {
    let setting = Setting::new(SettingId::HTTP_SERVER_CERT_AUTH, value);
    frame::encode_settings(out, &[setting]).unwrap();
}

/// A client whose server announced the extension.
fn agreed() -> Peer {
    let mut p = Peer::client(enabled());
    assert!(!p.conn.takes_server_certificates());
    setting(&mut p.out, 1);
    p.flush().unwrap();
    p.answer();
    assert_eq!(events(&mut p.conn), [Event::SettingsChanged]);
    assert!(p.conn.takes_server_certificates());
    p
}

fn certificate(authenticator: &[u8]) -> Event {
    Event::ServerCertificate {
        authenticator: authenticator.to_vec(),
    }
}

#[test]
fn authenticators_reach_a_client_that_agreed() {
    let (mut c, mut s) = connected(enabled(), enabled());
    assert!(c.takes_server_certificates() && s.takes_server_certificates());
    s.send_server_certificate(b"one").unwrap();
    s.send_server_certificate(b"two").unwrap();
    pump(&mut c, &mut s);
    assert_eq!(events(&mut c), [certificate(b"one"), certificate(b"two")]);
    assert_eq!(c.send_server_certificate(b"one"), Err(SendError::WrongRole));
}

#[test]
fn both_ends_have_to_agree() {
    let off = Config::default;
    for (client, server) in [(enabled(), off()), (off(), enabled()), (off(), off())] {
        let (mut c, mut s) = connected(client, server);
        assert!(!c.takes_server_certificates() && !s.takes_server_certificates());
        assert_eq!(
            s.send_server_certificate(b"one"),
            Err(SendError::ServerCertificatesDisabled)
        );
        pump(&mut c, &mut s);
        assert!(events(&mut c).is_empty());
    }
    // Not before the client's settings arrived.
    let mut s = Connection::server(enabled());
    assert_eq!(
        s.send_server_certificate(b"one"),
        Err(SendError::ServerCertificatesDisabled)
    );
}

#[test]
fn a_frame_holds_what_the_client_takes() {
    let large = Config {
        max_frame_size: 20_000,
        ..enabled()
    };
    for (config, limit) in [(enabled(), 16_384), (large, 20_000)] {
        let (mut c, mut s) = connected(config, enabled());
        let authenticator = vec![7; limit + 1];
        assert_eq!(
            s.send_server_certificate(&authenticator),
            Err(SendError::ServerCertificateTooLarge)
        );
        s.send_server_certificate(&authenticator[1..]).unwrap();
        pump(&mut c, &mut s);
        assert_eq!(events(&mut c), [certificate(&authenticator[1..])]);
    }
}

#[test]
fn frames_mean_nothing_without_an_agreement() {
    // Whatever the client is, a server that did not announce the frame
    // does not get it used.
    for config in [Config::default(), enabled()] {
        let mut p = Peer::client(config);
        raw(&mut p.out, 0, b"one");
        raw(&mut p.out, 1, b"one");
        p.flush().unwrap();
        assert!(p.answer().is_empty() && events(&mut p.conn).is_empty());
    }
    // The numbers are free for others while the extension is off.
    for mut p in [
        Peer::client(Config::default()),
        Peer::server(Config::default()),
    ] {
        setting(&mut p.out, 7);
        setting(&mut p.out, 1);
        setting(&mut p.out, 0);
        raw(&mut p.out, 1, b"one");
        raw(&mut p.out, 0, b"one");
        p.flush().unwrap();
        assert!(!p.conn.takes_server_certificates());
        assert!(!events(&mut p.conn).contains(&certificate(b"one")));
    }
}

#[test]
fn a_server_ends_the_connection_of_a_client_that_sends_one() {
    let mut p = Peer::server(enabled());
    raw(&mut p.out, 0, b"one");
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn only_stream_zero_carries_the_frame() {
    let mut p = agreed();
    raw(&mut p.out, 1, b"one");
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn the_setting_is_a_boolean_that_stays_on() {
    let mut p = Peer::client(enabled());
    setting(&mut p.out, 0);
    setting(&mut p.out, 1);
    setting(&mut p.out, 1);
    p.flush().unwrap();
    assert!(p.conn.takes_server_certificates());
    setting(&mut p.out, 0);
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);

    let mut p = Peer::server(enabled());
    setting(&mut p.out, 2);
    p.expect_goaway(ErrorCode::PROTOCOL_ERROR);
}

#[test]
fn a_client_takes_a_bounded_number() {
    let config = Config {
        max_server_certificates: 2,
        ..enabled()
    };
    let mut p = Peer::client(config);
    setting(&mut p.out, 1);
    raw(&mut p.out, 0, b"one");
    raw(&mut p.out, 0, b"two");
    p.flush().unwrap();
    p.answer();
    raw(&mut p.out, 0, b"three");
    p.expect_goaway(ErrorCode::ENHANCE_YOUR_CALM);
}

#[test]
fn an_invalid_authenticator_has_a_code_of_its_own() {
    let mut p = agreed();
    let code = ErrorCode::SERVER_CERTIFICATE_INVALID;
    p.conn.abort(code, "authenticator");
    assert_eq!(p.conn.error().unwrap().code, code);
    assert_eq!(code.to_string(), "SERVER_CERTIFICATE_INVALID");
}
