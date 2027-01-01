use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::capsule::Capsule;
use crate::connect_udp::MAX_UDP_PAYLOAD;
use crate::method::Method;
use crate::uri::{Authority, PathAndQuery, Scheme};
use crate::version::Version;
use crate::{Protocol, StatusCode};

const WELL_KNOWN: &str = "https://example.org/.well-known/masque/udp/{target_host}/{target_port}/";

pub(super) fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn template() -> Template {
    Template::parse(WELL_KNOWN).unwrap()
}

#[test]
fn scopes_expand_and_match() {
    for (scope, path) in [
        (BindScope::Any, "/.well-known/masque/udp/%2A/%2A/"),
        (
            BindScope::Target("192.0.2.42:1234".parse().unwrap()),
            "/.well-known/masque/udp/192.0.2.42/1234/",
        ),
        (
            BindScope::Target("[2001:db8::42]:443".parse().unwrap()),
            "/.well-known/masque/udp/2001%3Adb8%3A%3A42/443/",
        ),
    ] {
        let uri = expand(&template(), &scope).unwrap();
        assert_eq!(uri.path_and_query().as_str(), path);
        assert_eq!(match_scope(&template(), path), Ok(scope));
    }
    let query = Template::parse("https://example.org/masque{?target_host,target_port}").unwrap();
    let uri = expand(&query, &BindScope::Any).unwrap();
    let path = uri.path_and_query();
    assert_eq!(path.as_str(), "/masque?target_host=%2A&target_port=%2A");
    assert_eq!(match_scope(&query, path.as_str()), Ok(BindScope::Any));
}

#[test]
fn a_wildcard_needs_both_variables() {
    let of = |path| match_scope(&template(), path);
    assert_eq!(of("/.well-known/masque/udp/*/*/"), Ok(BindScope::Any));
    for (path, error) in [
        ("/.well-known/masque/udp/%2A/443/", TargetError::InvalidHost),
        ("/.well-known/masque/udp/*/443/", TargetError::InvalidHost),
        (
            "/.well-known/masque/udp/192.0.2.1/%2a/",
            TargetError::InvalidPort,
        ),
        (
            "/.well-known/masque/udp/%2A%2A/%2A/",
            TargetError::InvalidPort,
        ),
        (
            "/.well-known/masque/udp/192.0.2.1/0/",
            TargetError::InvalidPort,
        ),
        ("/other/%2A/%2A/", TargetError::NoMatch),
    ] {
        assert_eq!(of(path), Err(error), "{path}");
        assert!(RequestError::from(error).status().is_client_error());
    }
    // Any other target is what it is for a plain tunnel.
    for path in [
        "/.well-known/masque/udp/a*.example/443/",
        "/.well-known/masque/udp/a%2A.example/443/",
    ] {
        let plain = template().match_target(path).map(BindScope::Target);
        assert_eq!(of(path), plain, "{path}");
    }
}

/// The request of the draft's Appendix A.
fn request() -> RequestHead {
    let mut head = RequestHead::new(
        Method::CONNECT,
        PathAndQuery::from_bytes(b"/.well-known/masque/udp/%2A/%2A/").unwrap(),
    );
    head.version = Version::Http2;
    head.protocol = Some(Protocol::CONNECT_UDP);
    head.scheme = Some(Scheme::HTTPS);
    head.authority = Some(Authority::from_bytes(b"example.org").unwrap());
    head.headers
        .append(HeaderName::CONNECT_UDP_BIND, header_value());
    head.headers
        .append(HeaderName::CAPSULE_PROTOCOL, crate::capsule::header_value());
    head
}

#[test]
fn requests() {
    let mut head = request();
    assert!(is_signaled(&head.headers));
    assert_eq!(check_request(&head, &template()), Ok(BindScope::Any));
    // Without the extension, `*` is no target.
    let plain = crate::connect_udp::check_request(&head, &template()).unwrap_err();
    assert_eq!(plain.status(), StatusCode::BAD_REQUEST);

    head.headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(0));
    assert_eq!(
        check_request(&head, &template()),
        Err(RequestError::Malformed)
    );
    let mut head = request();
    head.protocol = Some(Protocol::CONNECT_IP);
    assert_eq!(
        check_request(&head, &template()),
        Err(RequestError::NotConnectUdp)
    );
}

#[test]
fn the_bind_field_is_one_true_boolean() {
    let signaled = |lines: &[&'static str]| {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(HeaderName::CONNECT_UDP_BIND, HeaderValue::from_static(line));
        }
        is_signaled(&headers)
    };
    assert!(signaled(&["?1"]));
    assert!(signaled(&["?1;later=\"x\""]));
    for lines in [
        &[][..],
        &["?0"],
        &["1"],
        &["true"],
        &["?1, ?1"],
        &["?1", "?1"],
        &[""],
    ] {
        assert!(!signaled(lines), "{lines:?}");
    }
}

#[test]
fn public_address_fields() {
    let read = |lines: &[&'static str]| {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(
                HeaderName::PROXY_PUBLIC_ADDRESS,
                HeaderValue::from_static(line),
            );
        }
        public_addresses(&headers)
    };
    let both = vec![addr("192.0.2.45:54321"), addr("[2001:db8::1234]:54321")];
    let value = r#""192.0.2.45:54321", "[2001:db8::1234]:54321""#;
    assert_eq!(read(&[value]), Some(both.clone()));
    assert_eq!(
        read(&[r#""192.0.2.45:54321""#, r#""[2001:db8::1234]:54321";x"#]),
        Some(both.clone())
    );
    assert_eq!(public_addresses_value(&both).unwrap(), value);
    assert_eq!(public_addresses_value(&[]), None);
    let zoned = SocketAddr::V6(core::net::SocketAddrV6::new(
        "fe80::1".parse().unwrap(),
        1,
        2,
        3,
    ));
    assert_eq!(
        public_addresses_value(&[zoned]).unwrap(),
        r#""[fe80::1]:1""#
    );
    for lines in [
        &[][..],
        &["192.0.2.45:54321"],
        &[r#""192.0.2.45""#],
        &[r#""192.0.2.45:""#],
        &[r#""proxy.example:443""#],
        &[r#""[fe80::1%1]:443""#],
        &[r#""2001:db8::1:443""#],
        &[r#"("192.0.2.45:54321")"#],
        &[r#""192.0.2.45:54321", 1"#],
    ] {
        assert_eq!(read(lines), None, "{lines:?}");
    }
}

#[test]
fn capsules_encode_and_decode() {
    for (capsule, kind, value) in [
        (
            BindCapsule::Assign(Context { id: 2, peer: None }),
            0x11,
            &[2, 0][..],
        ),
        (
            BindCapsule::Assign(Context {
                id: 4,
                peer: Some(addr("203.0.113.11:60000")),
            }),
            0x11,
            &[4, 4, 203, 0, 113, 11, 0xea, 0x60],
        ),
        (
            BindCapsule::Assign(Context {
                id: 65,
                peer: Some(addr("[2001:db8::1]:1")),
            }),
            0x11,
            &[
                0x40, 65, 6, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1,
            ],
        ),
        (BindCapsule::Ack(2), 0x12, &[2]),
        (BindCapsule::Close(3), 0x13, &[3]),
    ] {
        let raw = Capsule::new(kind, value.to_vec());
        assert_eq!(capsule.to_capsule().unwrap(), raw);
        assert_eq!(BindCapsule::decode(&raw), Ok(Some(capsule)));
        // Every part of it is malformed, and so is anything longer.
        for len in 0..value.len() {
            let cut = Capsule::new(kind, value[..len].to_vec());
            assert!(BindCapsule::decode(&cut).is_err(), "{cut:?}");
        }
        let mut long = value.to_vec();
        long.push(0);
        assert!(BindCapsule::decode(&Capsule::new(kind, long)).is_err());
    }
    let datagram = Capsule::datagram(vec![2, 0]);
    assert_eq!(BindCapsule::decode(&datagram), Ok(None));
}

#[test]
fn malformed_capsules() {
    for (kind, value) in [
        (COMPRESSION_ASSIGN, &[0, 0][..]),
        (COMPRESSION_ACK, &[0]),
        (COMPRESSION_CLOSE, &[0]),
        // A long encoding of 0.
        (COMPRESSION_CLOSE, &[0x40, 0]),
        (COMPRESSION_ASSIGN, &[2, 5, 1, 2, 3, 4, 0, 1]),
    ] {
        let capsule = Capsule::new(kind, value.to_vec());
        assert!(BindCapsule::decode(&capsule).is_err(), "{capsule:?}");
    }
    for id in [0, 1 << 62] {
        assert!(BindCapsule::Ack(id).to_capsule().is_err());
    }
}

#[test]
fn uncompressed_datagrams() {
    let peer = addr("192.0.2.42:50000");
    let mut out = Vec::new();
    encode_uncompressed(2, peer, b"hi", &mut out).unwrap();
    assert_eq!(out, [2, 4, 192, 0, 2, 42, 0xc3, 0x50, b'h', b'i']);
    assert_eq!(decode_uncompressed(&out[1..]), Some((peer, &b"hi"[..])));

    let peer = addr("[2001:db8::1]:443");
    let mut out = Vec::new();
    encode_uncompressed(2, peer, &vec![0; MAX_UDP_PAYLOAD], &mut out).unwrap();
    assert_eq!(out.len() + 7, MAX_DATAGRAM);
    assert!(decode_uncompressed(&out[1..]).is_some());
    out.push(0);
    assert_eq!(decode_uncompressed(&out[1..]), None);

    let mut out = Vec::new();
    assert!(encode_uncompressed(2, peer, &vec![0; MAX_UDP_PAYLOAD + 1], &mut out).is_err());
    assert!(out.is_empty());
    for payload in [&[][..], &[0], &[5, 1, 2, 3, 4, 5, 6], &[4, 1, 2, 3, 4, 5]] {
        assert_eq!(decode_uncompressed(payload), None);
    }
}
