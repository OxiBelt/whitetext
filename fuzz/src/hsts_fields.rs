//! `hsts_fields`: what HTTP Strict Transport Security reads (RFC 6797,
//! `whitetext_core::hsts`): the `Strict-Transport-Security` field, the text
//! of saved hosts, and the request that a server redirects to `https`.
//!
//! The input is a selector byte, then up to three field lines, the text, or
//! a port and a URI. A policy that parses writes a value that parses to the
//! same policy, any field line after the first changes nothing, and a
//! policy names `max-age`. Text either adds valid hosts, which it writes
//! back, or changes nothing. A redirect goes to the same host, path and
//! query over `https`.

use whitetext_core::date::HttpDate;
use whitetext_core::hsts::{KnownHosts, Policy, https_location};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Method, RequestHead, Uri};

use crate::input::Input;

/// The `hsts_fields` fuzz target.
pub fn hsts_fields(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 3 {
        0 => field(&mut input),
        1 => text(&mut input),
        _ => location(&mut input),
    }
}

fn field(input: &mut Input<'_>) {
    let name = HeaderName::STRICT_TRANSPORT_SECURITY;
    let mut headers = HeaderMap::new();
    let mut first = None;
    for _ in 0..input.choose(4) {
        let line = input.short_field();
        let Ok(value) = HeaderValue::from_bytes(line) else {
            return;
        };
        first.get_or_insert_with(|| Policy::parse(value.as_bytes()).ok());
        headers.append(name.clone(), value);
    }
    let policy = Policy::from_headers(&headers);
    assert_eq!(policy, first.flatten());
    let Some(policy) = policy else {
        return;
    };
    let line = headers.get(&name).unwrap().as_bytes().to_ascii_lowercase();
    assert!(line.windows(7).any(|window| window == b"max-age"));
    if policy.include_subdomains() {
        let directive = b"includesubdomains";
        assert!(line.windows(directive.len()).any(|w| w == directive));
    }
    let written = policy.to_header_value();
    assert_eq!(Policy::parse(written.as_bytes()), Ok(policy));
}

fn text(input: &mut Input<'_>) {
    let now = HttpDate::from_unix_secs(i64::from(input.u32())).unwrap();
    let max = usize::from(input.byte());
    let mut hosts = KnownHosts::new().with_max_hosts(max);
    hosts.note("known.example", Policy::new(60), now);
    let before = hosts.to_text(now);
    let text = String::from_utf8_lossy(input.rest());
    match hosts.merge_text(&text, now) {
        Err(error) => {
            assert!(error.line() >= 1 && error.line() <= text.lines().count());
            assert_eq!(hosts.to_text(now), before);
        }
        Ok(added) => {
            assert!(added <= text.lines().count());
            assert!(hosts.len() <= max);
            for host in hosts.iter() {
                assert!(host.expires.is_some_and(|expires| expires >= now));
                assert!(hosts.applies_to(host.name, now), "{host:?}");
            }
            let written = hosts.to_text(now);
            let mut copy = KnownHosts::new();
            assert_eq!(copy.merge_text(&written, now), Ok(hosts.len()));
            assert_eq!(copy.to_text(now), written);
        }
    }
}

fn location(input: &mut Input<'_>) {
    let port = input.u16();
    let Ok(uri) = Uri::from_bytes(input.rest()) else {
        return;
    };
    let head = RequestHead::from_uri(Method::GET, uri);
    let Some(location) = https_location(&head, port) else {
        assert!(head.authority.is_none() || head.path.is_none());
        return;
    };
    let target = Uri::from_bytes(location.as_bytes()).expect("the location is a URI");
    assert_eq!(target.scheme().map(|scheme| scheme.as_str()), Some("https"));
    let authority = target.authority().expect("the location has a host");
    assert_eq!(authority.host(), head.authority.as_ref().unwrap().host());
    assert_eq!(authority.port().unwrap_or(443), port);
    let path = head.path.as_ref().unwrap();
    if !path.is_asterisk() {
        assert_eq!(target.path_and_query().query(), path.query());
        assert!(location.ends_with(path.as_str()));
    }
}
