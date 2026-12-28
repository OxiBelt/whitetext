//! `client_cert`: the `Client-Cert` and `Client-Cert-Chain` fields (RFC
//! 9440) of `whitetext_core::client_cert`.
//!
//! The first byte chooses the mode.
//!
//! - Fields: a `Client-Cert` value and lines of `Client-Cert-Chain`. What
//!   parses holds DER SEQUENCEs as an independent check finds them, and
//!   writes fields that parse equal.
//! - Certificates: octets as the end-entity certificate and its chain are
//!   taken exactly when the independent check finds DER SEQUENCEs, and
//!   travel through the fields.
//! - Proxy: the header fields of a request or response. No field that a
//!   CGI gateway would take for one of the two, and no `Connection` option
//!   of a splitter that knows no quotes, is left by `remove`; other fields
//!   and options are left alone; the proxy's certificate is what the
//!   server reads; `vary` and `hide_vary` do what §2.4 says and nothing
//!   when repeated.

use whitetext_core::client_cert::{self, ClientCert, InvalidClientCert};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue};

use crate::input::{Input, put_field};

/// The `client_cert` fuzz target.
pub fn client_cert(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 3 {
        0 => fields(&mut input),
        1 => certificates(&mut input),
        _ => proxy(&mut input),
    }
}

/// Whether `bytes` is one SEQUENCE whose length, below 4 GiB, is written as
/// DER writes it.
fn is_sequence(bytes: &[u8]) -> bool {
    (2..=6).any(|header| {
        let Some(content) = bytes.len().checked_sub(header) else {
            return false;
        };
        let mut expected = vec![0x30];
        if content < 0x80 {
            expected.push(content as u8);
        } else {
            let length = content.to_be_bytes();
            let digits = length.iter().skip_while(|&&b| b == 0);
            expected.push(0x80 | digits.clone().count() as u8);
            expected.extend(digits);
        }
        expected.len() == header && bytes.starts_with(&expected)
    })
}

fn check(cert: &ClientCert) {
    assert!(is_sequence(cert.certificate()));
    assert!(cert.chain().iter().all(|c| is_sequence(c)));
    assert!(cert.certificate_value().is_sensitive());
    let mut headers = HeaderMap::new();
    client_cert::replace(&mut headers, Some(cert));
    assert_eq!(headers.len(), 1 + cert.chain().len());
    assert_eq!(ClientCert::from_headers(&headers), Ok(Some(cert.clone())));
}

fn fields(input: &mut Input<'_>) {
    let mut headers = HeaderMap::new();
    if input.bool()
        && let Ok(value) = HeaderValue::from_bytes(input.field())
    {
        headers.append(HeaderName::CLIENT_CERT, value);
    }
    for line in input.rest().split_inclusive(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        if let Ok(value) = HeaderValue::from_bytes(line) {
            headers.append(HeaderName::CLIENT_CERT_CHAIN, value);
        }
    }
    match ClientCert::from_headers(&headers) {
        Ok(Some(cert)) => check(&cert),
        Ok(None) => assert!(headers.is_empty()),
        Err(InvalidClientCert) => assert!(!headers.is_empty()),
    }
}

fn certificates(input: &mut Input<'_>) {
    let certificate = input.field();
    let chain: Vec<_> = (0..input.choose(4)).map(|_| input.field()).collect();
    let cert = ClientCert::new(certificate);
    assert_eq!(cert.is_ok(), is_sequence(certificate));
    let Ok(cert) = cert else {
        return;
    };
    check(&cert);
    let cert = cert.with_chain(chain.iter().copied());
    assert_eq!(cert.is_ok(), chain.iter().all(|c| is_sequence(c)));
    if let Ok(cert) = cert {
        assert_eq!(cert.certificate(), certificate);
        assert_eq!(cert.chain(), chain);
        check(&cert);
    }
}

/// Whether `name` becomes the variable of one of the fields in CGI (RFC
/// 3875 §4.1.18).
fn is_ours(name: &[u8]) -> bool {
    let name = name.to_ascii_uppercase();
    let name: Vec<u8> = name
        .iter()
        .map(|&b| if b == b'-' { b'_' } else { b })
        .collect();
    name == b"CLIENT_CERT" || name == b"CLIENT_CERT_CHAIN"
}

/// Whether a recipient of the `Connection` option `option` could find one
/// of the fields in it, whatever it takes for a separator.
fn names_ours(option: &[u8]) -> bool {
    let text: String = option.iter().map(|&b| char::from(b)).collect();
    let token = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
    text.split(|c| !token(c))
        .any(|token| is_ours(token.as_bytes()))
}

/// The options of `Connection`, split at every comma.
fn options(headers: &HeaderMap) -> Vec<Vec<u8>> {
    headers
        .get_all(HeaderName::CONNECTION)
        .flat_map(|value| value.as_bytes().split(|&b| b == b','))
        .map(|option| option.trim_ascii().to_vec())
        .filter(|option| !option.is_empty())
        .collect()
}

/// The fields but `Connection`.
fn others(headers: &HeaderMap) -> Vec<(HeaderName, HeaderValue)> {
    headers
        .iter()
        .filter(|(name, _)| **name != HeaderName::CONNECTION)
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

fn proxy(input: &mut Input<'_>) {
    let with_cert = input.bool();
    let mut sent = HeaderMap::new();
    for line in input.rest().split(|&b| b == b'\n') {
        let colon = line.iter().position(|&b| b == b':').unwrap_or(line.len());
        let (name, value) = line.split_at(colon);
        let value = value.strip_prefix(b":").unwrap_or_default();
        if let (Ok(name), Ok(value)) =
            (HeaderName::from_bytes(name), HeaderValue::from_bytes(value))
        {
            sent.append(name, value);
        }
    }

    let mut cleaned = sent.clone();
    let removed = client_cert::remove(&mut cleaned);
    let forged = |(name, _): &(HeaderName, HeaderValue)| is_ours(name.as_str().as_bytes());
    let nominated = options(&sent).iter().any(|option| names_ours(option));
    assert_eq!(removed, nominated || others(&sent).iter().any(forged));
    if !removed {
        assert_eq!(cleaned, sent);
    }
    let mut kept = others(&sent);
    kept.retain(|field| !forged(field));
    assert_eq!(others(&cleaned), kept);
    let mut kept = options(&sent);
    kept.retain(|option| !names_ours(option));
    assert_eq!(options(&cleaned), kept);
    let mut again = cleaned.clone();
    assert!(!client_cert::remove(&mut again));

    let cert = with_cert.then(|| ClientCert::new([0x30, 0]).unwrap());
    let mut forwarded = sent.clone();
    client_cert::replace(&mut forwarded, cert.as_ref());
    assert_eq!(ClientCert::from_headers(&forwarded), Ok(cert));

    // As the fields of a response.
    let mut varied = sent.clone();
    client_cert::vary(&mut varied);
    assert!(varied.len() <= sent.len() + 1);
    let once = varied.clone();
    client_cert::vary(&mut varied);
    assert_eq!(varied, once);
    client_cert::hide_vary(&mut varied);
    let vary = |headers: &HeaderMap| {
        let values = headers.get_all(HeaderName::VARY);
        values.map(|v| v.as_bytes().to_vec()).collect::<Vec<_>>()
    };
    assert!(vary(&varied).iter().any(|value| value.contains(&b'*')));
    let mut hidden = sent.clone();
    client_cert::hide_vary(&mut hidden);
    if hidden != sent {
        assert_eq!(vary(&hidden), [b"*"]);
    }
}

/// The example of RFC 9440 §A, cut to a few octets, and changes to it;
/// lengths in every form; header fields that forge or nominate the two.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for (cert, chain) in [
        (Some(&b":MAMCAQE=:"[..]), &b":MAA=:, :MAMCAQI=:\n:MAA=:"[..]),
        (Some(b":MAA=:;a=1"), b""),
        (Some(b":MAA=:, :MAA=:"), b":MAA=:"),
        (Some(b":MIEA:"), b"(:MAA=:)"),
        (None, b":MAA=:"),
    ] {
        let mut seed = vec![0, u8::from(cert.is_some())];
        if let Some(cert) = cert {
            put_field(&mut seed, cert);
        }
        seed.extend_from_slice(chain);
        seeds.push(seed);
    }
    let long = |header: &[u8], len: usize| [header, &vec![5; len]].concat();
    for certs in [
        vec![vec![0x30, 0], long(&[0x30, 0x7f], 0x7f)],
        vec![long(&[0x30, 0x81, 0x80], 0x80)],
        vec![long(&[0x30, 0x81, 0x7f], 0x7f)],
        vec![long(&[0x30, 0x82, 1, 0], 0x100), vec![0x30, 1]],
        vec![long(&[0x30, 0x82, 0, 0x80], 0x80)],
        vec![long(&[0x31, 1], 1)],
    ] {
        let mut seed = vec![1];
        put_field(&mut seed, &certs[0]);
        seed.push(certs.len() as u8 - 1);
        for cert in &certs[1..] {
            put_field(&mut seed, cert);
        }
        seeds.push(seed);
    }
    for text in [
        "client-cert::MAA=:\nclient_cert_chain:x\nclient-certs:y\na:b",
        "connection:close , Client-Cert,x\nconnection:client_cert-chain",
        "connection:\"x, client-cert, y\"\nconnection:\", client-cert",
        "connection:\x0cclient-cert\x0c,\"client-cert-chain\",\x0c",
        "connection:x;client-cert,close client_cert",
        "vary:accept, Client-Cert\nvary:client-cert-chain",
        "vary:*\ncache-control:no-store",
    ] {
        for with_cert in [0, 1] {
            seeds.push([&[2, with_cert], text.as_bytes()].concat());
        }
    }
    seeds
}
