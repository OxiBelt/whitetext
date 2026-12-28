use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;

use super::*;
use crate::encoding::BASE64;

/// The client certificate of RFC 9440 Appendix A, in base64.
const CERT: &str = concat!(
    "MIIBqDCCAU6gAwIBAgIBBzAKBggqhkjOPQQDAjA6MRswGQYDVQQKDBJMZXQncyBBdXRoZW50",
    "aWNhdGUxGzAZBgNVBAMMEkxBIEludGVybWVkaWF0ZSBDQTAeFw0yMDAxMTQyMjU1MzNaFw0y",
    "MTAxMjMyMjU1MzNaMA0xCzAJBgNVBAMMAkJDMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE",
    "8YnXXfaUgmnMtOXU/IncWalRhebrXmckC8vdgJ1p5Be5F/3YC8OthxM4+k1M6aEAEFcGzkJi",
    "Ny6J84y7uzo9M6NyMHAwCQYDVR0TBAIwADAfBgNVHSMEGDAWgBRm3WjLa38lbEYCuiCPct0Z",
    "aSED2DAOBgNVHQ8BAf8EBAMCBsAwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0RAQH/BBMw",
    "EYEPYmRjQGV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0gAMEUCIBHda/r1vaL6G3VliL4/Di6Y",
    "K0Q6bMjeSkC3dFCOOB8TAiEAx/kHSB4urmiZ0NX5r5XarmPk0wmuydBVoU4hBVZ1yhk=",
);

/// Its issuer.
const INTERMEDIATE: &str = concat!(
    "MIIB5jCCAYugAwIBAgIBFjAKBggqhkjOPQQDAjBWMQswCQYDVQQGEwJVUzEbMBkGA1UECgwS",
    "TGV0J3MgQXV0aGVudGljYXRlMSowKAYDVQQDDCFMZXQncyBBdXRoZW50aWNhdGUgUm9vdCBB",
    "dXRob3JpdHkwHhcNMjAwMTE0MjEzMjMwWhcNMzAwMTExMjEzMjMwWjA6MRswGQYDVQQKDBJM",
    "ZXQncyBBdXRoZW50aWNhdGUxGzAZBgNVBAMMEkxBIEludGVybWVkaWF0ZSBDQTBZMBMGByqG",
    "SM49AgEGCCqGSM49AwEHA0IABJf+aA54RC5pyLAR5yfXVYmNpgd+CGUTDp2KOGhc0gK91zxh",
    "HesEYkdXkpS2UN8Kati+yHtWCV3kkhCngGyv7RqjZjBkMB0GA1UdDgQWBBRm3WjLa38lbEYC",
    "uiCPct0ZaSED2DAfBgNVHSMEGDAWgBTEA2Q6eecKu9g9yb5glbkhhVINGDASBgNVHRMBAf8E",
    "CDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIBhjAKBggqhkjOPQQDAgNJADBGAiEA5pLvaFwRRkxo",
    "mIAtDIwg9D7gC1xzxBl4r28EzmSO1pcCIQCJUShpSXO9HDIQMUgH69fNDEMHXD3RRX5gP7ku",
    "u2KGMg==",
);

/// The root.
const ROOT: &str = concat!(
    "MIICBjCCAaygAwIBAgIJAKS0yiqKtlhoMAoGCCqGSM49BAMCMFYxCzAJBgNVBAYTAlVTMRsw",
    "GQYDVQQKDBJMZXQncyBBdXRoZW50aWNhdGUxKjAoBgNVBAMMIUxldCdzIEF1dGhlbnRpY2F0",
    "ZSBSb290IEF1dGhvcml0eTAeFw0yMDAxMTQyMTI1NDVaFw00MDAxMDkyMTI1NDVaMFYxCzAJ",
    "BgNVBAYTAlVTMRswGQYDVQQKDBJMZXQncyBBdXRoZW50aWNhdGUxKjAoBgNVBAMMIUxldCdz",
    "IEF1dGhlbnRpY2F0ZSBSb290IEF1dGhvcml0eTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA",
    "BFoaHU+Z5bPKmGzlYXtCf+E6HYj62fORaHDOrt+yyh3H/rTcs7ynFfGn+gyFsrSP3Ez88raj",
    "v+U2NfD0o0uZ4PmjYzBhMB0GA1UdDgQWBBTEA2Q6eecKu9g9yb5glbkhhVINGDAfBgNVHSME",
    "GDAWgBTEA2Q6eecKu9g9yb5glbkhhVINGDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQE",
    "AwIBhjAKBggqhkjOPQQDAgNIADBFAiEAmAeg1ycKHriqHnaD4M/UDBpQRpkmdcRFYGMg1Qyr",
    "kx4CIB4ivz3wQcQkGhcsUZ1SOImd/lq1Q0FLf09rGfLQPWDc",
);

fn der(base64: &str) -> Vec<u8> {
    BASE64.decode(base64.as_bytes()).unwrap()
}

fn headers(lines: &[(&'static str, &str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in lines {
        let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
        headers.append(HeaderName::from_static(name), value);
    }
    headers
}

fn read(lines: &[(&'static str, &str)]) -> Result<Option<ClientCert>, InvalidClientCert> {
    ClientCert::from_headers(&headers(lines))
}

/// Appendix A, Figures 2 and 3.
#[test]
fn rfc_example() {
    let cert = ClientCert::new(der(CERT))
        .unwrap()
        .with_chain([der(INTERMEDIATE), der(ROOT)])
        .unwrap();
    let field = format!(":{CERT}:");
    let chain = format!(":{INTERMEDIATE}:, :{ROOT}:");
    let lines = [("client-cert", &*field), ("client-cert-chain", &*chain)];
    assert_eq!(read(&lines), Ok(Some(cert.clone())));

    let mut written = HeaderMap::new();
    replace(&mut written, Some(&cert));
    assert_eq!(written.get("client-cert").unwrap(), &*field);
    let written_chain: Vec<_> = written.get_all("client-cert-chain").collect();
    assert_eq!(
        written_chain,
        [&*format!(":{INTERMEDIATE}:"), &*format!(":{ROOT}:")]
    );
    assert_eq!(ClientCert::from_headers(&written), Ok(Some(cert)));
}

#[test]
fn absent_and_malformed_fields() {
    assert_eq!(read(&[]), Ok(None));
    let cert = |chain: &[&[u8]]| {
        let cert = ClientCert::new([0x30, 0x00]).unwrap();
        Ok(Some(cert.with_chain(chain.iter().copied()).unwrap()))
    };
    assert_eq!(read(&[("client-cert", ":MAA=:")]), cert(&[]));
    // An empty chain, and parameters.
    let lines = [("client-cert", ":MAA=:;a=1"), ("client-cert-chain", "")];
    assert_eq!(read(&lines), cert(&[]));
    let lines = [
        ("client-cert", ":MAA=:"),
        ("client-cert-chain", ":MAA=:, :MAEA:"),
        ("client-cert-chain", ":MAA=:"),
    ];
    let chain: [&[u8]; 3] = [&[0x30, 0], &[0x30, 1, 0], &[0x30, 0]];
    assert_eq!(read(&lines), cert(&chain));

    for value in [
        "",
        "MAA=",
        "::",
        ":MAA=",
        "\"MAA=\"",
        "?1",
        ":MAA=:, :MAA=:",
        // An INTEGER; more than the SEQUENCE; less.
        ":AgEA:",
        ":MAAA:",
        ":MAE=:",
    ] {
        assert_eq!(
            read(&[("client-cert", value)]),
            Err(InvalidClientCert),
            "{value}"
        );
        if !value.is_empty() && !value.contains(',') {
            let lines = [("client-cert", ":MAA=:"), ("client-cert-chain", value)];
            assert_eq!(read(&lines), Err(InvalidClientCert), "{value}");
        }
    }
    // Twice, a list of lists, and a chain alone.
    let twice = [("client-cert", ":MAA=:"), ("client-cert", ":MAA=:")];
    assert_eq!(read(&twice), Err(InvalidClientCert));
    let inner = [("client-cert", ":MAA=:"), ("client-cert-chain", "(:MAA=:)")];
    assert_eq!(read(&inner), Err(InvalidClientCert));
    let alone = [("client-cert-chain", ":MAA=:")];
    assert_eq!(read(&alone), Err(InvalidClientCert));
}

#[test]
fn der_lengths() {
    let sequence = |header: &[u8], length: usize| {
        let mut der = header.to_vec();
        der.resize(header.len() + length, 0);
        is_der_sequence(&der)
    };
    assert!(sequence(&[0x30, 0x7f], 0x7f));
    assert!(sequence(&[0x30, 0x81, 0x80], 0x80));
    assert!(sequence(&[0x30, 0x81, 0xff], 0xff));
    assert!(sequence(&[0x30, 0x82, 0x01, 0x00], 0x100));
    assert!(sequence(&[0x30, 0x83, 0x01, 0x00, 0x00], 0x1_0000));
    // Not the shortest form.
    assert!(!sequence(&[0x30, 0x81, 0x7f], 0x7f));
    assert!(!sequence(&[0x30, 0x81, 0x00], 0));
    assert!(!sequence(&[0x30, 0x82, 0x00, 0xff], 0xff));
    assert!(!sequence(&[0x30, 0x84, 0x00, 0x01, 0x00, 0x00], 0x1_0000));
    // Indefinite, too long, truncated.
    assert!(!sequence(&[0x30, 0x80], 2));
    assert!(!sequence(&[0x30, 0x85, 0, 0, 0, 0, 0], 0));
    assert!(!sequence(&[0x30, 0x82, 0x01], 0));
    assert!(!sequence(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff], 4));
    assert!(!is_der_sequence(&[0x30]));
    assert!(!is_der_sequence(&[]));
    assert!(
        ClientCert::new([0x30, 0])
            .unwrap()
            .with_chain([[0x31, 0]])
            .is_err()
    );
}

#[test]
fn forged_fields_are_removed() {
    let lines = [
        ("client-cert", ":MAA=:"),
        ("client-cert", "x"),
        ("host", "a"),
        ("client-cert-chain", "y"),
        ("client_cert", "z"),
        ("client-cert_chain", "z"),
        ("client-certs", "kept"),
    ];
    let names = |headers: &HeaderMap| -> Vec<String> {
        headers.iter().map(|(name, _)| name.to_string()).collect()
    };
    let mut map = headers(&lines);
    assert!(remove(&mut map));
    assert_eq!(names(&map), ["host", "client-certs"]);
    assert!(!remove(&mut map));

    let mut map = headers(&lines);
    let cert = ClientCert::new([0x30, 1, 7]).unwrap();
    replace(&mut map, Some(&cert));
    assert_eq!(names(&map), ["host", "client-certs", "client-cert"]);
    assert_eq!(ClientCert::from_headers(&map), Ok(Some(cert)));
    replace(&mut map, None);
    assert_eq!(names(&map), ["host", "client-certs"]);
}

/// A client cannot have the next hop drop the proxy's fields.
#[test]
fn nominated_fields_stay() {
    let cert = ClientCert::new(der("MAA=")).unwrap();
    for (lines, kept) in [
        (&["client-cert"][..], None),
        (
            &["close , Client-Cert,client_cert-chain", ","],
            Some("close"),
        ),
        (&["x", "client-cert, close"], Some("x, close")),
        (&["\"x, client-cert, y\""], Some("\"x, y\"")),
        (&["\", client-cert"], Some("\"")),
        (&["a=\"b,client-cert,\""], Some("a=\"b, \"")),
        (&["\x0c client-cert\x0c, \x0c"], Some("\x0c")),
        (&["\"client-cert\", x"], Some("x")),
        (&["x;client-cert"], None),
        (&["y, x client-cert"], Some("y")),
    ] {
        let mut fields: Vec<_> = lines.iter().map(|line| ("connection", *line)).collect();
        fields.push(("a", "b"));
        let mut headers = headers(&fields);
        replace(&mut headers, Some(&cert));
        assert!(headers.contains("client-cert"));
        let value = headers.get("connection").map(HeaderValue::as_bytes);
        assert_eq!(value, kept.map(str::as_bytes));
    }
    // What does not name a field is not touched.
    let mut other = headers(&[("connection", "close,client-certs"), ("connection", "")]);
    assert!(!remove(&mut other));
    assert_eq!(other.len(), 2);
    assert!(remove(&mut headers(&[("connection", "client-cert-chain")])));
}

#[test]
fn values_and_debug() {
    let cert = ClientCert::new([0x30, 0]).unwrap();
    let cert = cert.with_chain([vec![0x30, 1, 0]]).unwrap();
    assert!(cert.certificate_value().is_sensitive());
    assert!(cert.chain_values().all(|value| !value.is_sensitive()));
    assert_eq!(
        format!("{cert:?}"),
        "ClientCert { certificate_len: 2, chain_len: 1 }"
    );
}

#[test]
fn vary_fields() {
    let all = |headers: &HeaderMap| -> Vec<String> {
        let values = headers.get_all("vary");
        values.map(|v| v.to_str().unwrap().into()).collect()
    };
    for (given, varied, hidden) in [
        (&[][..], &["client-cert"][..], &["*"][..]),
        (&["accept"], &["accept", "client-cert"], &["*"]),
        (&["Accept, Client-Cert"], &["Accept, Client-Cert"], &["*"]),
        (&["*"], &["*"], &["*"]),
        (
            &["client-cert-chain"],
            &["client-cert-chain", "client-cert"],
            &["*"],
        ),
    ] {
        let lines: Vec<_> = given.iter().map(|v| ("vary", *v)).collect();
        let mut map = headers(&lines);
        vary(&mut map);
        assert_eq!(all(&map), varied);
        hide_vary(&mut map);
        assert_eq!(all(&map), hidden);
    }
    // Other fields stay as they are.
    let mut map = headers(&[("vary", "accept"), ("vary", "client-certs")]);
    hide_vary(&mut map);
    assert_eq!(all(&map), ["accept", "client-certs"]);
}
