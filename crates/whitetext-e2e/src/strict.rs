//! The transport security scenarios: HTTP Strict Transport Security
//! (RFC 6797) and credentials in cleartext (RFC 10095).
//!
//! `strict-server <protocol> <cleartext port> <TLS port>` serves one
//! [`ProtectCredentials`] around one [`StrictTransport`] on both ports:
//!
//! - `GET /api`: [`BODY`] for the `Bearer` token of [`Tokens::valid`],
//!   which is `valid-` and any text; 401 for another token, and once a
//!   token was exposed in cleartext;
//! - anything else: [`BODY`].
//!
//! `strict-client <protocol> <cleartext base> <TLS base> <file>` checks both
//! from the whitetext client, keeping its Known HSTS Hosts in `file`, and
//! `hsts-client <protocol> <cleartext base> <TLS base>` checks what the
//! client learns from the `Strict-Transport-Security` field that a suite's
//! server sends on `/hsts`. They print `PASS <check>` or `FAIL <check>:
//! <why>` for each.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use whitetext::client::{Client, Hsts};
use whitetext::credential_protection::{Credential, Detector};
use whitetext::hsts::Policy;
use whitetext::server::{ProtectCredentials, Service, StrictTransport};
use whitetext::tls::TlsInfo;
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri, clock,
};

use crate::{BODY, transport};

/// How long a client may take for all its checks.
const TIMEOUT: Duration = Duration::from_secs(60);
/// How long the policy of the server lasts, in seconds.
const MAX_AGE: u64 = 3600;

type Failure = String;

/// The tokens that were exposed.
#[derive(Clone, Default)]
struct Tokens {
    revoked: Arc<Mutex<HashSet<Vec<u8>>>>,
}

impl Tokens {
    fn revoke(&self, token: &[u8]) {
        let mut revoked = self.revoked.lock().unwrap_or_else(PoisonError::into_inner);
        revoked.insert(token.to_vec());
    }

    /// Whether `field`, an `Authorization` value, has a token that is good.
    fn valid(&self, field: &[u8]) -> bool {
        let revoked = self.revoked.lock().unwrap_or_else(PoisonError::into_inner);
        field
            .strip_prefix(b"Bearer ")
            .is_some_and(|token| token.starts_with(b"valid-") && !revoked.contains(token))
    }
}

fn service(tokens: Tokens, https_port: u16) -> impl Service + Clone {
    let checked = tokens.clone();
    let route = move |request: Request<Body>| {
        let path = request.head.path.as_ref().map_or("", |path| path.path());
        eprintln!("{} {path} {}", request.method(), request.head.version);
        let authorization = request.headers().get(HeaderName::AUTHORIZATION);
        let good = authorization.is_some_and(|value| checked.valid(value.as_bytes()));
        let response = if path != "/api" || good {
            Response::new(ResponseHead::new(StatusCode::OK), Body::from(BODY))
        } else {
            let mut head = ResponseHead::new(StatusCode::UNAUTHORIZED);
            let challenge = HeaderValue::from_static("Bearer realm=\"whitetext-e2e\"");
            head.headers.insert(HeaderName::WWW_AUTHENTICATE, challenge);
            Response::new(head, Body::empty())
        };
        async move { response }
    };
    let policy = Policy::new(MAX_AGE).with_subdomains(true);
    let strict = StrictTransport::new(route, policy).https_port(https_port);
    ProtectCredentials::new(strict)
        .detector(Detector::new().with_field(HeaderName::from_static("x-api-key")))
        // The scenarios of a run come from one harness, not from attackers.
        .max_exposed(1000, Duration::from_secs(60))
        .on_exposed(move |credential: Credential<'static>| {
            tokens.revoke(credential.data());
            async {}
        })
}

pub(crate) async fn server(protocol: &str, port: u16, https_port: u16) -> Result<(), Failure> {
    let bind = async |builder: whitetext::server::Builder, port: u16| {
        let server = builder.bind(("0.0.0.0", port)).await;
        server.map_err(|error| format!("cannot listen on port {port}: {error}"))
    };
    let secure = bind(transport::server(protocol)?, https_port).await?;
    // The same HTTP versions in cleartext.
    let cleartext = match protocol {
        "h2" => "h2c",
        "http/1.1-tls" => "http/1.1",
        _ => return Err(format!("{protocol} does not run over TLS")),
    };
    let cleartext = bind(transport::server(cleartext)?, port).await?;
    eprintln!("strict server on ports {port} and {https_port}");
    let service = service(Tokens::default(), https_port);
    let (cleartext, secure) = tokio::join!(cleartext.serve(service.clone()), secure.serve(service));
    cleartext
        .and(secure)
        .map_err(|error| format!("server failed: {error}"))
}

fn get(base: &str, path: &str, token: Option<&str>) -> Result<Request<Body>, Failure> {
    let url = format!("{base}{path}");
    let uri = Uri::from_bytes(url.as_bytes()).map_err(|_| format!("invalid URL {url}"))?;
    let mut head = RequestHead::from_uri(Method::GET, uri);
    if let Some(token) = token {
        let value = HeaderValue::from_bytes(format!("Bearer {token}").as_bytes())
            .map_err(|_| format!("invalid token {token}"))?;
        head.headers.insert(HeaderName::AUTHORIZATION, value);
    }
    Ok(Request::new(head, Body::empty()))
}

/// Sends `request` and checks the status, and whether it went over TLS in
/// the HTTP version of `protocol`.
async fn send(
    client: &Client,
    protocol: &str,
    request: Request<Body>,
    status: StatusCode,
    tls: bool,
) -> Result<String, Failure> {
    let response = client.request(request).await;
    let response = response.map_err(|error| format!("request failed: {error}"))?;
    let over_tls = TlsInfo::for_response(&response).is_some();
    let (got, version) = (response.status(), response.head.version);
    let body = response.body.collect_limited(1 << 16).await;
    let body = body.map_err(|error| format!("cannot read the body: {error}"))?;
    let version = version.as_str().trim_start_matches("HTTP/");
    if got != status || over_tls != tls {
        return Err(format!(
            "{got} (TLS: {over_tls}), expected {status} (TLS: {tls})"
        ));
    }
    if tls && version != transport::version(protocol) {
        return Err(format!("HTTP/{version} over TLS"));
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

fn knows(hsts: &Hsts, base: &str) -> bool {
    let host = base.split("://").nth(1).unwrap_or(base);
    let host = host.split(':').next().unwrap_or(host);
    hsts.lock().applies_to(host, clock::now())
}

/// A redirect to `https` teaches the client the policy; from then on, and
/// in the next run too, it does not ask in cleartext.
async fn strict(protocol: &str, cleartext: &str, file: &str) -> Result<(), Failure> {
    let hsts = Hsts::new();
    let builder = transport::client(protocol)?.hsts(hsts.clone());
    let client = builder.follow_redirects(1).build();
    let ok = StatusCode::OK;
    send(&client, protocol, get(cleartext, "/", None)?, ok, true).await?;
    if !knows(&hsts, cleartext) {
        return Err("no policy learned".into());
    }
    let saved = hsts.save(file).await;
    saved.map_err(|error| format!("cannot save the hosts: {error}"))?;

    // Without following redirects, an answer over TLS shows the upgrade.
    let loaded = Hsts::load(file).await;
    let loaded = loaded.map_err(|error| format!("cannot load the hosts: {error}"))?;
    let client = transport::client(protocol)?.hsts(loaded).build();
    let body = send(&client, protocol, get(cleartext, "/", None)?, ok, true).await?;
    if body != BODY {
        return Err(format!("body {body:?}"));
    }
    // A token in an `http` URI's request is safe with a known host.
    let request = get(cleartext, "/api", Some("valid-upgraded"))?;
    send(&client, protocol, request, ok, true).await.map(|_| ())
}

/// The client keeps credentials to itself; told to send them, it has them
/// refused and revoked.
async fn credentials(protocol: &str, cleartext: &str, tls: &str) -> Result<(), Failure> {
    let client = transport::client(protocol)?.build();
    let token = Some("valid-exposed");
    let refused = client.request(get(cleartext, "/api", token)?).await;
    match refused.map_err(whitetext::Error::into_kind) {
        Err(ErrorKind::InsecureCredentials) => {}
        other => return Err(format!("sent a token in cleartext: {other:?}")),
    }
    let (ok, unauthorized) = (StatusCode::OK, StatusCode::UNAUTHORIZED);
    send(&client, protocol, get(tls, "/api", token)?, ok, true).await?;

    let builder = transport::client(protocol)?.allow_insecure_credentials(true);
    let careless = builder.build();
    let forbidden = StatusCode::FORBIDDEN;
    let mut answers = Vec::new();
    for token in [token, Some("unknown")] {
        let request = get(cleartext, "/api", token)?;
        answers.push(send(&careless, protocol, request, forbidden, false).await?);
    }
    if answers[0] != answers[1] {
        return Err(format!("different answers: {answers:?}"));
    }
    // The server revokes the token on its own time.
    for _ in 0..50 {
        let request = get(tls, "/api", token)?;
        if send(&client, protocol, request, unauthorized, true)
            .await
            .is_ok()
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err("the exposed token was not revoked".into())
}

/// The field counts over TLS only, and then covers every port of the host.
async fn learned(protocol: &str, cleartext: &str, tls: &str) -> Result<(), Failure> {
    let hsts = Hsts::new();
    let builder = transport::client(protocol)?.hsts(hsts.clone());
    let client = builder.build();
    let ok = StatusCode::OK;
    send(&client, protocol, get(cleartext, "/hsts", None)?, ok, false).await?;
    if knows(&hsts, cleartext) {
        return Err("a cleartext response set a policy".into());
    }
    send(&client, protocol, get(tls, "/hsts", None)?, ok, true).await?;
    if !knows(&hsts, tls) {
        return Err("no policy learned".into());
    }
    let upgraded = tls.replacen("https://", "http://", 1);
    let request = get(&upgraded, "/hsts", None)?;
    send(&client, protocol, request, ok, true).await.map(|_| ())
}

/// Prints a line per check and names those that failed.
pub(crate) fn print(results: Vec<(&str, Result<(), Failure>)>) -> Result<(), Failure> {
    let mut failed = Vec::new();
    for (name, result) in results {
        match result {
            Ok(()) => println!("PASS {name}"),
            Err(failure) => {
                println!("FAIL {name}: {failure}");
                failed.push(name);
            }
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("checks failed: {}", failed.join(", ")))
    }
}

pub(crate) async fn client(
    protocol: &str,
    cleartext: &str,
    tls: &str,
    file: &str,
) -> Result<(), Failure> {
    let checks = async {
        print(vec![
            ("hsts", strict(protocol, cleartext, file).await),
            ("credentials", credentials(protocol, cleartext, tls).await),
        ])
    };
    let done = tokio::time::timeout(TIMEOUT, checks).await;
    done.unwrap_or_else(|_| Err(format!("not done within {TIMEOUT:?}")))
}

pub(crate) async fn hsts_client(protocol: &str, cleartext: &str, tls: &str) -> Result<(), Failure> {
    let checks = async { print(vec![("hsts", learned(protocol, cleartext, tls).await)]) };
    let done = tokio::time::timeout(TIMEOUT, checks).await;
    done.unwrap_or_else(|_| Err(format!("not done within {TIMEOUT:?}")))
}
