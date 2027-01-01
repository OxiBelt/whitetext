//! The quota scenarios (draft-ietf-httpapi-ratelimit-headers-12).
//!
//! `quota-server <protocol> <port>` answers `GET` with [`BODY`] behind
//! [`RateLimit`]:
//!
//! - `/user`: two requests an hour for each `X-User` (policy `user`);
//! - `/burst`: three requests in two seconds (policy `burst`);
//! - `/hidden`: one request an hour, which only the refusals tell;
//! - anything else has no quota.
//!
//! `quota-client <protocol> <base>` checks them from the whitetext client,
//! and `quota-suite-client <protocol> <base>` how it takes the fields of
//! the suite's server, which has nothing left for two seconds on `/quota`
//! and answers `/busy` with 503 and `Retry-After: 2`. They print `PASS
//! <check>` or `FAIL <check>: <why>` for each check.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use whitetext::client::{Client, RateLimits};
use whitetext::problem_details::ProblemDetails;
use whitetext::ratelimit::{Problem, QuotaPolicy, ServiceLimit, USER_ID};
use whitetext::server::{QuotaRule, RateLimit, Service};
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

use crate::strict::print;
use crate::{BODY, check_proxy_protocol, parse_port, report, runtime, transport};

/// How long a client may take for all its checks.
const TIMEOUT: Duration = Duration::from_secs(60);
/// The field that names the user, which this server takes on trust.
const USER: HeaderName = HeaderName::from_static("x-user");

/// The commands of these scenarios, each with a protocol and an argument.
pub(crate) const COMMANDS: &[&str] = &["quota-client", "quota-server", "quota-suite-client"];

type Failure = String;

/// Runs the command `name`, one of [`COMMANDS`], with a base URL or, for the
/// server, a port.
pub(crate) fn command(name: &str, protocol: &str, argument: &str) -> ExitCode {
    if let Err(code) = check_proxy_protocol(protocol) {
        return code;
    }
    match name {
        "quota-client" => runtime(report(client(protocol, argument))),
        "quota-suite-client" => runtime(report(suite_client(protocol, argument))),
        _ => match parse_port(argument) {
            Ok(port) => runtime(report(server(protocol, port))),
            Err(code) => code,
        },
    }
}

/// The rule of `path`: `quota` requests in `window` seconds.
fn rule(name: &str, path: &'static str, quota: u64, window: u64) -> Result<QuotaRule, Failure> {
    let policy = QuotaPolicy::new(name, quota).map_err(|error| error.to_string())?;
    let rule = QuotaRule::new(policy.with_window(window)).map_err(|error| error.to_string())?;
    Ok(rule.when(move |request| request.head.path.as_ref().is_some_and(|p| p.path() == path)))
}

fn service() -> Result<impl Service, Failure> {
    let route = |_: Request<Body>| async {
        let mut head = ResponseHead::new(StatusCode::OK);
        let text = HeaderValue::from_static("text/plain");
        head.headers.insert(HeaderName::CONTENT_TYPE, text);
        Response::new(head, Body::full(BODY))
    };
    let user = rule("user", "/user", 2, 3600)?.per(USER_ID, |request| {
        let user = request.headers().get(USER)?;
        Some(String::from_utf8_lossy(user.as_bytes()).into_owned())
    });
    let user = user.map_err(|error| error.to_string())?;
    let hidden = RateLimit::new(route, [rule("hidden", "/hidden", 1, 3600)?]);
    let hidden = hidden.map_err(|error| error.to_string())?.hide_quotas();
    RateLimit::new(hidden, [user, rule("burst", "/burst", 3, 2)?]).map_err(|e| e.to_string())
}

async fn server(protocol: &str, port: u16) -> Result<(), Failure> {
    let server = transport::server(protocol)?
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("quota server on port {port}");
    let done = server.serve(service()?).await;
    done.map_err(|error| format!("server failed: {error}"))
}

fn get(base: &str, path: &str, user: Option<&'static str>) -> Result<Request<Body>, Failure> {
    let url = format!("{base}{path}");
    let uri = Uri::from_bytes(url.as_bytes()).map_err(|_| format!("invalid URL {url}"))?;
    let mut head = RequestHead::from_uri(Method::GET, uri);
    if let Some(user) = user {
        head.headers.insert(USER, HeaderValue::from_static(user));
    }
    Ok(Request::new(head, Body::empty()))
}

async fn send(
    client: &Client,
    request: Request<Body>,
    expected: StatusCode,
) -> Result<(ResponseHead, Vec<u8>), Failure> {
    let response = client.request(request).await;
    let response = response.map_err(|error| format!("request failed: {error}"))?;
    let (head, body) = response.into_parts();
    let body = body.collect_limited(1 << 16).await;
    let body = body.map_err(|error| format!("cannot read the body: {error}"))?;
    if head.status != expected {
        return Err(format!("{}, expected {expected}", head.status));
    }
    Ok((head, body.to_vec()))
}

/// Without `rate_limits`, the third request of a user is refused, with the
/// problem and when to come back.
async fn refused(protocol: &str, base: &str) -> Result<(), Failure> {
    let client = transport::client(protocol)?.build();
    for left in [1, 0] {
        let request = get(base, "/user", Some("careless"))?;
        let (head, _) = send(&client, request, StatusCode::OK).await?;
        let limits = ServiceLimit::from_headers(&head.headers);
        let policies = QuotaPolicy::from_headers(&head.headers);
        let ([limit], [policy]) = (limits.as_slice(), policies.as_slice()) else {
            return Err(format!("limits {limits:?}"));
        };
        if *limit.policy() != "user"
            || limit.available() != left
            || limit.partition_key() != Some(b"careless")
            || (policy.quota(), policy.window()) != (2, Some(3600))
        {
            return Err(format!("{limit:?} of {policy:?}, expected {left} left"));
        }
    }
    let request = get(base, "/user", Some("careless"))?;
    let (head, body) = send(&client, request, StatusCode::TOO_MANY_REQUESTS).await?;
    if !head.headers.contains(HeaderName::RETRY_AFTER) {
        return Err("429 without Retry-After".into());
    }
    let problem = ProblemDetails::parse(&body).map_err(|error| error.to_string())?;
    let violated = Problem::violated_policies(&problem);
    if Problem::of(&problem) != Some(Problem::QuotaExceeded) || violated != ["user"] {
        return Err(format!("{problem:?}"));
    }
    Ok(())
}

/// With `rate_limits`, requests wait instead, also those that are sent at
/// the same time.
async fn paced(protocol: &str, base: &str) -> Result<(), Failure> {
    let client = transport::client(protocol)?.rate_limits(RateLimits::new());
    let client = client.build();
    let burst = || async {
        let request = get(base, "/burst", None)?;
        send(&client, request, StatusCode::OK).await
    };
    let start = Instant::now();
    burst().await?;
    for _ in 0..3 {
        let (first, second) = tokio::join!(burst(), burst());
        first.and(second)?;
    }
    // Four more than the quota, each two thirds of a second.
    let elapsed = start.elapsed();
    if elapsed < Duration::from_secs(2) {
        return Err(format!("seven requests in {elapsed:?}"));
    }
    Ok(())
}

/// A wait longer than `max_wait` is an error, and nothing is sent.
async fn too_long(
    client: &Client,
    request: Request<Body>,
    waits: std::ops::RangeInclusive<u64>,
) -> Result<(), Failure> {
    match client.request(request).await {
        Ok(response) => Err(format!("{}, expected an error", response.status())),
        Err(error) => match error.kind() {
            ErrorKind::RateLimited(wait) if waits.contains(&wait.as_secs()) => Ok(()),
            _ => Err(format!("{error}, expected a wait of {waits:?} s")),
        },
    }
}

/// The client refuses a request that would have to wait for long.
async fn exhausted(protocol: &str, base: &str) -> Result<(), Failure> {
    let limits = RateLimits::new().max_wait(Duration::from_secs(1));
    let client = transport::client(protocol)?.rate_limits(limits).build();
    let request = || get(base, "/user", Some("careful"));
    for _ in 0..2 {
        send(&client, request()?, StatusCode::OK).await?;
    }
    // No limit is heeded for longer than ten minutes.
    too_long(&client, request()?, 590..=600).await
}

/// The client waits for as long as another server says: with nothing left
/// in `RateLimit` and with `Retry-After`.
async fn waits(
    protocol: &str,
    base: &str,
    path: &str,
    expected: StatusCode,
) -> Result<(), Failure> {
    let limits = RateLimits::new();
    let patient = transport::client(protocol)?.rate_limits(limits.clone());
    let patient = patient.build();
    let start = Instant::now();
    for _ in 0..2 {
        send(&patient, get(base, path, None)?, expected).await?;
    }
    let elapsed = start.elapsed();
    if elapsed < Duration::from_millis(1900) {
        return Err(format!("two requests in {elapsed:?}"));
    }
    // The limits are those of the origin, and shared with the other client.
    let hasty = limits.max_wait(Duration::from_millis(100));
    let hasty = transport::client(protocol)?.rate_limits(hasty).build();
    too_long(&hasty, get(base, "/", None)?, 0..=2).await
}

async fn client(protocol: &str, base: &str) -> Result<(), Failure> {
    let checks = async {
        print(vec![
            ("refused", refused(protocol, base).await),
            ("paced", paced(protocol, base).await),
            ("exhausted", exhausted(protocol, base).await),
        ])
    };
    let done = tokio::time::timeout(TIMEOUT, checks).await;
    done.unwrap_or_else(|_| Err(format!("not done within {TIMEOUT:?}")))
}

async fn suite_client(protocol: &str, base: &str) -> Result<(), Failure> {
    let busy = StatusCode::SERVICE_UNAVAILABLE;
    let checks = async {
        print(vec![
            (
                "RateLimit",
                waits(protocol, base, "/quota", StatusCode::OK).await,
            ),
            ("Retry-After", waits(protocol, base, "/busy", busy).await),
        ])
    };
    let done = tokio::time::timeout(TIMEOUT, checks).await;
    done.unwrap_or_else(|_| Err(format!("not done within {TIMEOUT:?}")))
}
