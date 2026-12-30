//! Delta encoding scenarios (RFC 3229): `vcdiff` (RFC 3284), `gdiff` and
//! `diffe`.
//!
//! - `delta-server <protocol> <port>` serves [`KINDS`] through
//!   `server::DeltaEncode`;
//! - `delta-client <protocol> <base>` gets every version of both with a
//!   cache that asks for deltas in one coding (`MemoryCache::deltas`), from
//!   that server or the Python one (`tests/e2e/peer/delta_peer.py`). It
//!   checks the content and, by `Cache-Status`, how it came, prints a `PASS`
//!   or `FAIL` line per check, and fails when any check failed.
//!
//! Both servers have the same versions, made by [`content`] here and by the
//! same steps in the script, and answer with the version after the one that
//! the client names in `If-None-Match`, so they need no state for it.

use std::time::Duration;

use whitetext::client::{Client, MemoryCache};
use whitetext::delta::DeltaCoding;
use whitetext::server::DeltaEncode;
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

use crate::{MAX_BODY, transport};

/// The resources: lines of text, and bytes that `diffe` cannot express.
const KINDS: [&str; 2] = ["text", "data"];
/// Their versions are 1 to this, with the entity tags `"v1"` and so on.
const VERSIONS: usize = 3;

/// How long the client waits for all checks.
const TIMEOUT: Duration = Duration::from_secs(60);
/// How long the client waits for the cache to store a response, which is
/// the work of another task.
const STORE: Duration = Duration::from_millis(100);

/// A version of a resource.
fn content(kind: &str, version: usize) -> Vec<u8> {
    if kind == "data" {
        data(version)
    } else {
        text(version).into_bytes()
    }
}

/// Lines, of which some are changed, deleted and inserted. Version 3 has
/// one with only a dot, which ends the text of a command of `ed`, and many
/// new ones, so that compressing the delta helps.
fn text(version: usize) -> String {
    let mut text = String::new();
    for line in 0..300 {
        match line {
            20..25 if version >= 2 => {}
            100 => text += &format!("version {version}\n"),
            250 if version == 3 => {
                text += ".\n";
                for new in 0..50 {
                    text += &format!("new line {new} of version {version}\n");
                }
            }
            _ => text += &format!("line {line} of the text\n"),
        }
    }
    text
}

/// 16 KiB that do not compress. Version 2 has 300 zeros inserted, and
/// version 3 has its halves swapped as well.
fn data(version: usize) -> Vec<u8> {
    let mut state: u32 = 3229;
    let mut data: Vec<u8> = (0..16384)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12345) & 0x7FFF_FFFF;
            (state >> 16) as u8
        })
        .collect();
    if version >= 2 {
        data.splice(5000..5000, [0; 300]);
    }
    if version == 3 {
        data.rotate_left(8192);
    }
    data
}

/// Runs the client checks against `base` (scheme and authority).
pub(crate) async fn client(protocol: &str, base: &str) -> Result<(), String> {
    let checks = async {
        let mut failed = Vec::new();
        for coding in DeltaCoding::ALL {
            for kind in KINDS {
                let name = format!("{} {kind}", coding.name());
                match versions(protocol, base, *coding, kind).await {
                    Ok(()) => println!("PASS {name}"),
                    Err(failure) => {
                        println!("FAIL {name}: {failure}");
                        failed.push(name);
                    }
                }
            }
        }
        if failed.is_empty() {
            Ok(())
        } else {
            Err(format!("checks failed: {}", failed.join(", ")))
        }
    };
    tokio::time::timeout(TIMEOUT, checks)
        .await
        .map_err(|_| format!("no result within {TIMEOUT:?}"))?
}

/// Gets all versions of a resource in turn, and then the last one again.
async fn versions(
    protocol: &str,
    base: &str,
    coding: DeltaCoding,
    kind: &str,
) -> Result<(), String> {
    let cache = MemoryCache::new(MAX_BODY)
        .deltas(&[coding])
        .cache_status("e2e")
        .map_err(|error| error.to_string())?;
    let client = transport::client(protocol)?.cache(cache).build();
    // `ed` has no way to say that the last line has no end.
    let is_delta = coding != DeltaCoding::Diffe || kind == "text";
    for request in 1..=VERSIONS + 1 {
        let version = request.min(VERSIONS);
        let expected = match request {
            // The cache names no status of a new 200.
            1 => None,
            _ if request > VERSIONS => Some("304"),
            _ if is_delta => Some("226"),
            _ => None,
        };
        get(&client, base, kind, version, expected)
            .await
            .map_err(|failure| format!("request {request}: {failure}"))?;
        tokio::time::sleep(STORE).await;
    }
    Ok(())
}

/// Checks a version, and `expected`, the `fwd-status` of its `Cache-Status`.
async fn get(
    client: &Client,
    base: &str,
    kind: &str,
    version: usize,
    expected: Option<&str>,
) -> Result<(), String> {
    let uri = Uri::from_bytes(format!("{base}/delta/{kind}").as_bytes());
    let uri = uri.map_err(|error| format!("invalid URI: {error}"))?;
    let head = RequestHead::from_uri(Method::GET, uri);
    let response = client.request(Request::new(head, Body::empty())).await;
    let response = response.map_err(|error| format!("request failed: {error}"))?;
    let (head, body) = response.into_parts();
    let body = body.collect_limited(MAX_BODY).await;
    let body = body.map_err(|error| format!("body: {error}"))?;
    let field = |name: &'static str| {
        let value = head.headers.get(HeaderName::from_static(name));
        let value = value.and_then(|value| value.to_str().ok());
        value.unwrap_or_default().to_owned()
    };
    let (tag, status) = (field("etag"), field("cache-status"));
    let forwarded = status
        .split(';')
        .find_map(|param| param.trim().strip_prefix("fwd-status="));
    if head.status != StatusCode::OK
        || tag != format!("\"v{version}\"")
        || forwarded != expected
        || !field("im").is_empty()
        || !field("delta-base").is_empty()
    {
        return Err(format!(
            "{} with ETag `{tag}` and Cache-Status `{status}`, expected version {version} \
             with fwd-status {expected:?}",
            head.status
        ));
    }
    if body != content(kind, version) {
        return Err(format!("{} other bytes for {tag}", body.len()));
    }
    Ok(())
}

/// Serves the resources on `port`.
pub(crate) async fn server(protocol: &str, port: u16) -> Result<(), String> {
    let server = transport::server(protocol)?
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("delta server on port {port} ({protocol})");
    server
        .serve(DeltaEncode::new(answer))
        .await
        .map_err(|error| format!("server failed: {error}"))
}

async fn answer(request: Request<Body>) -> Response<Body> {
    let path = request.head.path.as_ref().map_or("", |path| path.path());
    let known = request.headers().get(HeaderName::IF_NONE_MATCH);
    let known = known.and_then(|value| value.to_str().ok()).unwrap_or("");
    eprintln!(
        "{} {path} {} {known}",
        request.method(),
        request.head.version
    );
    let Some(kind) = KINDS
        .into_iter()
        .find(|kind| path.strip_prefix("/delta/") == Some(kind))
    else {
        return Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty());
    };
    let known = (1..=VERSIONS).find(|version| known == format!("\"v{version}\""));
    let (status, version) = match known {
        Some(VERSIONS) => (StatusCode::NOT_MODIFIED, VERSIONS),
        Some(known) => (StatusCode::OK, known + 1),
        None => (StatusCode::OK, 1),
    };
    let mut head = ResponseHead::new(status);
    for (name, value) in [
        (HeaderName::CACHE_CONTROL, "no-cache"),
        (
            HeaderName::ETAG,
            ["\"v1\"", "\"v2\"", "\"v3\""][version - 1],
        ),
    ] {
        head.headers.insert(name, HeaderValue::from_static(value));
    }
    if status == StatusCode::NOT_MODIFIED {
        return Response::new(head, Body::empty());
    }
    let media_type = ["application/octet-stream", "text/plain"][usize::from(kind == "text")];
    head.headers.insert(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static(media_type),
    );
    Response::new(head, Body::from(content(kind, version)))
}
