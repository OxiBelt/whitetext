//! HTTP Client Hints in the high-level client (RFC 8942): which responses
//! opt an origin in, and which requests carry hints because of it.

#![cfg(all(feature = "h1", feature = "tls", feature = "client-hints"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod tls_support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tls_support::Pki;
use whitetext::client::{Builder, Client, ClientHints};
use whitetext::client_hints::HintStore;
use whitetext::server::{Informational, Server};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

const LIMIT: Duration = Duration::from_secs(20);
const MODEL: HeaderName = HeaderName::from_static("sec-ch-ua-model");
const PLATFORM: HeaderName = HeaderName::from_static("sec-ch-ua-platform");

/// The path and the hints of each request that a server got.
type Log = Arc<Mutex<Vec<String>>>;

/// The hints that `head` has, as one text.
fn hints_of(head: &RequestHead) -> String {
    let hints = head.headers.iter();
    let hints = hints.filter(|(name, _)| name.as_str().starts_with("sec-ch-"));
    let hints: Vec<_> = hints
        .map(|(name, value)| {
            let value = String::from_utf8_lossy(value.as_bytes());
            format!("{}={value}", name.as_str())
        })
        .collect();
    hints.join(" ")
}

/// Answers with the fields that the query names, `name=value` pairs
/// separated by `&`; `status` is the status instead. The path `/401` asks
/// for authentication that the request does not have, and `/304` answers a
/// conditional request with 304 and an `Accept-CH` that is not in its 200.
fn answer(request: &Request<Body>) -> Response<Body> {
    let path = request.head.path.as_ref().unwrap();
    let mut head = ResponseHead::new(StatusCode::OK);
    if path.path() == "/401" && !request.headers().contains(HeaderName::AUTHORIZATION) {
        head.status = StatusCode::UNAUTHORIZED;
        let challenge = HeaderValue::from_static("Basic realm=\"r\"");
        head.headers.append(HeaderName::WWW_AUTHENTICATE, challenge);
    }
    if path.path() == "/304" && request.headers().contains(HeaderName::IF_NONE_MATCH) {
        head.status = StatusCode::NOT_MODIFIED;
        let asked = HeaderValue::from_static("Sec-CH-UA-Model");
        head.headers.append(HeaderName::ACCEPT_CH, asked);
    }
    let query = path.query().unwrap_or("");
    for (name, value) in query.split('&').filter_map(|pair| pair.split_once('=')) {
        if name == "status" {
            head.status = StatusCode::from_u16(value.parse().unwrap()).unwrap();
            continue;
        }
        head.headers.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_bytes(value.as_bytes()).unwrap(),
        );
    }
    let body = match head.status {
        StatusCode::NOT_MODIFIED => Body::empty(),
        _ => Body::from("ok"),
    };
    Response::new(head, body)
}

/// A 103 response that asks for a hint.
fn early() -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::EARLY_HINTS);
    let asked = HeaderValue::from_static("Sec-CH-UA-Model");
    head.headers.append(HeaderName::ACCEPT_CH, asked);
    head
}

/// Starts a server, over TLS or not, and returns its base URI and log.
async fn start(tls: bool) -> (String, Log) {
    let mut builder = Server::builder();
    if tls {
        builder = builder.tls(Pki::new().server_config());
        #[cfg(feature = "extended-connect")]
        {
            builder = builder.extended_connect(true);
        }
    }
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let log = Log::default();
    let seen = Arc::clone(&log);
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let path = request.head.path.as_ref().unwrap().path();
        let entry = format!("{path} {}", hints_of(&request.head));
        seen.lock().unwrap().push(entry.trim_end().to_owned());
        let interim = (path == "/103").then(|| Informational::for_request(&request).unwrap());
        let response = answer(&request);
        async move {
            if let Some(interim) = interim {
                interim.send(early()).await.unwrap();
            }
            response
        }
    }));
    let scheme = if tls { "https" } else { "http" };
    (format!("{scheme}://127.0.0.1:{port}"), log)
}

fn hints() -> ClientHints {
    ClientHints::new()
        .with_hint(MODEL, HeaderValue::from_static("m"))
        .and_then(|hints| hints.with_hint(PLATFORM, HeaderValue::from_static("p")))
        .unwrap()
}

fn builder(hints: &ClientHints) -> Builder {
    Client::builder()
        .tls(Pki::new().client_config(&[]))
        .client_hints(hints.clone())
}

/// Gets `base` with `target` and the whole response.
async fn get(client: &Client, base: &str, target: &str) -> StatusCode {
    let uri = format!("{base}{target}");
    let get = async {
        let response = client.get(&uri).await.unwrap();
        let status = response.status();
        response.body.collect().await.unwrap();
        status
    };
    tokio::time::timeout(LIMIT, get).await.unwrap()
}

/// What the server got since the last call.
fn seen(log: &Log) -> Vec<String> {
    std::mem::take(&mut log.lock().unwrap())
}

#[tokio::test]
async fn an_origin_gets_the_hints_it_asked_for() {
    let (base, log) = start(true).await;
    let hints = hints();
    let client = builder(&hints).build();
    get(&client, &base, "/1").await;
    get(&client, &base, "/2?accept-ch=Sec-CH-UA-Model,Sec-CH-Other").await;
    get(&client, &base, "/3").await;
    // The later opt-in replaces the earlier one, an invalid one does not,
    // and an empty one takes it back.
    get(&client, &base, "/4?accept-ch=Sec-CH-UA-Platform").await;
    get(&client, &base, "/5?accept-ch=(Sec-CH-UA-Model)").await;
    get(&client, &base, "/6?accept-ch=").await;
    get(&client, &base, "/7").await;
    assert_eq!(
        seen(&log),
        [
            "/1",
            "/2",
            "/3 sec-ch-ua-model=m",
            "/4 sec-ch-ua-model=m",
            "/5 sec-ch-ua-platform=p",
            "/6 sec-ch-ua-platform=p",
            "/7",
        ]
    );
}

#[tokio::test]
async fn cleartext_neither_opts_in_nor_carries_hints() {
    let (base, log) = start(false).await;
    let hints = hints();
    let client = builder(&hints).build();
    get(&client, &base, "/1?accept-ch=Sec-CH-UA-Model").await;
    get(&client, &base, "/2").await;
    assert!(hints.lock().is_empty());
    // Not even when the same host and port opted in over TLS.
    let secure = base.replacen("http://", "https://", 1);
    let head = RequestHead::from_uri(Method::GET, Uri::from_bytes(secure.as_bytes()).unwrap());
    let origin = HintStore::origin_of(&head).unwrap();
    let mut fields = whitetext::HeaderMap::new();
    fields.append(
        HeaderName::ACCEPT_CH,
        HeaderValue::from_static("Sec-CH-UA-Model"),
    );
    hints.lock().store_response(&origin, &fields).unwrap();
    get(&client, &base, "/3").await;
    assert_eq!(seen(&log), ["/1", "/2", "/3"]);
}

#[tokio::test]
async fn clients_share_opt_ins_until_they_are_cleared() {
    let (base, log) = start(true).await;
    let hints = hints();
    let (first, second) = (builder(&hints).build(), builder(&hints).build());
    get(&first, &base, "/1?accept-ch=Sec-CH-UA-Model").await;
    get(&second, &base, "/2").await;
    // A field of the request wins over the hint.
    let uri = Uri::from_bytes(format!("{base}/3").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    head.headers.insert(MODEL, HeaderValue::from_static("own"));
    let request = second.request(Request::new(head, Body::empty()));
    tokio::time::timeout(LIMIT, request).await.unwrap().unwrap();
    hints.lock().clear();
    get(&second, &base, "/4").await;
    assert_eq!(
        seen(&log),
        ["/1", "/2 sec-ch-ua-model=m", "/3 sec-ch-ua-model=own", "/4"]
    );
}

#[tokio::test]
async fn an_interim_response_does_not_opt_in() {
    let (base, log) = start(true).await;
    let hints = hints();
    let client = builder(&hints).build();
    let interim = Arc::new(Mutex::new(0));
    let counter = Arc::clone(&interim);
    let uri = Uri::from_bytes(format!("{base}/103").as_bytes()).unwrap();
    let request = Request::new(RequestHead::from_uri(Method::GET, uri), Body::empty());
    let request = client.request_with_informational(request, move |head| {
        assert!(head.headers.contains(HeaderName::ACCEPT_CH));
        *counter.lock().unwrap() += 1;
    });
    tokio::time::timeout(LIMIT, request).await.unwrap().unwrap();
    assert_eq!(*interim.lock().unwrap(), 1);
    assert!(hints.lock().is_empty());
    get(&client, &base, "/2").await;
    assert_eq!(seen(&log), ["/103", "/2"]);
}

/// WebSocket handshakes and tunnels, over HTTP/1.1 and as extended
/// `CONNECT` over HTTP/2, carry no hints and change no opt-in.
#[cfg(all(feature = "ws", feature = "capsule", feature = "extended-connect"))]
#[tokio::test]
async fn tunnels_take_no_part() {
    use whitetext::capsule::Config;

    for extended in [false, true] {
        let (base, log) = start(true).await;
        let hints = hints();
        let client = builder(&hints).https_extended_connect(extended).build();
        get(&client, &base, "/1?accept-ch=Sec-CH-UA-Model").await;
        let target = "accept-ch=Sec-CH-UA-Platform&status=403";
        let wss = base.replacen("https://", "wss://", 1);
        let websocket = format!("{wss}/ws?{target}");
        let websocket = tokio::time::timeout(LIMIT, client.websocket(&websocket));
        assert!(websocket.await.unwrap().is_err());
        let uri = Uri::from_bytes(format!("{base}/tunnel?{target}").as_bytes()).unwrap();
        let head = RequestHead::from_uri(Method::GET, uri);
        let tunnel = client.open_tunnel(head, "connect-udp", Config::default());
        assert!(tokio::time::timeout(LIMIT, tunnel).await.unwrap().is_err());
        get(&client, &base, "/2").await;
        assert_eq!(
            seen(&log),
            ["/1", "/ws", "/tunnel", "/2 sec-ch-ua-model=m"],
            "extended CONNECT: {extended}"
        );
    }
}

#[cfg(feature = "redirect")]
#[tokio::test]
async fn hints_do_not_follow_a_redirect_to_another_origin() {
    let (asked, asked_log) = start(true).await;
    let (other, other_log) = start(true).await;
    let hints = hints();
    let client = builder(&hints).follow_redirects(2).build();
    get(&client, &asked, "/opt-in?accept-ch=Sec-CH-UA-Model").await;
    let away = format!("/away?status=302&location={other}/there");
    assert_eq!(get(&client, &asked, &away).await, StatusCode::OK);
    let back = format!("/back?status=302&location={asked}/here");
    assert_eq!(get(&client, &other, &back).await, StatusCode::OK);
    // A redirect response opts in too, before the next request.
    let own = "/own?accept-ch=Sec-CH-UA-Platform&status=302&location=/next";
    assert_eq!(get(&client, &other, own).await, StatusCode::OK);
    assert_eq!(
        seen(&asked_log),
        [
            "/opt-in",
            "/away sec-ch-ua-model=m",
            "/here sec-ch-ua-model=m"
        ]
    );
    assert_eq!(
        seen(&other_log),
        ["/there", "/back", "/own", "/next sec-ch-ua-platform=p"]
    );
}

#[cfg(feature = "cache")]
#[tokio::test]
async fn the_cache_selects_with_the_hints() {
    use whitetext::client::MemoryCache;

    let (base, log) = start(true).await;
    let hints = hints();
    let cache = MemoryCache::new(1 << 20);
    let client = builder(&hints).cache(cache).build();
    let target = "/a?accept-ch=Sec-CH-UA-Model&vary=Sec-CH-UA-Model&cache-control=max-age=600";
    for _ in 0..3 {
        get(&client, &base, target).await;
    }
    // The first response was selected without the hint, so it does not
    // answer the second request; the second one answers the third.
    assert_eq!(seen(&log), ["/a", "/a sec-ch-ua-model=m"]);
    // A stored response opts nobody in again.
    hints.lock().clear();
    get(&client, &base, target).await;
    assert!(seen(&log).is_empty());
    assert!(hints.lock().is_empty());
}

#[cfg(feature = "cache")]
#[tokio::test]
async fn a_revalidation_opts_in() {
    use whitetext::client::MemoryCache;

    let (base, log) = start(true).await;
    let hints = hints();
    let cache = MemoryCache::new(1 << 20);
    let client = builder(&hints).cache(cache).build();
    let target = "/304?etag=\"1\"&cache-control=no-cache";
    // The 200 names no hint; the 304 does.
    for _ in 0..3 {
        assert_eq!(get(&client, &base, target).await, StatusCode::OK);
    }
    assert_eq!(seen(&log), ["/304", "/304", "/304 sec-ch-ua-model=m"]);
}

#[cfg(feature = "basic")]
#[tokio::test]
async fn a_challenge_can_opt_in() {
    use whitetext::client::{BasicAuthenticator, ProtectionSpace};

    let (base, log) = start(true).await;
    let hints = hints();
    let space = ProtectionSpace::new(&base).unwrap();
    let authenticator = BasicAuthenticator::new(space, "user", "password").unwrap();
    let client = builder(&hints).authenticator(authenticator).build();
    let status = get(&client, &base, "/401?accept-ch=Sec-CH-UA-Model").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(seen(&log), ["/401", "/401 sec-ch-ua-model=m"]);
}

#[test]
fn debug_output_does_not_wait_for_the_lock() {
    let hints = hints();
    assert!(format!("{hints:?}").contains("sec-ch-ua-model"));
    let _guard = hints.lock();
    assert!(format!("{hints:?}").contains("<locked>"));
}
