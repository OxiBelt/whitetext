//! `client::MemoryCache::deltas` (RFC 3229).

#![cfg(all(feature = "h1", feature = "cache", feature = "delta-codings"))]
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use whitetext::client::{Client, MemoryCache};
use whitetext::delta::DeltaCoding;
use whitetext::server::{DeltaEncode, Server, Service};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// What the server was asked, and answered: `If-None-Match`, `A-IM`, the
/// status and `IM`.
type Log = Arc<Mutex<Vec<[String; 4]>>>;

fn field(headers: &whitetext::HeaderMap, name: &str) -> String {
    let value = headers.get(name);
    value.map_or(String::new(), |value| value.to_str().unwrap().to_owned())
}

/// Serves `service` with a log, and returns the URI of its root.
async fn spawn<S: Service>(service: S) -> (String, Log) {
    let log = Log::default();
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let (service, kept) = (Arc::new(service), log.clone());
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let (service, log) = (service.clone(), kept.clone());
        async move {
            let known = field(request.headers(), "if-none-match");
            let accept = field(request.headers(), "a-im");
            let response = service.call(request).await;
            let status = response.status().as_u16().to_string();
            let im = field(response.headers(), "im");
            log.lock().unwrap().push([known, accept, status, im]);
            response
        }
    }));
    (format!("http://{addr}"), log)
}

fn last(log: &Log) -> [String; 4] {
    log.lock().unwrap().last().unwrap().clone()
}

fn client(cache: MemoryCache) -> Client {
    Client::builder().cache(cache).build()
}

async fn get(
    client: &Client,
    uri: &str,
    fields: &[(&'static str, &'static str)],
) -> Response<Body> {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    for &(name, value) in fields {
        let value = HeaderValue::from_static(value);
        head.headers.append(HeaderName::from_static(name), value);
    }
    let request = Request::new(head, Body::empty());
    client.request(request).await.unwrap()
}

/// A page of 200 lines, which differ in one between versions.
fn page(version: usize) -> String {
    let line = |n: usize| match n {
        100 => format!("version {version}\n"),
        n => format!("line {n} of the page\n"),
    };
    (0..200).map(line).collect()
}

fn respond(status: u16, fields: &[(&'static str, &str)], body: impl Into<Body>) -> Response<Body> {
    let mut head = ResponseHead::new(StatusCode::from_u16(status).unwrap());
    for &(name, value) in fields {
        let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
        head.headers.append(HeaderName::from_static(name), value);
    }
    Response::new(head, body.into())
}

#[tokio::test]
async fn new_versions_come_as_deltas() {
    // Each request gets a new version.
    let count = Mutex::new(0);
    let service = DeltaEncode::new(move |_request: Request<Body>| {
        let mut count = count.lock().unwrap();
        *count += 1;
        let version = *count;
        async move {
            let tag = format!("\"v{version}\"");
            let fields = [("cache-control", "no-cache"), ("etag", tag.as_str())];
            respond(200, &fields, page(version))
        }
    });
    let (uri, log) = spawn(service).await;
    let mut version = 0;
    for coding in DeltaCoding::ALL {
        let cache = MemoryCache::new(1 << 20).deltas(&[*coding]);
        let client = client(cache.clone());
        for i in 0..3 {
            version += 1;
            let response = get(&client, &uri, &[]).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(field(response.headers(), "im"), "");
            assert_eq!(field(response.headers(), "delta-base"), "");
            assert_eq!(field(response.headers(), "cache-control"), "no-cache");
            let tag = format!("\"v{version}\"");
            assert_eq!(field(response.headers(), "etag"), tag);
            assert_eq!(response.body.length(), Some(page(version).len() as u64));
            let content = response.body.collect().await.unwrap();
            assert_eq!(content, page(version).as_bytes());

            let [known, accept, status, im] = last(&log);
            if i == 0 {
                assert_eq!([known, accept, status, im], ["", "", "200", ""]);
            } else {
                // From the version of the request before, which was stored.
                assert_eq!(known, format!("\"v{}\"", version - 1));
                assert!(accept.starts_with(coding.name()));
                assert_eq!(status, "226");
                assert!(im.starts_with(coding.name()));
            }
            // The copy is stored by another task.
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            assert_eq!(cache.len(), 1);
        }
    }
}

/// How the test server answers a revalidation.
fn answer(path: &str) -> Response<Body> {
    let delta = |fields: &[(&'static str, &str)]| {
        let delta = DeltaCoding::Vcdiff.encode(page(1).as_bytes(), page(2).as_bytes());
        respond(226, fields, delta.unwrap())
    };
    let (tag, im) = (("etag", "\"v2\""), ("im", "vcdiff"));
    match path {
        "/good" => delta(&[tag, im, ("delta-base", "\"v1\"")]),
        "/no-base" => delta(&[tag, im]),
        "/other-base" => delta(&[tag, im, ("delta-base", "\"v0\"")]),
        "/weak-base" => delta(&[tag, im, ("delta-base", "W/\"v1\"")]),
        "/no-tag" => delta(&[im]),
        "/no-im" => delta(&[tag]),
        "/unknown" => delta(&[tag, ("im", "other")]),
        "/not-asked" => delta(&[tag, ("im", "gdiff")]),
        "/parameter" => delta(&[tag, ("im", "vcdiff;x=1")]),
        "/twice" => delta(&[tag, ("im", "vcdiff, vcdiff")]),
        "/range" => delta(&[tag, ("im", "vcdiff, range")]),
        "/coded" => delta(&[tag, im, ("content-encoding", "br")]),
        "/invalid" => respond(226, &[tag, im], "not a delta"),
        "/long" => {
            let long = "a".repeat(20_000);
            let delta = DeltaCoding::Vcdiff.encode(b"", long.as_bytes());
            respond(226, &[tag, im], delta.unwrap())
        }
        "/long-delta" => respond(226, &[tag, im], "a".repeat(20_000)),
        _ => respond(404, &[], ""),
    }
}

#[tokio::test]
async fn a_delta_that_cannot_be_used_is_not() {
    let service = |request: Request<Body>| async move {
        let path = request.head.path.as_ref().unwrap().path();
        let headers = request.headers();
        if headers.contains(HeaderName::A_IM) {
            assert_eq!(field(headers, "if-none-match"), "\"v1\"");
            return answer(path);
        }
        let known = field(headers, "if-none-match");
        let (version, tag) = match field(headers, "version").as_str() {
            "1" => {
                assert_eq!(known, "");
                (1, "\"v1\"")
            }
            // Again, without `A-IM`.
            _ => (2, "\"v2\""),
        };
        let fields = [("cache-control", "no-cache"), ("etag", tag)];
        respond(200, &fields, page(version))
    };
    let (uri, log) = spawn(service).await;
    for (path, used) in [
        ("/good", true),
        ("/no-base", true),
        ("/other-base", false),
        ("/weak-base", false),
        ("/no-tag", false),
        ("/no-im", false),
        ("/unknown", false),
        ("/not-asked", false),
        ("/parameter", false),
        ("/twice", false),
        ("/range", false),
        ("/coded", false),
        ("/invalid", false),
        ("/long", false),
        ("/long-delta", false),
    ] {
        log.lock().unwrap().clear();
        let cache = MemoryCache::new(1 << 20).max_body(10_000);
        let client = client(cache.deltas(&[DeltaCoding::Vcdiff]));
        let uri = format!("{uri}{path}");
        let first = get(&client, &uri, &[("version", "1")]).await;
        assert_eq!(first.body.collect().await.unwrap(), page(1).as_bytes());
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let second = get(&client, &uri, &[]).await;
        assert_eq!(second.status(), StatusCode::OK, "{path}");
        assert_eq!(field(second.headers(), "etag"), "\"v2\"", "{path}");
        let content = second.body.collect().await.unwrap();
        assert_eq!(content, page(2).as_bytes(), "{path}");
        // It took another request if the delta was not used.
        assert_eq!(
            log.lock().unwrap().len(),
            if used { 2 } else { 3 },
            "{path}"
        );
    }
}

#[tokio::test]
async fn deltas_are_asked_for_only_with_a_base() {
    let service = |request: Request<Body>| async move {
        let query = request.head.path.as_ref().unwrap().query().unwrap();
        let mut fields = vec![("cache-control", "no-cache")];
        fields.extend(query.split('&').filter_map(|field| {
            let (name, value) = field.split_once(':')?;
            let name = ["etag", "cache-control"].into_iter().find(|n| *n == name)?;
            Some((name, value))
        }));
        respond(200, &fields, page(1))
    };
    let (uri, log) = spawn(service).await;
    let asked = async |cache: MemoryCache, query: &str, fields| {
        let client = client(cache);
        let uri = format!("{uri}/?{query}");
        let first = get(&client, &uri, fields).await;
        first.body.collect().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        get(&client, &uri, fields).await;
        last(&log)[1].clone()
    };
    let cache = || MemoryCache::new(1 << 20).deltas(&[DeltaCoding::Gdiff, DeltaCoding::Vcdiff]);
    let accept = asked(cache(), "etag:\"1\"", &[]).await;
    assert!(accept.starts_with("gdiff, vcdiff"), "{accept}");
    #[cfg(all(feature = "gzip", feature = "deflate"))]
    assert_eq!(accept, "gdiff, vcdiff, gzip, deflate");
    assert_ne!(
        asked(cache(), "etag:\"1\"&cache-control:retain", &[]).await,
        ""
    );
    assert_ne!(
        asked(cache(), "etag:\"1\"&cache-control:retain=60", &[]).await,
        ""
    );
    assert_eq!(
        asked(cache(), "etag:\"1\"&cache-control:retain=0", &[]).await,
        ""
    );
    assert_eq!(asked(cache(), "etag:W/\"1\"", &[]).await, "");
    assert_eq!(asked(cache(), "x", &[]).await, "");
    assert_eq!(asked(cache().deltas(&[]), "etag:\"1\"", &[]).await, "");
    assert_eq!(
        asked(MemoryCache::new(1 << 20), "etag:\"1\"", &[]).await,
        ""
    );
    // The caller asks on its own.
    let own = [("a-im", "diffe")];
    assert_eq!(asked(cache(), "etag:\"1\"", &own).await, "diffe");
}

/// Content codings are part of the versions, and compressions of the delta
/// are not (RFC 3229 §10.7).
#[cfg(all(feature = "gzip", feature = "deflate"))]
#[tokio::test]
async fn codings_and_compressions_are_undone() {
    use whitetext::compression::{ContentCoding, DecodeOptions, EncodeOptions, encode_body};

    async fn coded(content: impl Into<Body>, coding: ContentCoding) -> Vec<u8> {
        let body = encode_body(content.into(), coding, &EncodeOptions::new());
        body.unwrap().collect().await.unwrap()
    }
    let service = |request: Request<Body>| async move {
        let path = request.head.path.as_ref().unwrap().path();
        let gzipped = async |version| coded(page(version), ContentCoding::Gzip).await;
        let base = [("cache-control", "no-cache"), ("etag", "\"v1\"")];
        if !request.headers().contains(HeaderName::A_IM) {
            return match path {
                "/plain" => respond(200, &base, page(1)),
                _ => {
                    let fields = [base[0], base[1], ("content-encoding", "gzip")];
                    respond(200, &fields, gzipped(1).await)
                }
            };
        }
        let (old, new) = (page(1), page(2));
        let tag = ("etag", "\"v2\"");
        let gzip = ("content-encoding", "gzip");
        match path {
            // Between encoded contents.
            "/encoded" => {
                let delta = DeltaCoding::Vcdiff.encode(&gzipped(1).await, &gzipped(2).await);
                respond(226, &[tag, gzip, ("im", "vcdiff")], delta.unwrap())
            }
            // Between contents without the coding of the base.
            "/decoded" => {
                let delta = DeltaCoding::Vcdiff.encode(old.as_bytes(), new.as_bytes());
                let delta = coded(delta.unwrap(), ContentCoding::Deflate).await;
                respond(226, &[tag, ("im", "vcdiff, deflate")], delta)
            }
            // Compressed only.
            _ => respond(226, &[tag, ("im", "gzip")], gzipped(2).await),
        }
    };
    let (uri, log) = spawn(service).await;
    for path in ["/encoded", "/decoded", "/plain"] {
        let cache = MemoryCache::new(1 << 20).deltas(DeltaCoding::ALL);
        let client = Client::builder()
            .cache(cache)
            .decompress(DecodeOptions::new())
            .build();
        let uri = format!("{uri}{path}");
        let first = get(&client, &uri, &[]).await;
        assert_eq!(first.body.collect().await.unwrap(), page(1).as_bytes());
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let second = get(&client, &uri, &[]).await;
        assert_eq!(field(second.headers(), "etag"), "\"v2\"");
        let content = second.body.collect().await.unwrap();
        assert_eq!(content, page(2).as_bytes(), "{path}");
        assert_eq!(last(&log)[2], "226");
    }
    assert_eq!(log.lock().unwrap().len(), 6);
}

/// The response says how it came (RFC 9211).
#[cfg(feature = "cache-status")]
#[tokio::test]
async fn cache_status_has_the_226() {
    let service = |request: Request<Body>| async move {
        if request.headers().contains(HeaderName::A_IM) {
            return answer("/good");
        }
        let fields = [("cache-control", "no-cache"), ("etag", "\"v1\"")];
        respond(200, &fields, page(1))
    };
    let (uri, _) = spawn(service).await;
    let cache = MemoryCache::new(1 << 20).deltas(DeltaCoding::ALL);
    let client = client(cache.cache_status("test").unwrap());
    let first = get(&client, &uri, &[]).await;
    first.body.collect().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let second = get(&client, &uri, &[]).await;
    let status = field(second.headers(), "cache-status");
    assert!(status.contains("fwd-status=226"), "{status}");
}

/// Revalidation in the background (RFC 5861) takes deltas too.
#[cfg(feature = "stale-content")]
#[tokio::test]
async fn the_background_takes_deltas() {
    let service = |request: Request<Body>| async move {
        let path = request.head.path.as_ref().unwrap().path();
        if request.headers().contains(HeaderName::A_IM) {
            let mut response = answer(path);
            let control = HeaderValue::from_static("no-store, im, max-age=60");
            response
                .headers_mut()
                .insert(HeaderName::CACHE_CONTROL, control);
            return response;
        }
        let known = field(request.headers(), "if-none-match");
        let (version, tag, control) = match known.as_str() {
            "" => (1, "\"v1\"", "max-age=0, stale-while-revalidate=60"),
            _ => (2, "\"v2\"", "max-age=60"),
        };
        respond(
            200,
            &[("etag", tag), ("cache-control", control)],
            page(version),
        )
    };
    let (uri, log) = spawn(service).await;
    for (path, requests) in [("/good", 2), ("/invalid", 3)] {
        log.lock().unwrap().clear();
        let client = client(MemoryCache::new(1 << 20).deltas(&[DeltaCoding::Vcdiff]));
        let uri = format!("{uri}{path}");
        for version in [1, 1, 2] {
            let response = get(&client, &uri, &[]).await;
            let content = response.body.collect().await.unwrap();
            assert_eq!(content, page(version).as_bytes(), "{path}");
            // Until the background is done.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(log.lock().unwrap().len(), requests, "{path}");
    }
}

/// An entity tag says nothing about another URI, not even one for which the
/// stored response may be served.
#[cfg(feature = "no-vary-search")]
#[tokio::test]
async fn an_equivalent_uri_is_no_base() {
    let service = |request: Request<Body>| async move {
        let asked = request.headers().contains(HeaderName::A_IM);
        let fields = [
            ("cache-control", "no-cache"),
            ("etag", "\"v1\""),
            ("no-vary-search", "params=(\"from\")"),
            ("asked", if asked { "yes" } else { "no" }),
        ];
        respond(200, &fields, page(1))
    };
    let (uri, log) = spawn(service).await;
    let client = client(MemoryCache::new(1 << 20).deltas(DeltaCoding::ALL));
    for (query, asked) in [("a", false), ("b", false), ("b", true)] {
        let response = get(&client, &format!("{uri}/?from={query}"), &[]).await;
        response.body.collect().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(!last(&log)[1].is_empty(), asked, "{query}");
    }
    // The second request did name the tag, to revalidate.
    assert_eq!(log.lock().unwrap()[1][0], "\"v1\"");
}

/// A server that fails after a delta that cannot be used is like one that
/// failed at once (RFC 5861).
#[cfg(feature = "stale-content")]
#[tokio::test]
async fn a_failed_retry_serves_the_stale_response() {
    let service = |request: Request<Body>| async move {
        let headers = request.headers();
        if headers.contains(HeaderName::A_IM) {
            return answer("/invalid");
        }
        if headers.contains(HeaderName::IF_NONE_MATCH) {
            return respond(503, &[], "down");
        }
        let control = ("cache-control", "max-age=0, stale-if-error=60");
        respond(200, &[("etag", "\"v1\""), control], page(1))
    };
    let (uri, log) = spawn(service).await;
    let client = client(MemoryCache::new(1 << 20).deltas(DeltaCoding::ALL));
    for requests in [1, 3] {
        let response = get(&client, &uri, &[]).await;
        assert_eq!(response.status(), StatusCode::OK);
        let content = response.body.collect().await.unwrap();
        assert_eq!(content, page(1).as_bytes());
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(log.lock().unwrap().len(), requests);
    }
}
