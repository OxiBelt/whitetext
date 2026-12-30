//! `server::DeltaEncode` (RFC 3229).

#![cfg(all(feature = "h1", feature = "delta-codings"))]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;

use whitetext::client::Client;
use whitetext::delta::DeltaCoding;
use whitetext::server::{DeltaEncode, Server, Service};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

async fn spawn(service: impl Service) -> SocketAddr {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    addr
}

/// The clients of each protocol.
fn clients() -> Vec<Client> {
    vec![
        Client::builder().build(),
        #[cfg(feature = "h2")]
        Client::builder().http2_prior_knowledge(true).build(),
    ]
}

type Fields<'a> = &'a [(&'static str, &'a str)];

async fn send(
    client: &Client,
    addr: SocketAddr,
    method: Method,
    path: &str,
    fields: Fields<'_>,
) -> Response<Body> {
    let uri = Uri::from_bytes(format!("http://{addr}{path}").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(method, uri);
    for &(name, value) in fields {
        let name = HeaderName::from_static(name);
        let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
        head.headers.append(name, value);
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

/// Answers with the version that the field `version` names. Fields of the
/// response are taken from the query, as `name:value&name:value`.
async fn serve(request: Request<Body>) -> Response<Body> {
    let headers = request.headers();
    let number = headers.get("version").map_or("1", |v| v.to_str().unwrap());
    let version = number.parse().unwrap();
    let mut head = ResponseHead::new(StatusCode::OK);
    let tag = format!("\"v{version}\"");
    let mut set = |name: &str, value: &str| {
        let name = HeaderName::from_bytes(name.as_bytes()).unwrap();
        let value = value.replace('+', " ");
        let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
        head.headers.append(name, value);
    };
    set("content-type", "text/plain");
    let path = request.head.path.as_ref().unwrap();
    let query = path.query().unwrap_or_default();
    for (name, value) in query.split('&').filter_map(|field| field.split_once(':')) {
        set(name, value);
    }
    if !query.contains("etag:") {
        set("etag", &tag);
    }
    if path.path() == "/streamed" {
        let (mut sender, body) = Body::channel(1);
        tokio::spawn(async move { sender.send_data(page(version)).await });
        return Response::new(head, body);
    }
    if path.path() == "/missing" {
        head.status = StatusCode::NOT_FOUND;
    }
    Response::new(head, Body::from(page(version)))
}

fn field<'a>(response: &'a Response<Body>, name: &str) -> &'a str {
    let value = response.headers().get(name);
    value.map_or("", |value| value.to_str().unwrap())
}

fn all(response: &Response<Body>, name: HeaderName) -> String {
    let lines = response.headers().get_all(name);
    let lines: Vec<_> = lines.map(|line| line.to_str().unwrap()).collect();
    lines.join(", ")
}

#[tokio::test]
async fn a_client_gets_the_difference() {
    let addr = spawn(DeltaEncode::new(serve)).await;
    for (i, client) in clients().iter().enumerate() {
        let path = format!("/{i}?cache-control:max-age=60&content-digest:x=:eA==:&repr-digest:y");
        let fields = [("a-im", "vcdiff")];
        let first = send(client, addr, Method::GET, &path, &fields).await;
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(first.body.collect().await.unwrap(), page(1).as_bytes());

        for coding in DeltaCoding::ALL {
            let fields = [
                ("version", "2"),
                ("a-im", coding.name()),
                ("if-none-match", "\"v0\", \"v1\""),
            ];
            let response = send(client, addr, Method::GET, &path, &fields).await;
            assert_eq!(response.status(), StatusCode::IM_USED);
            assert_eq!(field(&response, "im"), coding.name());
            assert_eq!(field(&response, "delta-base"), "\"v1\"");
            assert_eq!(field(&response, "etag"), "\"v2\"");
            assert_eq!(field(&response, "content-type"), "text/plain");
            assert_eq!(field(&response, "repr-digest"), "y");
            assert_eq!(field(&response, "content-digest"), "");
            let control = all(&response, HeaderName::CACHE_CONTROL);
            assert_eq!(control, "no-store, im, max-age=60");
            let length = field(&response, "content-length").to_owned();
            let delta = response.body.collect().await.unwrap();
            assert_eq!(length, delta.len().to_string());
            assert!(delta.len() < 100, "{coding}: {}", delta.len());
            let target = coding.apply(page(1).as_bytes(), &delta, 1 << 20).unwrap();
            assert_eq!(target, page(2).as_bytes());
        }
    }
}

#[tokio::test]
async fn others_get_all_of_it() {
    let addr = spawn(DeltaEncode::new(serve)).await;
    let client = Client::builder().build();
    let get = async |fields| {
        let response = send(&client, addr, Method::GET, "/", fields).await;
        let (status, im) = (response.status(), field(&response, "im").to_owned());
        assert_eq!(field(&response, "delta-base"), "");
        (status, im, response.body.collect().await.unwrap())
    };
    let whole = |version| (StatusCode::OK, String::new(), page(version).into_bytes());
    assert_eq!(get(&[]).await, whole(1));
    let asks: &[Fields<'_>] = &[
        // No `A-IM`, or none that asks for a delta that there is.
        &[("version", "2"), ("if-none-match", "\"v1\"")],
        &[
            ("version", "2"),
            ("if-none-match", "\"v1\""),
            ("a-im", "gzip"),
        ],
        &[
            ("version", "2"),
            ("if-none-match", "\"v1\""),
            ("a-im", "vcdiff;q=0"),
        ],
        &[
            ("version", "2"),
            ("if-none-match", "\"v1\""),
            ("a-im", "vcdiff;x=1"),
        ],
        &[
            ("version", "2"),
            ("if-none-match", "\"v1\""),
            ("a-im", "other"),
        ],
        &[
            ("version", "2"),
            ("if-none-match", "\"v1\""),
            ("a-im", "vcdiff;;"),
        ],
        // No version that is known.
        &[("version", "2"), ("a-im", "vcdiff")],
        &[("version", "2"), ("if-none-match", "*"), ("a-im", "vcdiff")],
        &[
            ("version", "2"),
            ("if-none-match", "W/\"v1\""),
            ("a-im", "vcdiff"),
        ],
        &[
            ("version", "2"),
            ("if-none-match", "\"v0\""),
            ("a-im", "vcdiff"),
        ],
        // It has the current one.
        &[
            ("version", "2"),
            ("if-none-match", "\"v1\", \"v2\""),
            ("a-im", "vcdiff"),
        ],
        // A part.
        &[
            ("version", "2"),
            ("if-none-match", "\"v1\""),
            ("a-im", "vcdiff"),
            ("range", "bytes=0-"),
        ],
    ];
    for &fields in asks {
        assert_eq!(get(fields).await, whole(2), "{fields:?}");
    }
    // A client that takes nothing but a delta is told so.
    let fields = [
        ("if-none-match", "\"v0\""),
        ("a-im", "vcdiff, identity;q=0"),
    ];
    assert_eq!(get(&fields).await.0, StatusCode::NOT_ACCEPTABLE);
    let fields = [
        ("version", "2"),
        ("if-none-match", "\"v1\""),
        ("a-im", "vcdiff, identity;q=0"),
    ];
    assert_eq!(
        send(&client, addr, Method::GET, "/", &fields)
            .await
            .status(),
        StatusCode::IM_USED
    );
    // Unless it has the current version already.
    let fields = [
        ("if-none-match", "\"v1\""),
        ("a-im", "vcdiff, identity;q=0"),
    ];
    let response = send(&client, addr, Method::GET, "/", &fields).await;
    assert_eq!(response.status(), StatusCode::OK);
    // Only `GET` has deltas.
    let fields = [
        ("version", "2"),
        ("if-none-match", "\"v1\""),
        ("a-im", "vcdiff"),
    ];
    for method in [Method::HEAD, Method::POST] {
        let response = send(&client, addr, method, "/", &fields).await;
        assert_eq!(response.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn some_responses_take_no_part() {
    let addr = spawn(DeltaEncode::new(serve).max_instance(5000)).await;
    let client = Client::builder().build();
    let status = async |path: &str, extra: Fields<'_>| {
        send(&client, addr, Method::GET, path, extra).await;
        let ask = [
            ("version", "2"),
            ("if-none-match", "\"v1\""),
            ("a-im", "vcdiff"),
        ];
        let fields = [&ask, extra].concat();
        send(&client, addr, Method::GET, path, &fields)
            .await
            .status()
            .as_u16()
    };
    assert_eq!(status("/?cache-control:no-cache", &[]).await, 226);
    for control in [
        "no-store",
        "no-store,+im",
        "Private",
        "private=\"x\"",
        "a=1,+no-transform",
    ] {
        assert_eq!(
            status(&format!("/?cache-control:{control}"), &[]).await,
            200,
            "{control}"
        );
    }
    for other in [
        "/?etag:W/\"v1\"",
        "/?etag:\"v1\"&etag:\"v2\"",
        "/?cdn-cache-control:max-age=5",
        "/?examplecdn-cache-control:max-age=5",
        "/?surrogate-control:max-age=5",
        "/?vary:accept,+Cookie",
        "/?vary:*",
        "/?signature:a=:eA==:",
        "/streamed",
    ] {
        assert_eq!(status(other, &[]).await, 200, "{other}");
    }
    assert_eq!(status("/missing", &[]).await, 404);
    let user = [("authorization", "Bearer x")];
    assert_eq!(status("/user", &user).await, 200);
    assert_eq!(status("/user?cache-control:public", &user).await, 226);
    // The first response is not kept.
    let private = [("cache-control", "no-store")];
    assert_eq!(status("/private", &private).await, 200);
    assert_eq!(status("/?vary:accept", &[]).await, 226);

    // Too long.
    let addr = spawn(DeltaEncode::new(serve).max_instance(1000)).await;
    let fields = [
        ("version", "2"),
        ("if-none-match", "\"v1\""),
        ("a-im", "vcdiff"),
    ];
    send(&client, addr, Method::GET, "/", &[]).await;
    let response = send(&client, addr, Method::GET, "/", &fields).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_weights_choose_the_coding() {
    let addr = spawn(DeltaEncode::new(serve)).await;
    let client = Client::builder().build();
    send(&client, addr, Method::GET, "/", &[]).await;
    for (accept, im) in [
        ("diffe, gdiff, vcdiff", "vcdiff"),
        ("diffe, vcdiff;q=0.5", "diffe"),
        ("vcdiff;q=0, gdiff;q=0.1", "gdiff"),
    ] {
        let fields = [
            ("version", "2"),
            ("if-none-match", "\"v1\""),
            ("a-im", accept),
        ];
        let response = send(&client, addr, Method::GET, "/", &fields).await;
        assert_eq!(field(&response, "im"), im, "{accept}");
    }

    // `diffe` cannot express content without a last newline.
    let service = |request: Request<Body>| async {
        let mut response = serve(request).await;
        let mut content = std::mem::take(&mut response.body).collect().await.unwrap();
        content.pop();
        response.body = Body::from(content);
        response
    };
    let addr = spawn(DeltaEncode::new(service).codings(&[DeltaCoding::Diffe, DeltaCoding::Gdiff]));
    let addr = addr.await;
    send(&client, addr, Method::GET, "/", &[]).await;
    let accept = [("a-im", "vcdiff, diffe, gdiff;q=0.1")];
    let fields = [("version", "2"), ("if-none-match", "\"v1\"")];
    let fields = [&fields[..], &accept].concat();
    let response = send(&client, addr, Method::GET, "/", &fields).await;
    assert_eq!(field(&response, "im"), "gdiff");
}

/// A delta that is compressed, and one of content long enough to be compared
/// on another thread.
#[cfg(all(feature = "gzip", feature = "deflate"))]
#[tokio::test]
async fn a_delta_is_compressed_too() {
    use whitetext::compression::{DecodeOptions, decode_body};

    // Every line changes.
    let content = |version: &str| -> String {
        let line = |n: usize| format!("line {} of version {version}\n", n * 7919 % 10_007);
        (0..10_000).map(line).collect()
    };
    let service = move |request: Request<Body>| async move {
        let version = request.headers().get("version");
        let version = version.map_or("1", |v| v.to_str().unwrap()).to_owned();
        let mut head = ResponseHead::new(StatusCode::OK);
        let tag = HeaderValue::from_bytes(format!("\"v{version}\"").as_bytes()).unwrap();
        head.headers.insert(HeaderName::ETAG, tag);
        Response::new(head, Body::from(content(&version)))
    };
    let addr = spawn(DeltaEncode::new(service)).await;
    let client = Client::builder().build();
    send(&client, addr, Method::GET, "/", &[]).await;
    for (accept, im) in [
        ("gdiff, gzip", "gdiff, gzip"),
        ("gdiff, deflate, gzip;q=0.5", "gdiff, deflate"),
        ("diffe, gzip;q=0, deflate;q=0.1", "diffe, deflate"),
        // They apply in the order of the field.
        ("gzip, gdiff", "gdiff"),
    ] {
        let fields = [
            ("version", "2"),
            ("if-none-match", "\"v1\""),
            ("a-im", accept),
        ];
        let response = send(&client, addr, Method::GET, "/", &fields).await;
        assert_eq!(field(&response, "im"), im, "{accept}");
        let mut names = im.split(", ");
        let coding = DeltaCoding::from_name(names.next().unwrap()).unwrap();
        let names: Vec<_> = names.collect();
        let body = decode_body(response.body, &names, &DecodeOptions::new()).unwrap();
        let delta = body.collect().await.unwrap();
        let target = coding
            .apply(content("1").as_bytes(), &delta, 1 << 20)
            .unwrap();
        assert_eq!(target, content("2").as_bytes());
    }
}

/// `Compress` leaves a 226 as it is.
#[cfg(feature = "gzip")]
#[tokio::test]
async fn compress_goes_outside() {
    use whitetext::server::Compress;

    let addr = spawn(Compress::new(DeltaEncode::new(serve).max_versions(2))).await;
    let client = Client::builder().build();
    send(&client, addr, Method::GET, "/", &[]).await;
    let gzip = ("accept-encoding", "gzip");
    let response = send(&client, addr, Method::GET, "/", &[gzip]).await;
    assert_eq!(field(&response, "content-encoding"), "gzip");
    assert_eq!(field(&response, "etag"), "W/\"v1\"");
    let fields = [
        ("version", "2"),
        ("if-none-match", "\"v1\""),
        ("a-im", "vcdiff"),
        gzip,
    ];
    let response = send(&client, addr, Method::GET, "/", &fields).await;
    assert_eq!(response.status(), StatusCode::IM_USED);
    assert_eq!(field(&response, "content-encoding"), "");
    assert_eq!(field(&response, "etag"), "\"v2\"");
}

/// `Repr-Digest` is that of the version that a 226 stands for, not of the
/// delta, whichever wrapper comes first.
#[cfg(all(feature = "unencoded-digest", feature = "rustcrypto"))]
#[tokio::test]
async fn digests_are_those_of_the_version() {
    use whitetext::integrity::Integrity;
    use whitetext::security::crypto::rustcrypto::provider;
    use whitetext::security::digest_fields::IntegrityField;

    let digested = |request: Request<Body>| async {
        let method = request.method().clone();
        let response = serve(request).await;
        let fields = [IntegrityField::Representation];
        Integrity::new(provider()).add_to_response(&method, response, &fields)
    };
    let addr = spawn(DeltaEncode::new(digested)).await;
    let client = Client::builder().build();
    send(&client, addr, Method::GET, "/", &[]).await;
    let whole = send(&client, addr, Method::GET, "/", &[("version", "2")]).await;
    let digest = field(&whole, "repr-digest").to_owned();
    assert!(!digest.is_empty());
    let fields = [
        ("version", "2"),
        ("if-none-match", "\"v1\""),
        ("a-im", "vcdiff"),
    ];
    let response = send(&client, addr, Method::GET, "/", &fields).await;
    assert_eq!(response.status(), StatusCode::IM_USED);
    assert_eq!(field(&response, "repr-digest"), digest);
    // It is not that of the content, so it is not compared with it.
    let integrity = Integrity::new(provider());
    let response = integrity.verify_response(&Method::GET, response);
    assert!(response.body.collect().await.is_ok());
    // Nor is one added that would be.
    let mut head = ResponseHead::new(StatusCode::IM_USED);
    head.headers
        .insert(HeaderName::IM, HeaderValue::from_static("vcdiff"));
    let response = Response::new(head, Body::from("delta"));
    let response =
        integrity.add_to_response(&Method::GET, response, &[IntegrityField::Representation]);
    assert_eq!(field(&response, "repr-digest"), "");
}
