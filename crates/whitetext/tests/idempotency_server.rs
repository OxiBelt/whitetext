//! `server::Idempotent`
//! (draft-ietf-httpapi-idempotency-key-header-09).

#![cfg(all(feature = "h1", feature = "idempotency-key", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used)]

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::Notify;
use whitetext::client::Client;
use whitetext::idempotency::{Documentation, IdempotencyKey, Limits};
use whitetext::problem_details::ProblemDetails;
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::server::{
    AuthenticatedService, IdempotencyKeys, Idempotent, Informational, KeyUse, Server, Service,
};
use whitetext::{
    Body, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

const DOCS: &str = "https://api.example.com/docs/idempotency";

fn keys() -> IdempotencyKeys {
    IdempotencyKeys::new(provider()).unwrap()
}

/// A request to `http://<authority>/orders`.
fn to(authority: &str, method: Method, key: Option<&str>, body: impl Into<Body>) -> Request<Body> {
    let uri = Uri::from_bytes(format!("http://{authority}/orders").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(method, uri);
    if let Some(key) = key {
        IdempotencyKey::new(key).unwrap().apply(&mut head.headers);
    }
    Request::new(head, body.into())
}

fn post(key: &str, body: impl Into<Body>) -> Request<Body> {
    to("example.com", Method::POST, Some(key), body)
}

fn answer(status: u16, body: impl Into<Body>) -> Response<Body> {
    let head = ResponseHead::new(StatusCode::from_u16(status).unwrap());
    Response::new(head, body.into())
}

type Answer = Pin<Box<dyn Future<Output = Response<Body>> + Send>>;

/// A service that answers `<status> <calls so far> <content>`.
fn counting(
    status: u16,
) -> (
    Arc<AtomicUsize>,
    impl Fn(Request<Body>) -> Answer + Send + Sync + 'static,
) {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let service = move |request: Request<Body>| {
        let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
        Box::pin(async move {
            let content = request.body.collect().await.unwrap();
            let content = String::from_utf8(content).unwrap();
            let mut response = answer(status, format!("{n} {content}"));
            let headers = response.headers_mut();
            headers.insert(HeaderName::LOCATION, HeaderValue::from_static("/orders/1"));
            headers.insert(
                HeaderName::CONNECTION,
                HeaderValue::from_static("close, x-hop"),
            );
            headers.insert(
                HeaderName::from_static("x-hop"),
                HeaderValue::from_static("1"),
            );
            response
        }) as Answer
    };
    (calls, service)
}

fn anyone(_: &Request<Body>) -> &'static str {
    ""
}

async fn text(response: Response<Body>) -> (u16, String) {
    let status = response.status().as_u16();
    let body = response.body.collect().await.unwrap();
    (status, String::from_utf8(body).unwrap())
}

async fn title(response: Response<Body>) -> (u16, String) {
    let (status, body) = text(response).await;
    let problem = ProblemDetails::parse(body.as_bytes()).unwrap();
    assert_eq!(problem.status().unwrap().as_u16(), status);
    (status, problem.title().unwrap().to_owned())
}

#[tokio::test]
async fn a_retry_gets_the_first_response() {
    let (calls, service) = counting(201);
    let service = Idempotent::new(keys(), anyone, service);
    let first = service.call(post("k", "tea")).await;
    // Only what is about the connection is not repeated.
    assert!(first.headers().contains(HeaderName::CONNECTION));
    assert_eq!(text(first).await, (201, "1 tea".into()));
    for _ in 0..2 {
        let again = service.call(post("k", "tea")).await;
        assert_eq!(
            again.headers().get(HeaderName::LOCATION).unwrap(),
            "/orders/1"
        );
        assert!(!again.headers().contains(HeaderName::CONNECTION));
        assert!(!again.headers().contains("x-hop"));
        assert_eq!(text(again).await, (201, "1 tea".into()));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // Another key is another request, with the same content too.
    let other = service.call(post("l", "tea")).await;
    assert_eq!(text(other).await, (201, "2 tea".into()));
}

#[tokio::test]
async fn a_key_belongs_to_its_request_and_resource() {
    let (_, service) = counting(201);
    let service = Idempotent::new(keys(), anyone, service);
    assert_eq!(service.call(post("k", "tea")).await.status().as_u16(), 201);

    let reused = service.call(post("k", "milk")).await;
    let expected = (422, "Idempotency-Key is already used".into());
    assert_eq!(title(reused).await, expected);
    let mut other_type = post("k", "tea");
    other_type
        .head
        .headers
        .insert(HeaderName::CONTENT_TYPE, HeaderValue::from_static("a/b"));
    assert_eq!(title(service.call(other_type).await).await, expected);
    let patch = to("example.com", Method::PATCH, Some("k"), "tea");
    assert_eq!(title(service.call(patch).await).await, expected);

    let elsewhere = to("example.org", Method::POST, Some("k"), "tea");
    assert_eq!(text(service.call(elsewhere).await).await.1, "2 tea");
    let mut encoded = post("k", "tea");
    encoded
        .head
        .headers
        .insert(HeaderName::CONTENT_ENCODING, HeaderValue::from_static("a"));
    assert_eq!(title(service.call(encoded).await).await, expected);
    let same = to("EXAMPLE.com", Method::POST, Some("k"), "tea");
    assert_eq!(text(service.call(same).await).await.1, "1 tea");
}

#[tokio::test]
async fn requests_without_a_usable_key() {
    let (calls, service) = counting(201);
    let documented = keys().documentation(Documentation::new(DOCS).unwrap());
    let service = Idempotent::new(
        documented.accept_if(IdempotencyKey::is_uuid).required(),
        anyone,
        service,
    );
    let keyless = || to("example.com", Method::POST, None, "tea");
    let missing = service.call(keyless()).await;
    assert_eq!(
        missing.headers().get(HeaderName::LINK).unwrap(),
        "<https://api.example.com/docs/idempotency>; rel=\"describedby\"; type=\"text/html\""
    );
    assert_eq!(
        title(missing).await,
        (400, "Idempotency-Key is missing".into())
    );

    let invalid = (400, "Idempotency-Key is invalid".into());
    assert_eq!(title(service.call(post("k", "tea")).await).await, invalid);
    let mut unquoted = keyless();
    unquoted.head.headers.insert(
        HeaderName::IDEMPOTENCY_KEY,
        HeaderValue::from_static("8e03978e-40d5-43e8-bc93-6894a57f9324"),
    );
    assert_eq!(title(service.call(unquoted).await).await, invalid);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // GET needs no key, and a key on it means nothing.
    for n in 1..=2 {
        let get = to("example.com", Method::GET, Some("k"), "");
        assert_eq!(text(service.call(get).await).await, (201, format!("{n} ")));
    }

    // Optional keys.
    let (_, service) = counting(201);
    let service = Idempotent::new(keys(), anyone, service);
    for n in 1..=2 {
        let answer = service.call(keyless()).await;
        assert_eq!(text(answer).await, (201, format!("{n} tea")));
    }
    for empty_or_long in ["", &"x".repeat(256)] {
        let response = service.call(post(empty_or_long, "tea")).await;
        assert_eq!(title(response).await, invalid);
    }
}

#[tokio::test]
async fn every_client_has_its_own_keys() {
    let calls = Arc::new(AtomicUsize::new(0));
    let service = Idempotent::authenticated(
        keys(),
        |user: &String| user.clone(),
        move |_request: Request<Body>, user: String| {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            async move { answer(201, format!("{n} {user}")) }
        },
    );
    let call = |user: &str| service.call(post("k", "tea"), user.to_owned());
    assert_eq!(text(call("ann").await).await.1, "1 ann");
    assert_eq!(text(call("bob").await).await.1, "2 bob");
    assert_eq!(text(call("ann").await).await.1, "1 ann");
}

/// Refused requests can be corrected and sent again; failures may have had
/// an effect.
#[tokio::test]
async fn which_responses_are_kept() {
    for (status, kept) in [
        (200, true),
        (303, true),
        (500, true),
        (502, true),
        (503, false),
        (400, false),
        (401, false),
        (409, false),
        (429, false),
    ] {
        let (calls, service) = counting(status);
        let service = Idempotent::new(keys(), anyone, service);
        for _ in 0..2 {
            assert_eq!(service.call(post("k", "x")).await.status().as_u16(), status);
        }
        let expected = if kept { 1 } else { 2 };
        assert_eq!(calls.load(Ordering::SeqCst), expected, "{status}");
    }
    let (calls, service) = counting(500);
    let never = keys().keep_if(|head| head.status.is_success());
    let service = Idempotent::new(never, anyone, service);
    for _ in 0..2 {
        service.call(post("k", "x")).await;
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

/// The client gives up while the service works, over a real connection.
#[tokio::test]
async fn the_service_goes_on_without_the_client() {
    let (started, go_on) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let service = {
        let (started, go_on, calls) = (started.clone(), go_on.clone(), calls.clone());
        move |_request: Request<Body>| {
            let (started, go_on) = (started.clone(), go_on.clone());
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                started.notify_one();
                go_on.notified().await;
                answer(201, format!("order {n}"))
            }
        }
    };
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap().to_string();
    tokio::spawn(server.serve(Idempotent::new(keys(), anyone, service)));
    let request = || to(&addr, Method::POST, Some("k"), "tea");

    let client = Client::new();
    let abandoned = tokio::spawn({
        let (client, request) = (client.clone(), request());
        async move { client.request(request).await }
    });
    started.notified().await;
    let concurrent = client.request(request()).await.unwrap();
    assert_eq!(
        title(concurrent).await,
        (
            409,
            "A request is outstanding for this Idempotency-Key".into()
        )
    );
    abandoned.abort();
    let _ = abandoned.await;
    // The server gets to see that the connection closed.
    tokio::time::sleep(Duration::from_millis(50)).await;
    go_on.notify_one();
    let response = loop {
        let response = client.request(request()).await.unwrap();
        if response.status() != StatusCode::CONFLICT {
            break response;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    assert_eq!(text(response).await, (201, "order 1".into()));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_service_that_panics_is_not_run_again() {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let service = Idempotent::new(keys(), anyone, move |_request: Request<Body>| {
        seen.fetch_add(1, Ordering::SeqCst);
        async { panic!("half way (expected by this test)") }
    });
    for _ in 0..2 {
        let response = service.call(post("k", "tea")).await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// A streamed body of `pieces`, with a trailer, or cut off.
fn streamed(pieces: usize, whole: bool) -> Body {
    let (mut sender, body) = Body::channel(1);
    tokio::spawn(async move {
        for _ in 0..pieces {
            if sender.send_data("0123456789").await.is_err() {
                return;
            }
        }
        if whole {
            let mut trailers = HeaderMap::new();
            trailers.append(
                HeaderName::from_static("x-end"),
                HeaderValue::from_static("1"),
            );
            let _ = sender.send_trailers(trailers).await;
        }
    });
    body
}

async fn read(mut body: Body) -> (usize, bool, Option<HeaderMap>) {
    let mut length = 0;
    while let Some(data) = body.data().await {
        match data {
            Ok(data) => length += data.len(),
            Err(_) => return (length, false, None),
        }
    }
    (length, true, body.trailers().cloned())
}

#[tokio::test]
async fn streamed_responses() {
    // Pieces, whether they arrive whole, whether they are kept.
    for (pieces, whole, kept) in [(5, true, true), (12, true, false), (5, false, false)] {
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let service = Idempotent::new(
            keys().max_response(100),
            anyone,
            move |_request: Request<Body>| {
                seen.fetch_add(1, Ordering::SeqCst);
                async move { answer(200, streamed(pieces, whole)) }
            },
        );
        let first = service.call(post("k", "tea")).await;
        let (length, complete, trailers) = read(first.body).await;
        assert_eq!((length, complete), (pieces * 10, whole));
        assert_eq!(trailers.is_some_and(|t| t.contains("x-end")), whole);

        let again = service.call(post("k", "tea")).await;
        if kept {
            assert_eq!(again.status(), StatusCode::OK);
            let (length, _, trailers) = read(again.body).await;
            assert_eq!(length, 50);
            assert!(trailers.unwrap().contains("x-end"));
        } else {
            let (status, body) = text(again).await;
            assert_eq!(status, 500);
            assert!(body.contains("was processed"), "{body}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn large_and_broken_requests_do_nothing() {
    let (calls, service) = counting(201);
    let service = Idempotent::new(keys().max_request(45), anyone, service);
    let mut statuses = Vec::new();
    for body in [
        Body::from("x".repeat(46)),
        streamed(5, true),
        streamed(4, false),
    ] {
        statuses.push(service.call(post("k", body)).await.status().as_u16());
    }
    assert_eq!(statuses, [413, 413, 400]);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // The key is still free.
    let response = service.call(post("k", streamed(4, true))).await;
    assert_eq!(response.status().as_u16(), 201);
}

#[tokio::test]
async fn other_fingerprints() {
    let (_, service) = counting(201);
    let first_byte = keys().fingerprint(|_, content| content[..1].to_vec());
    let service = Idempotent::new(first_byte, anyone, service);
    assert_eq!(text(service.call(post("k", "tea")).await).await.1, "1 tea");
    assert_eq!(text(service.call(post("k", "tee")).await).await.1, "1 tea");
    assert_eq!(service.call(post("k", "milk")).await.status().as_u16(), 422);

    let (_, service) = counting(201);
    let service = Idempotent::new(keys().without_fingerprint(), anyone, service);
    assert_eq!(text(service.call(post("k", "tea")).await).await.1, "1 tea");
    assert_eq!(text(service.call(post("k", "milk")).await).await.1, "1 tea");
}

#[tokio::test]
async fn other_methods_can_use_keys() {
    let (calls, service) = counting(200);
    let deletes = keys().key_use(|head| match head.method {
        Method::DELETE => KeyUse::Required,
        _ => KeyUse::Ignored,
    });
    let service = Idempotent::new(deletes, anyone, service);
    for _ in 0..2 {
        let delete = to("example.com", Method::DELETE, Some("k"), "");
        assert_eq!(text(service.call(delete).await).await.1, "1 ");
    }
    service.call(post("k", "tea")).await;
    service.call(post("k", "tea")).await;
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test(start_paused = true)]
async fn keys_expire_and_run_out() {
    let mut limits = Limits::default();
    limits.lifetime = Duration::from_secs(60);
    limits.max_keys = 3;
    limits.max_client_keys = 2;
    let (_, service) = counting(201);
    let service = Idempotent::new(
        keys().limits(limits),
        |request: &Request<Body>| {
            let user = request.head.headers.get("x-user");
            user.map_or(Vec::new(), |user| user.as_bytes().to_vec())
        },
        service,
    );
    let call = |user: &'static str, key: &'static str| {
        let mut request = post(key, "tea");
        request.head.headers.insert(
            HeaderName::from_static("x-user"),
            HeaderValue::from_static(user),
        );
        service.call(request)
    };
    assert_eq!(call("ann", "1").await.status().as_u16(), 201);
    tokio::time::advance(Duration::from_secs(20)).await;
    assert_eq!(call("ann", "2").await.status().as_u16(), 201);
    let full = call("ann", "3").await;
    assert_eq!(full.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after = full.headers().get(HeaderName::RETRY_AFTER).unwrap();
    assert!(matches!(retry_after.to_str().unwrap(), "40" | "41"));
    assert_eq!(call("bob", "1").await.status().as_u16(), 201);
    let full = call("bob", "2").await;
    assert_eq!(full.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(text(call("ann", "1").await).await.1, "1 tea");

    tokio::time::advance(Duration::from_secs(41)).await;
    assert_eq!(text(call("ann", "3").await).await.1, "4 tea");
    assert_eq!(text(call("ann", "2").await).await.1, "2 tea");
}

/// Path, query and key are looked up as they are, wherever they meet.
#[tokio::test]
async fn a_key_belongs_to_the_whole_target() {
    let (_, service) = counting(201);
    let service = Idempotent::new(keys(), anyone, service);
    let call = |target: &str, key: &str| {
        let uri = Uri::from_bytes(format!("http://example.com{target}").as_bytes()).unwrap();
        let mut request = post(key, "tea");
        request.head = RequestHead {
            headers: request.head.headers,
            ..RequestHead::from_uri(Method::POST, uri)
        };
        service.call(request)
    };
    let targets = [
        ("/a", "bc"),
        ("/ab", "c"),
        ("/a?b", "c"),
        ("/a?b=1", "c"),
        ("/a", "c"),
    ];
    for _ in 0..2 {
        for (n, (target, key)) in targets.iter().enumerate() {
            let (_, body) = text(call(target, key).await).await;
            assert_eq!(body, format!("{} tea", n + 1), "{target} {key}");
        }
    }
}

/// The pieces of the fingerprint do not run into each other.
#[tokio::test]
async fn a_fingerprint_keeps_its_pieces_apart() {
    let (_, service) = counting(201);
    let service = Idempotent::new(keys(), anyone, service);
    let typed = |media_type, content: &'static str| {
        let mut request = post("k", content);
        let value = HeaderValue::from_static(media_type);
        request.head.headers.insert(HeaderName::CONTENT_TYPE, value);
        service.call(request)
    };
    assert_eq!(typed("a/b", "cd").await.status().as_u16(), 201);
    assert_eq!(typed("a/bc", "d").await.status().as_u16(), 422);
}

#[tokio::test]
async fn responses_beyond_the_share_of_a_client_are_not_kept() {
    let mut limits = Limits::default();
    // For the fields and content of one response.
    limits.max_client_bytes = 90;
    let (calls, service) = counting(201);
    let service = Idempotent::new(keys().limits(limits), anyone, service);
    let content = "x".repeat(60);
    for key in ["1", "2"] {
        // The client gets both.
        let first = service.call(post(key, content.clone())).await;
        assert_eq!(first.status().as_u16(), 201);
    }
    let again = service.call(post("1", content.clone())).await;
    assert_eq!(again.status().as_u16(), 201);
    let (status, body) = text(service.call(post("2", content)).await).await;
    assert_eq!(status, 500);
    assert!(body.contains("was processed"), "{body}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

/// Requests go on without their clients, so only the limits bound them.
#[tokio::test(start_paused = true)]
async fn requests_in_progress_are_limited() {
    let mut limits = Limits::default();
    limits.max_client_in_progress = 2;
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let service = Idempotent::new(
        keys()
            .limits(limits)
            .max_processing(Duration::from_secs(60)),
        anyone,
        move |_request: Request<Body>| {
            seen.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<Response<Body>>()
        },
    );
    for key in ["1", "2"] {
        let call = service.call(post(key, "tea"));
        // The client goes away.
        assert!(
            tokio::time::timeout(Duration::from_secs(1), call)
                .await
                .is_err()
        );
    }
    let full = service.call(post("3", "tea")).await;
    assert_eq!(full.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(!full.headers().contains(HeaderName::RETRY_AFTER));
    assert_eq!(service.call(post("1", "tea")).await.status().as_u16(), 409);

    // The service has a minute, which nobody waits for.
    tokio::time::sleep(Duration::from_secs(60)).await;
    let (status, body) = text(service.call(post("1", "tea")).await).await;
    assert_eq!(status, 500);
    assert!(body.contains("was processed"), "{body}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    // One that waits gets an answer then.
    let late = service.call(post("3", "tea")).await;
    assert_eq!(late.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn a_protocol_switch_happens_once() {
    let (calls, service) = counting(101);
    let service = Idempotent::new(keys(), anyone, service);
    assert_eq!(service.call(post("k", "")).await.status().as_u16(), 101);
    assert_eq!(service.call(post("k", "")).await.status().as_u16(), 500);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// What else the server gives with a request arrives, too.
#[tokio::test]
async fn interim_responses_of_a_request_with_a_key() {
    let service = |request: Request<Body>| async move {
        let informational = Informational::for_request(&request).unwrap();
        let hints = ResponseHead::new(StatusCode::EARLY_HINTS);
        informational.send(hints).await.unwrap();
        answer(201, "hinted")
    };
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap().to_string();
    tokio::spawn(server.serve(Idempotent::new(keys(), anyone, service)));
    let interim = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&interim);
    let request = to(&address, Method::POST, Some("k"), "tea");
    let response = Client::new()
        .request_with_informational(request, move |head| {
            assert_eq!(head.status, StatusCode::EARLY_HINTS);
            seen.fetch_add(1, Ordering::SeqCst);
        })
        .await
        .unwrap();
    assert_eq!(text(response).await, (201, "hinted".into()));
    assert_eq!(interim.load(Ordering::SeqCst), 1);
}

/// Nothing is left of a response that is too large to keep and stalls, once
/// its client is gone.
#[tokio::test]
async fn a_stalled_response_ends_with_its_client() {
    let (gone, producer_ended) = tokio::sync::oneshot::channel();
    let gone = std::sync::Mutex::new(Some(gone));
    let service = Idempotent::new(
        keys().max_response(5),
        anyone,
        move |_request: Request<Body>| {
            let gone = gone.lock().unwrap().take();
            let (mut sender, body) = Body::channel(1);
            tokio::spawn(async move {
                sender.send_data("0123456789").await.unwrap();
                while !sender.is_closed() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                gone.unwrap().send(()).unwrap();
            });
            async move { answer(200, body) }
        },
    );
    let mut response = service.call(post("k", "tea")).await;
    assert_eq!(response.body.data().await.unwrap().unwrap(), b"0123456789");
    drop(response);
    tokio::time::timeout(Duration::from_secs(10), producer_ended)
        .await
        .unwrap()
        .unwrap();
}
