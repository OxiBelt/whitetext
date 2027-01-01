//! `client::RateLimits`: requests that keep to the quotas that servers
//! report (draft-ietf-httpapi-ratelimit-headers-12).

#![cfg(all(feature = "h1", feature = "ratelimit"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use whitetext::client::{Client, RateLimits};
use whitetext::date::HttpDate;
use whitetext::ratelimit::{Admission, QuotaPolicy, QuotaTracker, USER_ID};
use whitetext::server::{QuotaRule, RateLimit, Server, Service};
use whitetext::{
    Body, Error, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response,
    ResponseHead, StatusCode, Uri,
};

const SECOND: Duration = Duration::from_secs(1);

/// The path of each request that a server got.
type Log = Arc<Mutex<Vec<String>>>;

/// Starts `service` and returns its base URI.
async fn start(service: impl Service) -> String {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", server.local_addr().unwrap());
    tokio::spawn(server.serve(service));
    base
}

/// A service that answers with the fields that the query names, and a
/// status, `<status>&<name>=<value>...`, `+` for a space; `/slow` after
/// half a second.
fn scripted(log: &Log) -> impl Service + use<> {
    let log = Arc::clone(log);
    move |request: Request<Body>| {
        let path = request.head.path.unwrap();
        log.lock().unwrap().push(path.path().into());
        async move {
            if path.path() == "/slow" {
                tokio::time::sleep(SECOND / 2).await;
            }
            let mut parts = path.query().unwrap_or("200").split('&');
            let status = parts.next().unwrap().parse().unwrap();
            let mut head = ResponseHead::new(StatusCode::from_u16(status).unwrap());
            for (name, value) in parts.map(|part| part.split_once('=').unwrap()) {
                let value = value.replace('+', " ").into_bytes();
                head.headers.append(
                    HeaderName::from_bytes(name.as_bytes()).unwrap(),
                    HeaderValue::from_vec(value).unwrap(),
                );
            }
            Response::new(head, Body::empty())
        }
    }
}

fn client(limits: &RateLimits) -> Client {
    Client::builder().rate_limits(limits.clone()).build()
}

async fn status(client: &Client, url: &str) -> Result<u16, Error> {
    let response = client.get(url).await?;
    Ok(response.status().as_u16())
}

/// The wait that a request was refused for, in seconds, rounded up.
async fn refused(client: &Client, url: &str) -> u64 {
    match status(client, url).await.unwrap_err().kind() {
        ErrorKind::RateLimited(wait) => wait.as_secs_f64().ceil() as u64,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn requests_over_a_quota_are_not_sent() {
    let log = Log::default();
    let base = start(scripted(&log)).await;
    let limits = RateLimits::new().max_wait(SECOND);
    let client = client(&limits);
    let url = format!("{base}/a?200&ratelimit=\"day\";a=1;w=500");
    assert_eq!(status(&client, &url).await.unwrap(), 200);
    let last = format!("{base}/b?200&ratelimit=\"day\";a=0;w=400");
    assert_eq!(status(&client, &last).await.unwrap(), 200);
    assert_eq!(refused(&client, &url).await, 400);
    assert_eq!(*log.lock().unwrap(), ["/a", "/b"]);
    // What is known is there to see, and to forget.
    let now = limits.now();
    let known: Vec<_> = (limits.lock().limits(&base, now))
        .map(|(name, left, _)| (name.unwrap().to_string(), left))
        .collect();
    assert_eq!(known, [("day".to_owned(), 0)]);
    limits.lock().remove(&base);
    assert_eq!(status(&client, &url).await.unwrap(), 200);

    // Another server has quotas of its own, and a client without
    // `rate_limits` does not care.
    let other = start(scripted(&log)).await;
    assert_eq!(status(&client, &format!("{other}/c")).await.unwrap(), 200);
    status(&client, &last).await.unwrap();
    assert_eq!(status(&Client::new(), &url).await.unwrap(), 200);
}

#[tokio::test]
async fn retry_after_holds_requests_back() {
    let log = Log::default();
    let base = start(scripted(&log)).await;
    let client = client(&RateLimits::new());
    let started = Instant::now();
    // The 429 is the application's to deal with.
    let url = format!("{base}/a?429&retry-after=1&ratelimit=x;a=5;w=300");
    assert_eq!(status(&client, &url).await.unwrap(), 429);
    assert_eq!(status(&client, &format!("{base}/b")).await.unwrap(), 200);
    assert!(started.elapsed() >= SECOND);
    let url = format!("{base}/a?503&retry-after=100");
    assert_eq!(status(&client, &url).await.unwrap(), 503);
    assert_eq!(refused(&client, &url).await, 100);
}

#[tokio::test]
async fn a_response_ends_the_wait_of_others() {
    let log = Log::default();
    let base = start(scripted(&log)).await;
    let client = client(&RateLimits::new());
    let url = format!("{base}/a?200&ratelimit=x;a=1;w=300");
    status(&client, &url).await.unwrap();
    let started = Instant::now();
    let slow = format!("{base}/slow?200&ratelimit=x;a=9;w=300");
    let (first, second) = tokio::join!(status(&client, &slow), async {
        tokio::time::sleep(SECOND / 10).await;
        status(&client, &url).await
    });
    assert_eq!((first.unwrap(), second.unwrap()), (200, 200));
    assert!(started.elapsed() >= SECOND / 2);
    assert_eq!(*log.lock().unwrap(), ["/a", "/slow", "/a"]);
}

#[tokio::test]
async fn a_request_that_is_given_up_counts() {
    let base = start(scripted(&Log::default())).await;
    let client = client(&RateLimits::new().max_wait(SECOND));
    let url = format!("{base}/a?200&ratelimit=x;a=1;w=300");
    status(&client, &url).await.unwrap();
    let slow = format!("{base}/slow");
    let given_up = tokio::time::timeout(SECOND / 10, status(&client, &slow)).await;
    assert!(given_up.is_err());
    assert_eq!(refused(&client, &url).await, 300);
}

/// After a `Retry-After` alone, one of the requests that wait finds out.
#[tokio::test]
async fn one_request_finds_out() {
    let log = Log::default();
    let base = start(scripted(&log)).await;
    let client = client(&RateLimits::new().max_wait(SECOND * 3 / 2));
    let busy = format!("{base}/slow?503&retry-after=1");
    assert_eq!(status(&client, &busy).await.unwrap(), 503);
    let requests = (0..9).map(|_| {
        let (client, busy) = (client.clone(), busy.clone());
        tokio::spawn(async move { status(&client, &busy).await.ok() })
    });
    let mut answers = Vec::new();
    for request in requests.collect::<Vec<_>>() {
        answers.extend(request.await.unwrap());
    }
    assert_eq!(answers, [503]);
    assert_eq!(log.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_request_that_was_not_sent_does_not_count() {
    // A port that nothing listens on.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let limits = RateLimits::new().max_wait(Duration::ZERO);
    let client = client(&limits);
    let now = limits.now();
    let mut head = ResponseHead::new(StatusCode::OK);
    let limit = HeaderValue::from_static("a;a=1;w=300");
    head.headers.append(HeaderName::RATELIMIT, limit);
    let Admission::Send(permit) = limits.lock().admit(&base, &Method::GET, now) else {
        panic!("no limit is known");
    };
    (limits.lock()).complete(permit, &head, now, HttpDate::UNIX_EPOCH);
    for _ in 0..3 {
        let error = status(&client, &base).await.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::Io(_)), "{error:?}");
    }
}

#[tokio::test]
async fn limits_that_are_forgotten_let_requests_go() {
    let base = start(scripted(&Log::default())).await;
    let limits = RateLimits::new();
    let client = client(&limits);
    let url = format!("{base}/a?200&ratelimit=x;a=0;w=20");
    for all in [true, false] {
        status(&client, &url).await.unwrap();
        let started = Instant::now();
        let (waited, ()) = tokio::join!(status(&client, &base), async {
            tokio::time::sleep(SECOND / 10).await;
            if all {
                limits.clear();
            } else {
                limits.forget(&base);
            }
        });
        assert_eq!(waited.unwrap(), 200);
        assert!(started.elapsed() < SECOND * 10);
    }
}

/// The wait is not part of the age of a response (RFC 9111 §4.2.3).
#[cfg(feature = "cache")]
#[tokio::test]
async fn waiting_does_not_age_responses() {
    let log = Log::default();
    let base = start(scripted(&log)).await;
    let cache = whitetext::client::MemoryCache::new(1 << 16);
    let builder = Client::builder().rate_limits(RateLimits::new());
    let client = builder.cache(cache).build();
    let url = format!("{base}/a?503&retry-after=3");
    status(&client, &url).await.unwrap();
    let url = format!("{base}/b?200&cache-control=max-age=2");
    for _ in 0..2 {
        // Stored once it is read.
        let response = client.get(&url).await.unwrap();
        response.body.collect().await.unwrap();
    }
    assert_eq!(*log.lock().unwrap(), ["/a", "/b"]);
}

#[tokio::test]
async fn scopes_and_partitions() {
    let base = start(scripted(&Log::default())).await;
    let path = |head: &RequestHead| head.path.as_ref().unwrap().path().to_owned();
    let limits = RateLimits::new().max_wait(Duration::ZERO).scope(path);
    let client_by_path = client(&limits);
    let search = format!("{base}/search?200&ratelimit=x;a=0;w=300");
    status(&client_by_path, &search).await.unwrap();
    assert_eq!(refused(&client_by_path, &search).await, 300);
    let items = format!("{base}/items");
    assert_eq!(status(&client_by_path, &items).await.unwrap(), 200);

    // `GET` and `alice`: `POST` has a quota of its own.
    let mut tracker = QuotaTracker::new();
    tracker.set_dimension(USER_ID, "alice");
    let limits = RateLimits::from_tracker(tracker).max_wait(Duration::ZERO);
    let client = client(&limits);
    let fields = "ratelimit=api;a=0;w=60;pk=:R0VUH2FsaWNl:&ratelimit-partition=api;user_id;method";
    let url = format!("{base}/?200&{fields}");
    status(&client, &url).await.unwrap();
    assert_eq!(refused(&client, &url).await, 60);
    let uri = Uri::from_bytes(items.as_bytes()).unwrap();
    let post = RequestHead::from_uri(Method::POST, uri);
    let response = client.request(Request::new(post, Body::empty())).await;
    assert_eq!(response.unwrap().status(), 200);
}

/// A client that keeps to the quotas of `server::RateLimit` is never
/// refused, however many requests it has at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keeps_to_the_quotas_of_the_server() {
    let policy = QuotaPolicy::new("burst", 10).unwrap().with_window(1);
    let service = |_request: Request<Body>| async {
        Response::new(ResponseHead::new(StatusCode::OK), Body::from("ok"))
    };
    let rule = QuotaRule::new(policy).unwrap();
    let base = start(RateLimit::new(service, [rule]).unwrap()).await;
    let client = client(&RateLimits::new());
    let started = Instant::now();
    // The first one learns of the quota.
    assert_eq!(status(&client, &base).await.unwrap(), 200);
    let requests = (0..20).map(|_| {
        let (client, base) = (client.clone(), base.clone());
        tokio::spawn(async move { status(&client, &base).await.unwrap() })
    });
    for request in requests.collect::<Vec<_>>() {
        assert_eq!(request.await.unwrap(), 200);
    }
    // 21 requests, of which 10 at once.
    assert!(started.elapsed() >= SECOND);
}
