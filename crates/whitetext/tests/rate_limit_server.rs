//! `server::RateLimit`: quotas that a server enforces and advertises
//! (draft-ietf-httpapi-ratelimit-headers-12).

#![cfg(all(feature = "h1", feature = "ratelimit"))]
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use whitetext::client::Client;
use whitetext::problem_details::ProblemDetails;
use whitetext::ratelimit::{InvalidField, METHOD, Problem, QuotaPolicy, QuotaUnit, USER_ID};
use whitetext::server::{QuotaRule, RateLimit, Server, Service};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

const USER: HeaderName = HeaderName::from_static("x-user");
const FIELDS: [HeaderName; 3] = [
    HeaderName::RATELIMIT_POLICY,
    HeaderName::RATELIMIT,
    HeaderName::RATELIMIT_PARTITION,
];

fn rule(name: &str, quota: u64, window: u64) -> QuotaRule {
    let policy = QuotaPolicy::new(name, quota).unwrap();
    QuotaRule::new(policy.with_window(window)).unwrap()
}

fn user(request: &Request<Body>) -> Option<String> {
    let user = request.headers().get(USER)?;
    String::from_utf8(user.as_bytes().to_vec()).ok()
}

fn request(method: Method, path: &str, user: &str) -> Request<Body> {
    let uri = Uri::from_bytes(format!("http://a.example{path}").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(method, uri);
    if !user.is_empty() {
        let user = HeaderValue::from_bytes(user.as_bytes()).unwrap();
        head.headers.append(USER, user);
    }
    Request::new(head, Body::empty())
}

/// Answers with the status that is the path, or 200.
fn service() -> impl Service + Clone {
    |request: Request<Body>| async move {
        let path = request.head.path.unwrap();
        let status = path.path()[1..].parse().unwrap_or(200);
        let head = ResponseHead::new(StatusCode::from_u16(status).unwrap());
        Response::new(head, Body::empty())
    }
}

/// The status and the fields of a response, without those it lacks.
fn summary(response: &Response<Body>) -> (u16, Vec<String>) {
    let fields = FIELDS
        .into_iter()
        .flat_map(|name| response.headers().get_all(name));
    let fields = fields.map(|v| String::from_utf8(v.as_bytes().to_vec()).unwrap());
    (response.status().as_u16(), fields.collect())
}

async fn get(service: &impl Service, path: &str, user: &str) -> (u16, Vec<String>) {
    summary(&service.call(request(Method::GET, path, user)).await)
}

#[tokio::test(start_paused = true)]
async fn enforces_every_rule_or_none() {
    let rules = [rule("burst", 2, 10), rule("daily", 3, 86_400)];
    let service = RateLimit::new(service(), rules).unwrap();
    let policy = "\"burst\";q=2;w=10, \"daily\";q=3;w=86400";
    assert_eq!(
        get(&service, "/", "").await,
        (
            200,
            vec![
                policy.into(),
                "\"burst\";a=1;w=5;c=1, \"daily\";a=2;w=57600;c=1".into()
            ]
        )
    );
    assert_eq!(get(&service, "/404", "").await.0, 404);
    let response = service.call(request(Method::GET, "/", "")).await;
    assert_eq!(
        summary(&response),
        (
            429,
            vec!["\"burst\";q=2;w=10".into(), "\"burst\";a=0;w=5;c=1".into()]
        )
    );
    assert_eq!(
        response.headers().get(HeaderName::RETRY_AFTER).unwrap(),
        "5"
    );
    assert_eq!(
        response.headers().get(HeaderName::CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );
    let body = response.body.collect().await.unwrap();
    let problem = ProblemDetails::parse(&body).unwrap();
    assert_eq!(Problem::of(&problem), Some(Problem::QuotaExceeded));
    let violated = Problem::violated_policies(&problem);
    assert_eq!(violated.len(), 1);
    assert_eq!(violated[0], "burst");

    // The refused request did not count for the day.
    tokio::time::advance(Duration::from_secs(5)).await;
    assert_eq!(get(&service, "/", "").await.0, 200);
    tokio::time::advance(Duration::from_secs(5)).await;
    let (status, fields) = get(&service, "/", "").await;
    assert_eq!((status, &*fields[0]), (429, "\"daily\";q=3;w=86400"));
}

#[tokio::test(start_paused = true)]
async fn redirects_say_nothing() {
    let service = RateLimit::new(service(), [rule("a", 2, 10)]).unwrap();
    for path in ["/301", "/304"] {
        assert!(get(&service, path, "").await.1.is_empty());
    }
    // They count, though.
    assert_eq!(get(&service, "/", "").await.0, 429);
}

#[tokio::test(start_paused = true)]
async fn partitions() {
    let rule = rule("api", 1, 60).per(USER_ID, user).unwrap();
    let service = RateLimit::new(service(), [rule.per_method().unwrap()]).unwrap();
    // The example of §4.2, but for the quota.
    let (status, fields) = get(&service, "/", "alice").await;
    assert_eq!(status, 200);
    assert_eq!(fields[1], "\"api\";a=0;w=60;pk=:R0VUH2FsaWNl:;c=1");
    assert_eq!(fields[2], "\"api\";method;user_id");
    assert_eq!(get(&service, "/", "alice").await.0, 429);
    let post = service.call(request(Method::POST, "/", "alice")).await;
    assert_eq!(post.status(), 200);
    assert_eq!(get(&service, "/", "bob").await.0, 200);
    // Requests without a user share one quota, and get no key.
    let (status, fields) = get(&service, "/", "").await;
    assert_eq!((status, &*fields[1]), (200, "\"api\";a=0;w=60;c=1"));
    assert_eq!(get(&service, "/", "").await.0, 429);
    // Long values are told apart, but not told.
    let (long, other) = ("a".repeat(300), format!("{}b", "a".repeat(299)));
    let (status, fields) = get(&service, "/", &long).await;
    assert_eq!((status, &*fields[1]), (200, "\"api\";a=0;w=60;c=1"));
    assert_eq!(get(&service, "/", &long).await.0, 429);
    assert_eq!(get(&service, "/", &other).await.0, 200);
}

#[tokio::test(start_paused = true)]
async fn methods_that_clients_make_up_share_a_quota() {
    let api = rule("api", 1, 60).per_method().unwrap();
    let service = RateLimit::new(service(), [api]).unwrap();
    let mut allowed = 0;
    for i in 0..9 {
        let method = Method::from_bytes(format!("X{i}").as_bytes()).unwrap();
        let response = service.call(request(method, "/", "")).await;
        if response.status() == StatusCode::OK {
            allowed += 1;
            let limit = response.headers().get(HeaderName::RATELIMIT).unwrap();
            assert_eq!(limit, "\"api\";a=0;w=60;c=1");
        }
    }
    assert_eq!(allowed, 1);
    // The last of the two calls counts.
    let gets = rule("api", 1, 60).only_method(Method::GET).unwrap();
    let method = |request: &Request<Body>| Some(request.method().as_str().to_owned());
    let service = RateLimit::new(self::service(), [gets.per(METHOD, method).unwrap()]).unwrap();
    for method in [Method::GET, Method::POST] {
        let response = service.call(request(method, "/", "")).await;
        assert_eq!(summary(&response).1.len(), 3);
    }
}

#[tokio::test(start_paused = true)]
async fn tells_what_is_left_when_the_response_is_made() {
    let slow = |request: Request<Body>| async move {
        if request.head.path.unwrap().path() == "/slow" {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        Response::new(ResponseHead::new(StatusCode::OK), Body::empty())
    };
    let service = RateLimit::new(slow, [rule("a", 10, 3600)]).unwrap();
    let (response, ()) = tokio::join!(get(&service, "/slow", ""), async {
        for _ in 0..9 {
            assert_eq!(get(&service, "/", "").await.0, 200);
        }
    });
    assert_eq!(response.1[1], "\"a\";a=0;w=355;c=1");
}

#[tokio::test(start_paused = true)]
async fn hidden_keys_conditions_and_methods() {
    let search = |request: &Request<Body>| {
        let path = request.head.path.as_ref();
        path.is_some_and(|path| path.path() == "/search")
    };
    let rules = [
        rule("reads", 9, 60).only_method(Method::GET).unwrap(),
        rule("search", 1, 60)
            .when(search)
            .per_hidden(|request| user(request).map(String::into_bytes)),
    ];
    let service = RateLimit::new(service(), rules).unwrap();
    let post = service.call(request(Method::POST, "/", "")).await;
    assert_eq!(summary(&post), (200, vec![]));
    let (_, fields) = get(&service, "/", "").await;
    assert_eq!(
        fields,
        [
            "\"reads\";q=9;w=60",
            "\"reads\";a=8;w=54;pk=:R0VU:;c=1",
            "\"reads\";method=GET"
        ]
    );
    let (status, fields) = get(&service, "/search", "alice").await;
    assert_eq!(status, 200);
    assert_eq!(
        fields[1],
        "\"reads\";a=7;w=47;pk=:R0VU:;c=1, \"search\";a=0;w=60;c=1"
    );
    assert_eq!(get(&service, "/search", "alice").await.0, 429);
    assert_eq!(get(&service, "/search", "bob").await.0, 200);
}

#[tokio::test(start_paused = true)]
async fn costs_in_bytes_and_hidden_quotas() {
    let policy = QuotaPolicy::new("upload", 100).unwrap().with_window(100);
    let length = |request: &Request<Body>| {
        let length = request.headers().get(HeaderName::CONTENT_LENGTH);
        let length = length.and_then(|v| std::str::from_utf8(v.as_bytes()).ok());
        length.and_then(|v| v.parse().ok()).unwrap_or(0)
    };
    let rule = QuotaRule::new(policy.with_unit(QuotaUnit::ContentBytes)).unwrap();
    let service = RateLimit::new(service(), [rule.cost(length)]).unwrap();
    let post = |length| {
        let mut request = request(Method::POST, "/", "");
        let length = HeaderValue::from_u64(length);
        request
            .headers_mut()
            .append(HeaderName::CONTENT_LENGTH, length);
        request
    };
    let (status, fields) = summary(&service.call(post(70)).await);
    assert_eq!(status, 200);
    assert_eq!(fields[0], "\"upload\";q=100;qu=\"content-bytes\";w=100");
    assert_eq!(fields[1], "\"upload\";a=30;w=30;c=70");
    // The clones share the quota.
    let hidden = service.clone().hide_quotas();
    assert_eq!(summary(&hidden.call(post(10)).await), (200, vec![]));
    let refused = hidden.call(post(50)).await;
    assert_eq!(summary(&refused), (429, vec![]));
    assert_eq!(
        refused.headers().get(HeaderName::RETRY_AFTER).unwrap(),
        "30"
    );
    let body = refused.body.collect().await.unwrap();
    assert!(!String::from_utf8(body.to_vec()).unwrap().contains("upload"));
}

#[test]
fn rules_need_names_of_their_own() {
    let twice = RateLimit::new(service(), [rule("a", 1, 1), rule("A", 2, 2)]);
    assert_eq!(twice.err(), Some(InvalidField::RepeatedPolicy));
    assert_eq!(
        RateLimit::new(service(), []).err(),
        Some(InvalidField::Empty)
    );
}

#[tokio::test]
async fn over_the_network() {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", server.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let service = move |_request: Request<Body>| {
        seen.fetch_add(1, Ordering::SeqCst);
        async { Response::new(ResponseHead::new(StatusCode::OK), Body::from("ok")) }
    };
    let service = RateLimit::new(service, [rule("day", 5, 86_400)]).unwrap();
    tokio::spawn(server.serve(service));
    let client = Client::new();
    let requests = (0..20).map(|_| {
        let (client, url) = (client.clone(), url.clone());
        tokio::spawn(async move { client.get(&url).await.unwrap().status() })
    });
    let mut allowed = 0;
    for request in requests.collect::<Vec<_>>() {
        allowed += usize::from(request.await.unwrap() == StatusCode::OK);
    }
    assert_eq!((allowed, calls.load(Ordering::SeqCst)), (5, 5));
}
