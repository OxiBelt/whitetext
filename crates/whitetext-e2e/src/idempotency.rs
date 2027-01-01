//! The `Idempotency-Key` scenarios
//! (draft-ietf-httpapi-idempotency-key-header-09) of the drafts server and
//! client ([`crate::drafts`]).
//!
//! `POST /orders` places an order and answers 201 with `order <n> of
//! <content> for <account>`, where `n` counts how often that order was
//! placed: 1, unless a retry was processed again. It needs an
//! `Idempotency-Key` that is a UUID, which belongs to the account of the
//! `X-Account` field (these scenarios have no authentication). An order
//! whose content starts with `slow` takes [`SLOW`].

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use whitetext::client::Client;
use whitetext::idempotency::{Documentation, IdempotencyKey, RetryPolicy, random_key};
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::server::{IdempotencyKeys, Idempotent, Service};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

pub(crate) const PATH: &str = "/orders";
/// How long a slow order takes: longer than the client waits for a try.
const SLOW: Duration = Duration::from_millis(1500);
const DOCUMENTATION: &str = "https://api.example.com/docs/idempotency";
const ACCOUNT: HeaderName = HeaderName::from_static("x-account");
const MAX_ORDER: usize = 1024;

type Failure = String;

fn account(head: &RequestHead) -> String {
    let account = head.headers.get(ACCOUNT).map(HeaderValue::as_bytes);
    String::from_utf8_lossy(account.unwrap_or(b"nobody")).into_owned()
}

/// The service of [`PATH`].
pub(crate) fn orders() -> Result<impl Service, Failure> {
    let keys = IdempotencyKeys::new(provider())
        .map_err(|error| format!("no key for fingerprints: {error}"))?
        .documentation(
            Documentation::new(DOCUMENTATION)
                .map_err(|error| format!("{DOCUMENTATION}: {error}"))?,
        )
        .accept_if(IdempotencyKey::is_uuid)
        .required();
    Ok(Idempotent::new(
        keys,
        |request: &Request<Body>| account(&request.head),
        place,
    ))
}

async fn place(request: Request<Body>) -> Response<Body> {
    static PLACED: OnceLock<Mutex<BTreeMap<String, u32>>> = OnceLock::new();
    let (head, body) = request.into_parts();
    let Ok(content) = body.collect_limited(MAX_ORDER).await else {
        return Response::new(ResponseHead::new(StatusCode::BAD_REQUEST), Body::empty());
    };
    let content = String::from_utf8_lossy(&content).into_owned();
    if content.starts_with("slow") {
        tokio::time::sleep(SLOW).await;
    }
    let order = format!("{content} for {}", account(&head));
    let n = {
        let placed = PLACED.get_or_init(Mutex::default);
        let mut placed = placed.lock().unwrap_or_else(PoisonError::into_inner);
        let n = placed.entry(order.clone()).or_default();
        *n += 1;
        *n
    };
    eprintln!("order {n} of {order}");
    let mut head = ResponseHead::new(StatusCode::CREATED);
    head.headers.insert(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    Response::new(head, Body::from(format!("order {n} of {order}\n")))
}

/// Places a slow order, giving up each try before the order is placed: the
/// server goes on with the first try, tells the next ones to wait and then
/// answers with what the first one did. Its key then works for this order
/// only.
pub(crate) async fn client(client: &Client, base: &str) -> Result<(), Failure> {
    let url = format!("{base}{PATH}");
    let uri = Uri::from_bytes(url.as_bytes()).map_err(|_| format!("invalid URL {url}"))?;
    let key = random_key().map_err(|error| format!("no random key: {error}"))?;
    // Its own order on every run and through every proxy.
    let order = format!("slow {}", key.as_str());
    let mut policy = RetryPolicy::default();
    policy.timeout = Some(SLOW / 3);
    policy.delay = Duration::from_millis(200);
    policy.max_delay = SLOW;
    policy.max_retries = 8;
    let expected = format!("order 1 of {order} for whitetext\n");
    for (content, status, body) in [
        (order.as_str(), StatusCode::CREATED, Some(&expected)),
        (order.as_str(), StatusCode::CREATED, Some(&expected)),
        ("another", StatusCode::UNPROCESSABLE_CONTENT, None),
    ] {
        let mut head = RequestHead::from_uri(Method::POST, uri.clone());
        head.headers
            .insert(ACCOUNT, HeaderValue::from_static("whitetext"));
        key.apply(&mut head.headers);
        let request = Request::new(head, Body::from(content.to_owned()));
        let response = client
            .request_idempotent(request, &policy)
            .await
            .map_err(|error| format!("request failed: {error}"))?;
        let (got, content) = (response.status(), response.body);
        let content = content
            .collect_limited(MAX_ORDER)
            .await
            .map_err(|error| format!("cannot read the body: {error}"))?;
        let content = String::from_utf8_lossy(&content);
        if got != status || body.is_some_and(|body| *body != content) {
            return Err(format!("{got} {content:?}, expected {status} {body:?}"));
        }
    }
    Ok(())
}
