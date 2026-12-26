//! Streaming `multipart` bodies (RFC 2046) over the client and the server.

#![cfg(feature = "multipart")]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use whitetext::multipart::{self, Limits, Reader};
use whitetext::{Body, ErrorKind, HeaderMap, HeaderName, HeaderValue};

fn fields(name: HeaderName, value: &'static str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.append(name, HeaderValue::from_static(value));
    headers
}

fn mixed(boundary: &multipart::Boundary) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::CONTENT_TYPE,
        boundary.multipart_type("mixed").unwrap(),
    );
    headers
}

/// The body of `pieces`, sent one by one.
fn body(pieces: Vec<&'static str>) -> Body {
    let (mut sender, body) = Body::channel(1);
    tokio::spawn(async move {
        for piece in pieces {
            if sender.send_data(piece).await.is_err() {
                return;
            }
        }
        sender.finish();
    });
    body
}

const TYPE: &str = "multipart/mixed; boundary=b";

fn reader(pieces: Vec<&'static str>, limits: Limits) -> Reader {
    Reader::new(
        &fields(HeaderName::CONTENT_TYPE, TYPE),
        body(pieces),
        limits,
    )
    .unwrap()
}

#[tokio::test]
async fn parts_are_sent_and_read_one_by_one() {
    let boundary = multipart::random_boundary().unwrap();
    assert_ne!(boundary, multipart::random_boundary().unwrap());
    let message = mixed(&boundary);
    let (mut sender, body) = multipart::channel(boundary, 1);
    let sending = tokio::spawn(async move {
        let error = sender.send_data("too early").await.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::BodyIncomplete));
        for name in ["one", "two", "three"] {
            let mut head = HeaderMap::new();
            head.append(HeaderName::CONTENT_LOCATION, HeaderValue::from_static(name));
            sender.part(&head).await.unwrap();
            for _ in 0..100 {
                sender.send_data(name).await.unwrap();
            }
        }
        sender.finish().await.unwrap();
    });
    let mut reader = Reader::new(&message, body, Limits::default()).unwrap();
    assert_eq!(reader.subtype(), multipart::Subtype::Mixed);

    let one = reader.next_part().await.unwrap().unwrap();
    assert_eq!(one.headers().get("content-location").unwrap(), "one");
    assert_eq!(one.collect_limited(300).await.unwrap(), b"one".repeat(100));
    // The second part is skipped after its first piece.
    let mut two = reader.next_part().await.unwrap().unwrap();
    assert!(two.data().await.unwrap().unwrap().starts_with(b"two"));
    let mut three = reader.next_part().await.unwrap().unwrap();
    assert_eq!(three.headers().get("content-location").unwrap(), "three");
    let mut data = Vec::new();
    while let Some(piece) = three.data().await {
        data.extend(piece.unwrap());
    }
    assert_eq!(data, b"three".repeat(100));
    assert!(three.data().await.is_none());
    assert!(reader.next_part().await.unwrap().is_none());
    assert!(reader.next_part().await.unwrap().is_none());
    sending.await.unwrap();
}

#[tokio::test]
async fn preamble_and_epilogue_are_skipped() {
    let pieces = vec![
        "pre\r\n-",
        "-b\r",
        "\n\r\nda",
        "ta\r\n--b",
        "--\r\nepi",
        "logue",
    ];
    let mut reader = reader(pieces, Limits::default());
    let part = reader.next_part().await.unwrap().unwrap();
    assert!(part.headers().is_empty());
    assert_eq!(part.collect_limited(4).await.unwrap(), b"data");
    assert!(reader.next_part().await.unwrap().is_none());
}

#[tokio::test]
async fn failures_are_reported() {
    // Not multipart, no boundary, two types.
    for value in ["text/plain; boundary=b", "multipart/mixed"] {
        let headers = fields(HeaderName::CONTENT_TYPE, value);
        assert!(Reader::new(&headers, Body::empty(), Limits::default()).is_err());
    }
    let mut twice = fields(HeaderName::CONTENT_TYPE, TYPE);
    twice.append(HeaderName::CONTENT_TYPE, HeaderValue::from_static(TYPE));
    assert!(Reader::new(&twice, Body::empty(), Limits::default()).is_err());

    // A part that is cut short fails instead of ending.
    let mut cut = reader(vec!["--b\r\n\r\nda", "ta"], Limits::default());
    let part = cut.next_part().await.unwrap().unwrap();
    let error = part.collect_limited(100).await.unwrap_err();
    assert!(
        matches!(
            error.kind(),
            ErrorKind::Multipart(multipart::Error::Truncated)
        ),
        "{error}"
    );
    assert!(cut.next_part().await.is_err());

    // Larger than the caller's limit.
    let mut large = reader(vec!["--b\r\n\r\ndata\r\n--b--"], Limits::default());
    let part = large.next_part().await.unwrap().unwrap();
    let error = part.collect_limited(3).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::BodyTooLarge));

    // Over a limit of the parser.
    let mut limits = Limits::default();
    limits.max_parts = 1;
    let mut many = reader(vec!["--b\r\n\r\n\r\n--b\r\n\r\n\r\n--b--"], limits);
    assert!(many.next_part().await.unwrap().is_some());
    let error = many.next_part().await.unwrap_err();
    assert!(matches!(
        error.kind(),
        ErrorKind::Multipart(multipart::Error::TooManyParts)
    ));

    // The sender goes away: the body itself is incomplete.
    let boundary = multipart::random_boundary().unwrap();
    let message = mixed(&boundary);
    let (mut sender, body) = multipart::channel(boundary, 4);
    sender.part(&HeaderMap::new()).await.unwrap();
    drop(sender);
    let mut reader = Reader::new(&message, body, Limits::default()).unwrap();
    let part = reader.next_part().await.unwrap().unwrap();
    let error = part.collect_limited(100).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::BodyIncomplete));
}

/// A body that fails after its closing delimiter is not complete, however
/// often the reader is asked.
#[tokio::test]
async fn failures_stay() {
    for content in ["--b\r\n\r\nx\r\n--b--", "--b\r\n\r\nx"] {
        let (mut sender, body) = Body::channel(4);
        sender.send_data(content).await.unwrap();
        drop(sender);
        let headers = fields(HeaderName::CONTENT_TYPE, TYPE);
        let mut reader = Reader::new(&headers, body, Limits::default()).unwrap();
        assert!(reader.next_part().await.unwrap().is_some());
        for _ in 0..3 {
            let error = reader.next_part().await.unwrap_err();
            assert!(matches!(error.kind(), ErrorKind::BodyIncomplete));
        }
    }
}

/// A piece that was not sent leaves the body incomplete.
#[tokio::test]
async fn a_cancelled_send_breaks_the_body() {
    let boundary = multipart::random_boundary().unwrap();
    let message = mixed(&boundary);
    let (mut sender, body) = multipart::channel(boundary, 1);
    sender.part(&HeaderMap::new()).await.unwrap();
    let waiting = std::time::Duration::from_millis(5);
    let headers = HeaderMap::new();
    let second = tokio::time::timeout(waiting, sender.part(&headers));
    assert!(second.await.is_err());
    let mut reader = Reader::new(&message, body, Limits::default()).unwrap();
    let part = reader.next_part().await.unwrap().unwrap();
    let error = sender.send_data("for the second part").await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::BodyIncomplete));
    assert!(sender.finish().await.is_err());
    let error = part.collect_limited(100).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::BodyIncomplete));

    // The same for a future that was never polled.
    let (mut sender, _body) = multipart::channel(multipart::random_boundary().unwrap(), 4);
    sender.part(&headers).await.unwrap();
    drop(sender.part(&headers));
    assert!(sender.send_data("x").await.is_err());
}

#[tokio::test]
async fn dropped_futures_lose_nothing() {
    let (mut sender, body) = Body::channel(8);
    let headers = fields(HeaderName::CONTENT_TYPE, TYPE);
    let mut reader = Reader::new(&headers, body, Limits::default()).unwrap();
    for piece in ["--b\r\nContent-", "Type: a/b\r\n\r\n"] {
        let waiting = std::time::Duration::from_millis(5);
        assert!(
            tokio::time::timeout(waiting, reader.next_part())
                .await
                .is_err()
        );
        sender.send_data(piece).await.unwrap();
    }
    let mut part = reader.next_part().await.unwrap().unwrap();
    assert_eq!(part.headers().get("content-type").unwrap(), "a/b");
    let waiting = std::time::Duration::from_millis(5);
    assert!(tokio::time::timeout(waiting, part.data()).await.is_err());
    sender.send_data("data\r\n--b--").await.unwrap();
    sender.finish();
    assert_eq!(part.collect_limited(100).await.unwrap(), b"data");
    assert!(reader.next_part().await.unwrap().is_none());
}

/// A server that sends the parts of a request back in reverse order, and to
/// a request without content its ranges.
#[cfg(all(feature = "h1", feature = "range"))]
mod exchange {
    use super::*;
    use whitetext::client::Client;
    use whitetext::conditional::{Preconditions, Validators};
    use whitetext::range::ContentRange;
    use whitetext::server::{Server, respond_with_ranges};
    use whitetext::{Method, Request, RequestHead, Response, ResponseHead, StatusCode, Uri};

    const DATA: &[u8] = b"0123456789abcdefghij";

    async fn reversed(request: Request<Body>) -> Response<Body> {
        let headers = request.head.headers;
        let mut reader = Reader::new(&headers, request.body, Limits::default()).unwrap();
        let mut parts = Vec::new();
        while let Some(part) = reader.next_part().await.unwrap() {
            let headers = part.headers().clone();
            parts.push((headers, part.collect_limited(1 << 20).await.unwrap()));
        }
        let boundary = multipart::random_boundary().unwrap();
        let mut head = ResponseHead::new(StatusCode::OK);
        head.headers = mixed(&boundary);
        let (mut sender, body) = multipart::channel(boundary, 1);
        tokio::spawn(async move {
            for (headers, data) in parts.into_iter().rev() {
                sender.part(&headers).await.unwrap();
                sender.send_data(data).await.unwrap();
            }
            sender.finish().await.unwrap();
        });
        Response::new(head, body)
    }

    async fn start() -> String {
        let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve(|request: Request<Body>| async move {
            if request.head.method == Method::POST {
                return reversed(request).await;
            }
            let mut ok = ResponseHead::new(StatusCode::OK);
            ok.headers = fields(HeaderName::CONTENT_TYPE, "text/plain");
            let preconditions = Preconditions::from_headers(&request.head.headers);
            let current = Validators::new();
            respond_with_ranges(&request.head, &preconditions, &current, ok, DATA.to_vec())
        }));
        format!("http://{addr}/")
    }

    async fn check(client: Client) {
        let base = start().await;
        let uri = || Uri::from_bytes(base.as_bytes()).unwrap();

        let boundary = multipart::random_boundary().unwrap();
        let mut head = RequestHead::from_uri(Method::POST, uri());
        head.headers = mixed(&boundary);
        let (mut sender, body) = multipart::channel(boundary, 1);
        let large = vec![b'\r'; 300_000];
        let sent = large.clone();
        tokio::spawn(async move {
            let head = fields(HeaderName::CONTENT_LANGUAGE, "ko");
            sender.part(&head).await.unwrap();
            sender.send_data("첫째").await.unwrap();
            sender.part(&HeaderMap::new()).await.unwrap();
            sender.send_data(sent).await.unwrap();
            sender.finish().await.unwrap();
        });
        let response = client.request(Request::new(head, body)).await.unwrap();
        let headers = response.head.headers;
        let mut reader = Reader::new(&headers, response.body, Limits::default()).unwrap();
        let part = reader.next_part().await.unwrap().unwrap();
        assert!(part.headers().is_empty());
        assert!(part.collect_limited(300_000).await.unwrap() == large);
        let part = reader.next_part().await.unwrap().unwrap();
        assert_eq!(part.headers().get("content-language").unwrap(), "ko");
        let data = part.collect_limited(100).await.unwrap();
        assert_eq!(data, "첫째".as_bytes());
        assert!(reader.next_part().await.unwrap().is_none());

        // The parts of a `multipart/byteranges` response.
        let mut head = RequestHead::from_uri(Method::GET, uri());
        head.headers = fields(HeaderName::RANGE, "bytes=0-1,-2");
        let request = Request::new(head, Body::empty());
        let response = client.request(request).await.unwrap();
        assert_eq!(response.head.status, StatusCode::PARTIAL_CONTENT);
        let headers = response.head.headers;
        let mut reader = Reader::new(&headers, response.body, Limits::default()).unwrap();
        let mut ranges = Vec::new();
        while let Some(part) = reader.next_part().await.unwrap() {
            let range = part.headers().get("content-range").unwrap();
            ranges.push(ContentRange::parse(range.as_bytes()).unwrap());
            let data = part.collect_limited(100).await.unwrap();
            assert_eq!(data, if ranges.len() == 1 { b"01" } else { b"ij" });
        }
        assert_eq!(ranges.len(), 2);
    }

    #[tokio::test]
    async fn over_http1() {
        check(Client::new()).await;
    }

    #[cfg(feature = "h2")]
    #[tokio::test]
    async fn over_h2c() {
        check(Client::builder().http2_prior_knowledge(true).build()).await;
    }
}
