//! Forms in `multipart/form-data` (RFC 7578) over the client and the
//! server.

#![cfg(feature = "form-data")]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use whitetext::form_data::{self, Error, Form, Limits, Reader};
use whitetext::media_type::MediaType;
use whitetext::{Body, ErrorKind, HeaderMap, HeaderName, HeaderValue};

fn form() -> Form {
    let pdf = MediaType::parse(b"application/pdf").unwrap();
    Form::new()
        .text("이름", "홍길동")
        .file(
            "doc",
            "보고서 \\ 1.pdf",
            pdf.clone(),
            b"%PDF\r\n--".to_vec(),
        )
        .file("doc", "empty.pdf", pdf, Vec::new())
}

fn headers(content_type: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let value = HeaderValue::try_from(content_type).unwrap();
    headers.append(HeaderName::CONTENT_TYPE, value);
    headers
}

/// A body of unknown length.
fn streamed(content: &[u8]) -> Body {
    let (mut sender, body) = Body::channel(1);
    let pieces: Vec<Vec<u8>> = content.chunks(7).map(<[u8]>::to_vec).collect();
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

#[tokio::test]
async fn forms_are_read_whole_or_by_field() {
    let (content_type, content) = form_data::encode(&form()).unwrap();
    let head = headers(content_type.to_str().unwrap());
    let reader = || Reader::new(&head, streamed(&content), Limits::default()).unwrap();

    let whole = reader().collect_limited(content.len()).await.unwrap();
    assert_eq!(whole, form());

    let mut reader = reader();
    let field = reader.next_field().await.unwrap().unwrap();
    assert_eq!(field.head().name(), Some("이름"));
    let field = field.collect_limited(9).await.unwrap();
    assert_eq!(field.to_text().unwrap(), "홍길동");
    // The first file is skipped.
    reader.next_field().await.unwrap().unwrap();
    let mut field = reader.next_field().await.unwrap().unwrap();
    assert_eq!(field.head().filename(), Some("empty.pdf"));
    assert!(field.data().await.is_none());
    assert!(field.data().await.is_none());
    assert!(reader.next_field().await.unwrap().is_none());
}

#[tokio::test]
async fn limits_hold_for_known_and_unknown_lengths() {
    let (content_type, content) = form_data::encode(&form()).unwrap();
    let head = headers(content_type.to_str().unwrap());
    for body in [streamed(&content), Body::from(content.clone())] {
        let reader = Reader::new(&head, body, Limits::default()).unwrap();
        let error = reader.collect_limited(content.len() - 1).await.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::BodyTooLarge));
    }
    // What was read before counts, whether the length is known or not.
    for body in [streamed(&content), Body::from(content.clone())] {
        for (limit, fits) in [(content.len(), true), (content.len() - 1, false)] {
            let body = if body.length().is_some() {
                Body::from(content.clone())
            } else {
                streamed(&content)
            };
            let mut reader = Reader::new(&head, body, Limits::default()).unwrap();
            reader.next_field().await.unwrap().unwrap();
            match reader.collect_limited(limit).await {
                Ok(rest) => assert!(fits && rest.fields == form().fields[1..]),
                Err(error) => {
                    assert!(!fits && matches!(error.kind(), ErrorKind::BodyTooLarge));
                }
            }
        }
    }
    let mut reader = Reader::new(&head, streamed(&content), Limits::default()).unwrap();
    let field = reader.next_field().await.unwrap().unwrap();
    let error = field.collect_limited(8).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::BodyTooLarge));
}

#[tokio::test]
async fn other_content_is_refused() {
    let new = |head: &HeaderMap| Reader::new(head, Body::empty(), Limits::default()).unwrap_err();
    assert_eq!(new(&HeaderMap::new()), Error::WrongType);
    assert_eq!(
        new(&headers("multipart/mixed; boundary=b")),
        Error::WrongType
    );
    assert_eq!(new(&headers("multipart/form-data")), Error::InvalidBoundary);

    let head = headers("multipart/form-data; boundary=b");
    let content = b"--b\r\nContent-Disposition: form-data; name=a\r\n\r\ncut";
    let reader = Reader::new(&head, streamed(content), Limits::default()).unwrap();
    let error = reader.collect_limited(1000).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Form(Error::Multipart(_))));
    assert!(std::error::Error::source(&error).is_some());
}

#[cfg(feature = "h1")]
mod exchange {
    use super::*;
    use whitetext::client::Client;
    use whitetext::server::{self, Server};
    use whitetext::{Method, Request, RequestHead, Response, ResponseHead, StatusCode, Uri};

    /// A server that sends the form of a request back.
    async fn start() -> String {
        let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve(|request: Request<Body>| async move {
            let mut limits = Limits::default();
            limits.multipart.max_parts = 3;
            let form = match server::form_data::read(request, limits, 100_000).await {
                Ok(form) => form,
                Err(refusal) => return refusal,
            };
            let (content_type, content) = form_data::encode(&form).unwrap();
            let mut head = ResponseHead::new(StatusCode::OK);
            head.headers.insert(HeaderName::CONTENT_TYPE, content_type);
            Response::new(head, content.into())
        }));
        format!("http://{addr}/")
    }

    async fn check(client: Client) {
        let base = start().await;
        let response = client.post_form(&base, &form()).await.unwrap();
        assert_eq!(response.head.status, StatusCode::OK);
        let head = response.head.headers;
        let reader = Reader::new(&head, response.body, Limits::default()).unwrap();
        assert_eq!(reader.collect_limited(10_000).await.unwrap(), form());

        // Too many fields, and too much content.
        let many = form().text("one", "more");
        let large = Form::new().text("a", "a".repeat(100_000));
        for form in [many, large] {
            let response = client.post_form(&base, &form).await.unwrap();
            assert_eq!(response.head.status, StatusCode::CONTENT_TOO_LARGE);
        }

        for (content_type, content, status) in [
            ("text/plain", "", StatusCode::UNSUPPORTED_MEDIA_TYPE),
            ("multipart/form-data", "", StatusCode::BAD_REQUEST),
            (
                "multipart/form-data; boundary=b",
                "--b\r\n\r\n\r\n--b--",
                StatusCode::BAD_REQUEST,
            ),
            ("multipart/form-data; boundary=b", "--b--", StatusCode::OK),
        ] {
            let uri = Uri::from_bytes(base.as_bytes()).unwrap();
            let mut head = RequestHead::from_uri(Method::POST, uri);
            head.headers = headers(content_type);
            let request = Request::new(head, Body::from(content));
            let response = client.request(request).await.unwrap();
            assert_eq!(response.head.status, status, "{content_type} {content}");
            assert_eq!(
                response.headers().get("accept").is_some(),
                status == StatusCode::UNSUPPORTED_MEDIA_TYPE
            );
        }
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
