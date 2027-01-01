//! Byte range patches (draft-ietf-httpapi-patch-byterange-05) in `PATCH`
//! requests, between the client and the server over HTTP/1.1 and `h2c`.

#![cfg(all(feature = "h1", feature = "byterange-patch"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io;
use std::sync::Arc;

use tokio::sync::Mutex;
use whitetext::byterange_patch::{
    self, ApplyError, ApplyLimits, ContentOffset, Error, Format, Patch, PatchError, PatchPart,
    Reader, Resource, Store, Target, TargetError, WriteError,
};
use whitetext::client::Client;
use whitetext::multipart::random_boundary;
use whitetext::patch::AcceptPatch;
use whitetext::server::Server;
use whitetext::{
    Body, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Response,
    ResponseHead, StatusCode, Uri,
};

const DIGITS: &[u8] = b"0123456789";
const LIMITS: ApplyLimits = ApplyLimits {
    max_length: 1 << 20,
    max_fill: 0,
};

fn formats() -> [Format; 3] {
    let boundary = random_boundary().unwrap();
    [Format::Message, Format::Multipart(boundary), Format::Binary]
}

/// Serves one document, which `PATCH` changes in place.
async fn start() -> (String, Arc<Mutex<Vec<u8>>>) {
    let document = Arc::new(Mutex::new(DIGITS.to_vec()));
    let shared = Arc::clone(&document);
    let service = move |request: Request<Body>| {
        let document = Arc::clone(&shared);
        async move {
            assert_eq!(*request.method(), Method::PATCH);
            let mut document = document.lock().await;
            let result = match Reader::new(&request.head.headers, request.body) {
                Ok(mut reader) => byterange_patch::apply(&mut reader, &mut *document, LIMITS).await,
                Err(error) => Err(error),
            };
            let code = match result {
                Ok(resource) if resource.is_complete() => StatusCode::CREATED,
                Ok(_) => StatusCode::NO_CONTENT,
                Err(error) => return error.response(),
            };
            Response::new(ResponseHead::new(code), Body::empty())
        }
    };
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    (format!("http://{addr}/"), document)
}

fn head(base: &str) -> RequestHead {
    RequestHead::from_uri(Method::PATCH, Uri::from_bytes(base.as_bytes()).unwrap())
}

fn typed(content_type: HeaderValue) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.append(HeaderName::CONTENT_TYPE, content_type);
    headers
}

async fn all_formats(client: Client) {
    let (base, document) = start().await;
    for format in formats() {
        *document.lock().await = DIGITS.to_vec();
        let send = async |parts: Vec<PatchPart>| {
            let patch = Patch::from(parts);
            let request = byterange_patch::request(head(&base), &patch, format.clone());
            client.request(request.unwrap()).await.unwrap()
        };
        let response = send(vec![PatchPart::write(2, "wxyz", Some(12))]).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(*document.lock().await, b"01wxyz6789");
        let response = send(vec![PatchPart::write(10, "ab", Some(12))]).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(*document.lock().await, b"01wxyz6789ab");
        let response = send(vec![PatchPart::write(13, "ab", None)]).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let response = send(vec![PatchPart::write(
            12,
            "ab",
            Some(LIMITS.max_length + 1),
        )])
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(*document.lock().await, b"01wxyz6789ab");
        if format == Format::Message {
            continue;
        }
        let parts = vec![
            PatchPart::set_length(4),
            PatchPart::write(4, "end", Some(7)),
        ];
        assert_eq!(send(parts).await.status(), StatusCode::CREATED);
        assert_eq!(*document.lock().await, b"01wxend");
    }

    // Another media type, with the formats that the server takes.
    let mut request = Request::new(head(&base), Body::full("wxyz"));
    let content_type = HeaderValue::from_static("application/octet-stream");
    request.head.headers = typed(content_type);
    let response = client.request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let accept = AcceptPatch::from_headers(&response.head.headers);
    let accept = accept.unwrap().unwrap();
    for format in formats() {
        assert!(accept.accepts(format.content_type().as_bytes()));
    }
}

#[tokio::test]
async fn over_http1() {
    all_formats(Client::new()).await;
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn over_h2c() {
    let client = Client::builder().http2_prior_knowledge(true).build();
    all_formats(client).await;
}

/// A patch of two streamed parts, of which the last has an open end.
async fn stream(mut sender: byterange_patch::PatchSender) -> Result<(), whitetext::Error> {
    let first = Target::Range {
        range: 0..4,
        complete: None,
    };
    sender.part(&HeaderMap::new(), &first).await?;
    sender.send_data("ab").await?;
    sender.send_data("cd").await?;
    let start = ContentOffset {
        offset: 10,
        complete: None,
    };
    let rest = Target::Offset {
        start,
        length: None,
    };
    sender.part(&HeaderMap::new(), &rest).await?;
    for _ in 0..100 {
        sender.send_data(vec![b'x'; 1000]).await?;
    }
    sender.finish().await
}

#[tokio::test]
async fn streams_parts() {
    let (base, document) = start().await;
    for format in formats().into_iter().skip(1) {
        *document.lock().await = DIGITS.to_vec();
        let mut head = head(&base);
        head.headers = typed(format.content_type());
        let (sender, body) = byterange_patch::channel(format, 2);
        let sending = tokio::spawn(stream(sender));
        let response = Client::new().request(Request::new(head, body)).await;
        assert_eq!(response.unwrap().status(), StatusCode::NO_CONTENT);
        sending.await.unwrap().unwrap();
        let document = document.lock().await;
        assert_eq!(document.len(), 10 + 100_000);
        assert!(document.starts_with(b"abcd456789xx"));
    }
}

#[tokio::test]
async fn sender_refuses_and_breaks() {
    let (mut sender, body) = byterange_patch::channel(Format::Message, 4);
    let kind = |result: Result<(), whitetext::Error>| result.unwrap_err().into_kind();
    let refused = |kind| matches!(kind, ErrorKind::ByterangePatch(_));
    assert!(refused(kind(sender.send_data("x").await)));
    let target = Target::Range {
        range: 0..2,
        complete: None,
    };
    let none = HeaderMap::new();
    sender.part(&none, &target).await.unwrap();
    assert!(refused(kind(sender.send_data("abc").await)));
    sender.send_data("a").await.unwrap();
    let error = kind(sender.finish().await);
    assert!(matches!(
        error,
        ErrorKind::ByterangePatch(WriteError::Length)
    ));
    let error = body.collect().await.unwrap_err().into_kind();
    assert!(matches!(error, ErrorKind::BodyIncomplete));

    // A piece whose future was dropped may be missing.
    let (mut sender, body) = byterange_patch::channel(Format::Message, 1);
    sender.part(&none, &target).await.unwrap();
    let waiting = sender.send_data("a");
    let short = std::time::Duration::from_millis(10);
    assert!(tokio::time::timeout(short, waiting).await.is_err());
    let error = kind(sender.send_data("b").await);
    assert!(matches!(error, ErrorKind::BodyIncomplete));
    drop((sender, body));
}

#[tokio::test]
async fn interrupted_uploads_keep_what_came() {
    let message = || typed(Format::Message.content_type());
    // The connection fails.
    let (mut sender, body) = Body::channel(4);
    let text = "Content-Range: bytes 10-19/20\r\n\r\nabc";
    sender.send_data(text).await.unwrap();
    sender.abort(ErrorKind::ConnectionClosed.into()).await;
    let mut reader = Reader::new(&message(), body).unwrap();
    let mut document = DIGITS.to_vec();
    let result = byterange_patch::apply(&mut reader, &mut document, LIMITS).await;
    let error = result.unwrap_err();
    assert!(matches!(error, PatchError::Body(_)) && error.is_interruption());
    assert_eq!(error.status(), StatusCode::BAD_REQUEST);
    assert_eq!(document, b"0123456789abc");
    // It stays failed.
    assert!(matches!(reader.next_part().await, Err(PatchError::Body(_))));

    // The content is shorter or longer than the range.
    for (data, kept) in [("abc", "0123456789abc"), ("abcde", "0123456789abcd")] {
        let body = Body::full(format!("Content-Range: bytes 10-13/14\r\n\r\n{data}"));
        let mut reader = Reader::new(&message(), body).unwrap();
        let mut document = DIGITS.to_vec();
        let result = byterange_patch::apply(&mut reader, &mut document, LIMITS).await;
        assert!(result.unwrap_err().is_interruption());
        assert_eq!(document, kept.as_bytes());
    }
}

#[tokio::test]
async fn reads_whole_patches() {
    let content = "Content-Range: bytes 2-5/12\r\n\r\nwxyz";
    let headers = typed(Format::Message.content_type());
    let read = |headers: &HeaderMap, content: &'static str, limit| {
        let headers = headers.clone();
        async move { byterange_patch::read(&headers, Body::from(content), limit).await }
    };
    let patch = read(&headers, content, content.len()).await.unwrap();
    assert_eq!(patch.apply(DIGITS, &LIMITS).unwrap(), b"01wxyz6789");

    let status = |result: Result<Patch, PatchError>| {
        let error = result.unwrap_err();
        assert!(!error.to_string().is_empty());
        (error.response().status().as_u16(), error)
    };
    let (code, error) = status(read(&headers, content, content.len() - 1).await);
    assert!(code == 413 && !error.is_interruption());
    let (code, error) = status(read(&headers, "\r\n", 100).await);
    let missing = Error::Target(TargetError::Missing);
    assert!(code == 422 && matches!(error, PatchError::Patch(e) if e == missing));
    let (code, _) = status(read(&headers, "x\r\n\r\n", 100).await);
    assert_eq!(code, 400);

    let mut encoded = headers.clone();
    encoded.append(
        HeaderName::CONTENT_ENCODING,
        HeaderValue::from_static("gzip"),
    );
    let (code, error) = status(read(&encoded, content, 100).await);
    assert_eq!(code, 415);
    let accept = error
        .response()
        .head
        .headers
        .get("accept-encoding")
        .cloned();
    assert_eq!(accept.unwrap(), "identity");
    for headers in [
        HeaderMap::new(),
        typed(HeaderValue::from_static("multipart/byteranges")),
        typed(HeaderValue::from_static("message/http")),
    ] {
        let (code, error) = status(read(&headers, content, 100).await);
        assert!(code == 415 && matches!(error, PatchError::MediaType));
    }
}

/// Applies the same parts to bytes in memory and to a file.
#[tokio::test]
async fn files_and_memory_agree() {
    let path = std::env::temp_dir().join(format!("whitetext-patch-{}", std::process::id()));
    let limits = ApplyLimits {
        max_length: 40,
        max_fill: 5,
    };
    for parts in [
        vec![
            PatchPart::write(2, "wxyz", None),
            PatchPart::write(5, "!", None),
        ],
        vec![PatchPart::write(8, "wxyz", None)],
        vec![PatchPart::write(12, "wxyz", None)],
        vec![PatchPart::set_length(3), PatchPart::write(5, "wxyz", None)],
        vec![PatchPart::set_length(0), PatchPart::set_length(5)],
        vec![PatchPart::write(16, "wxyz", None)],
        vec![PatchPart::write(0, vec![b'a'; 41], None)],
    ] {
        let patch = Patch::from(parts);
        std::fs::write(&path, DIGITS).unwrap();
        let mut file = tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .await
            .unwrap();
        let mut memory = DIGITS.to_vec();
        let in_file = apply_to(&patch, &mut file, limits).await;
        let in_memory = apply_to(&patch, &mut memory, limits).await;
        drop(file);
        assert_eq!(std::fs::read(&path).unwrap(), memory);
        match (in_file, in_memory, patch.apply(DIGITS, &limits)) {
            (Ok(file), Ok(resource), Ok(expected)) => {
                assert_eq!(memory, expected);
                assert_eq!(file.length(), expected.len() as u64);
                assert_eq!(resource.length(), expected.len() as u64);
            }
            (Err(PatchError::Apply(a)), Err(PatchError::Apply(b)), Err(c)) => {
                assert_eq!([a, b], [c, c]);
                assert!([ApplyError::TooLong, ApplyError::TooMuchFill].contains(&c));
            }
            other => panic!("{other:?}"),
        }
    }
    std::fs::remove_file(&path).unwrap();
}

async fn apply_to<S: Store>(
    patch: &Patch,
    store: &mut S,
    limits: ApplyLimits,
) -> Result<Resource, PatchError> {
    let uri = "http://example.com/";
    let request = byterange_patch::request(head(uri), patch, Format::Binary).unwrap();
    let mut reader = Reader::new(&request.head.headers, request.body)?;
    byterange_patch::apply(&mut reader, store, limits).await
}

/// A store without room.
struct Full;

impl Store for Full {
    async fn length(&mut self) -> io::Result<u64> {
        Ok(0)
    }

    async fn write(&mut self, _offset: u64, _data: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::StorageFull.into())
    }

    async fn set_length(&mut self, _length: u64) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn store_errors() {
    let patch = Patch::from(vec![PatchPart::write(0, "a", None)]);
    let error = apply_to(&patch, &mut Full, LIMITS).await.unwrap_err();
    assert!(matches!(&error, PatchError::Store(e) if e.kind() == io::ErrorKind::StorageFull));
    assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!error.is_interruption());
}
