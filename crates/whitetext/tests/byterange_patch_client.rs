//! `Client::upload_in_segments` (draft-ietf-httpapi-patch-byterange-05 §6)
//! against the file server, connections that are cut and servers that do
//! not take byte range patches.

#![cfg(all(feature = "h1", feature = "byterange-patch", feature = "webdav"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Cursor;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use whitetext::byterange_patch::UploadFailure;
use whitetext::client::{Client, SegmentOptions};
use whitetext::server::Server;
use whitetext::webdav::FileSystem;
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// A directory that is removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "whitetext-segments-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn read(&self) -> Vec<u8> {
        std::fs::read(self.0.join("file")).unwrap()
    }

    fn write(&self, data: &[u8]) {
        std::fs::write(self.0.join("file"), data).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn files(configure: impl FnOnce(FileSystem) -> FileSystem) -> (SocketAddr, Scratch) {
    let dir = Scratch::new();
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(configure(FileSystem::new(&dir.0))));
    (addr, dir)
}

fn head(addr: SocketAddr) -> RequestHead {
    let uri = Uri::from_bytes(format!("http://{addr}/file").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::PATCH, uri);
    head.headers.append(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    head
}

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

fn fast() -> SegmentOptions {
    SegmentOptions::new()
        .segment(4000)
        .retry_delay(Duration::from_millis(10))
        .unique(true)
}

async fn upload(addr: SocketAddr, data: &[u8], options: &SegmentOptions) -> u16 {
    let mut document = Cursor::new(data);
    let client = Client::new();
    let response = client.upload_in_segments(head(addr), &mut document, options);
    response.await.unwrap().status().as_u16()
}

/// A proxy that cuts each connection after the next of `limits` bytes from
/// the client.
async fn cutting_proxy(backend: SocketAddr, limits: Vec<usize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut limits = limits.into_iter();
        loop {
            let (client, _) = listener.accept().await.unwrap();
            let server = TcpStream::connect(backend).await.unwrap();
            tokio::spawn(relay(client, server, limits.next()));
        }
    });
    addr
}

async fn relay(mut client: TcpStream, mut server: TcpStream, cut: Option<usize>) {
    let Some(limit) = cut else {
        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
        return;
    };
    let (mut client_read, mut client_write) = client.split();
    let (mut server_read, mut server_write) = server.split();
    let mut request = (&mut client_read).take(limit as u64);
    tokio::select! {
        _ = tokio::io::copy(&mut request, &mut server_write) => {}
        _ = tokio::io::copy(&mut server_read, &mut client_write) => {}
    }
}

#[tokio::test]
async fn uploads_in_segments() {
    let (addr, dir) = files(FileSystem::with_byterange_patch).await;
    for (length, status) in [(0, 201), (3999, 201), (4000, 201), (10_001, 204)] {
        assert_eq!(upload(addr, &data(length), &fast()).await, status);
        assert_eq!(dir.read(), data(length));
        // Not twice.
        assert_eq!(upload(addr, b"other", &fast()).await, 412);
        assert_eq!(dir.read(), data(length));
        std::fs::remove_file(dir.0.join("file")).unwrap();
    }
}

#[tokio::test]
async fn uploads_a_file() {
    let (addr, dir) = files(FileSystem::with_byterange_patch).await;
    let from = Scratch::new();
    from.write(&data(9000));
    let mut file = tokio::fs::File::open(from.0.join("file")).await.unwrap();
    let response = Client::new()
        .upload_in_segments(head(addr), &mut file, &fast())
        .await
        .unwrap();
    assert!(response.status().is_success());
    assert_eq!(dir.read(), data(9000));
}

#[tokio::test]
async fn goes_on_after_the_connection_is_cut() {
    for limits in [vec![1000], vec![6000], vec![10, 2000, 100], vec![7000, 50]] {
        let (addr, dir) = files(FileSystem::with_byterange_patch).await;
        let proxy = cutting_proxy(addr, limits.clone()).await;
        let status = upload(proxy, &data(20_000), &fast()).await;
        assert_eq!((status, &limits), (204, &limits));
        assert_eq!(dir.read(), data(20_000), "{limits:?}");
    }
}

#[tokio::test]
async fn gives_up() {
    let (addr, _dir) = files(FileSystem::with_byterange_patch).await;
    let proxy = cutting_proxy(addr, vec![0; 100]).await;
    let mut document = Cursor::new(data(100));
    let options = fast().max_retries(2);
    let client = Client::new();
    let result = client.upload_in_segments(head(proxy), &mut document, &options);
    let error = result.await.unwrap_err();
    assert!(!matches!(error.kind(), ErrorKind::SegmentedUpload(_)));
}

#[tokio::test]
async fn resumes_an_earlier_upload() {
    let (addr, dir) = files(FileSystem::with_byterange_patch).await;
    let resume = fast().resume(true);
    for before in [Some(0), Some(5000), Some(9000), None] {
        match before {
            Some(length) => dir.write(&data(length)),
            None => std::fs::remove_file(dir.0.join("file")).unwrap(),
        }
        let status = upload(addr, &data(9000), &resume).await;
        assert_eq!(status, 204, "{before:?}");
        assert_eq!(dir.read(), data(9000));
    }
    dir.write(&data(9001));
    let mut document = Cursor::new(data(9000));
    let client = Client::new();
    let result = client.upload_in_segments(head(addr), &mut document, &resume);
    assert_eq!(failure(&result.await.unwrap_err()), UploadFailure::Changed);
}

fn failure(error: &whitetext::Error) -> UploadFailure {
    match error.kind() {
        ErrorKind::SegmentedUpload(failure) => *failure,
        _ => panic!("{error:?}"),
    }
}

/// The server removes or replaces the file before the second request.
async fn meddling(before: Option<&'static [u8]>, second: &'static [u8]) -> (SocketAddr, Scratch) {
    let dir = Scratch::new();
    if let Some(before) = before {
        dir.write(before);
    }
    let fs = Arc::new(FileSystem::new(&dir.0).with_byterange_patch());
    let file = dir.0.join("file");
    let requests = Arc::new(AtomicU64::new(0));
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        if requests.fetch_add(1, Ordering::Relaxed) == 1 {
            std::fs::write(&file, second).unwrap();
        }
        let fs = fs.clone();
        async move { whitetext::server::Service::call(&*fs, request).await }
    }));
    (addr, dir)
}

#[tokio::test]
async fn does_not_append_to_what_another_wrote() {
    let (addr, dir) = meddling(None, b"other").await;
    let mut document = Cursor::new(data(9000));
    let client = Client::new();
    let options = fast().unique(false);
    let result = client.upload_in_segments(head(addr), &mut document, &options);
    assert_eq!(failure(&result.await.unwrap_err()), UploadFailure::Changed);
    assert_eq!(dir.read(), b"other");
}

#[tokio::test]
async fn does_not_append_to_what_was_there() {
    let (addr, dir) = files(FileSystem::with_byterange_patch).await;
    dir.write(b"other");
    let proxy = cutting_proxy(addr, vec![50]).await;
    let mut document = Cursor::new(data(9000));
    let client = Client::new();
    let options = fast().unique(false);
    let result = client.upload_in_segments(head(proxy), &mut document, &options);
    assert_eq!(failure(&result.await.unwrap_err()), UploadFailure::Exists);
    assert_eq!(dir.read(), b"other");
}

#[tokio::test]
async fn puts_the_whole_document_elsewhere() {
    // The file server without byte range patches answers 405.
    let (addr, dir) = files(|fs| fs).await;
    for length in [0, 1000, 200_000] {
        assert_eq!(upload(addr, &data(length), &fast()).await, 201);
        assert_eq!(dir.read(), data(length));
        std::fs::remove_file(dir.0.join("file")).unwrap();
    }
}

#[tokio::test]
async fn follows_what_the_server_takes() {
    type Seen = Arc<Mutex<Vec<(String, String, usize)>>>;
    let seen = Seen::default();
    let log = seen.clone();
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let log = log.clone();
        async move {
            let media_type = request.head.headers.get(HeaderName::CONTENT_TYPE);
            let media_type = media_type.unwrap().to_str().unwrap().to_owned();
            let method = request.head.method.to_string();
            let size = request.body.collect().await.unwrap().len();
            let binary = media_type == "application/byteranges";
            log.lock().unwrap().push((method, media_type, size));
            let (status, accepts) = match binary {
                false => (StatusCode::UNSUPPORTED_MEDIA_TYPE, "application/byteranges"),
                true if size > 700 => (StatusCode::CONTENT_TOO_LARGE, ""),
                true => (StatusCode::NO_CONTENT, ""),
            };
            let mut head = ResponseHead::new(status);
            if !accepts.is_empty() {
                let accepts = HeaderValue::from_static(accepts);
                head.headers.append(HeaderName::ACCEPT_PATCH, accepts);
            }
            Response::new(head, Body::empty())
        }
    }));
    let options = fast().segment(1000);
    assert_eq!(upload(addr, &data(1000), &options).await, 204);
    let seen = seen.lock().unwrap();
    let types: Vec<_> = seen
        .iter()
        .map(|(_, media_type, _)| &**media_type)
        .collect();
    let binary = "application/byteranges";
    assert_eq!(types, ["message/byterange", binary, binary, binary]);
    assert!(seen.iter().all(|(method, ..)| method == "PATCH"));
}
