//! `PATCH` with byte ranges of the WebDAV file system server.

#![cfg(all(feature = "h1", feature = "webdav", feature = "byterange-patch"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use whitetext::byterange_patch::{self, ACCEPT_PATCH, Format, Patch, PatchPart};
use whitetext::client::Client;
use whitetext::server::Server;
use whitetext::webdav::{DavClient, Depth, FileSystem, LockInfo, LockScope};
use whitetext::{Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, Uri};

/// A directory that is removed when dropped.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    client: Client,
    addr: String,
    dir: Scratch,
}

type Fields<'a> = &'a [(&'static str, &'a str)];

async fn start_with(configure: impl FnOnce(FileSystem) -> FileSystem) -> Fixture {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = format!(
        "whitetext-webdav-patch-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let dir = Scratch(std::env::temp_dir().join(name));
    std::fs::create_dir_all(&dir.0).unwrap();
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap().to_string();
    tokio::spawn(server.serve(configure(FileSystem::new(&dir.0))));
    Fixture {
        client: Client::new(),
        addr,
        dir,
    }
}

async fn start() -> Fixture {
    start_with(FileSystem::with_byterange_patch).await
}

impl Fixture {
    fn head(&self, method: Method, path: &str, fields: Fields<'_>) -> RequestHead {
        let uri = Uri::from_bytes(format!("http://{}{path}", self.addr).as_bytes()).unwrap();
        let mut head = RequestHead::from_uri(method, uri);
        for (name, value) in fields {
            let value = HeaderValue::from_vec(value.as_bytes().to_vec()).unwrap();
            head.headers.append(HeaderName::from_static(name), value);
        }
        head
    }

    async fn send(&self, method: Method, path: &str, fields: Fields<'_>) -> Response<Body> {
        let request = Request::new(self.head(method, path, fields), Body::empty());
        self.client.request(request).await.unwrap()
    }

    /// Sends `parts` as a patch, in every format that can hold them, each
    /// time to a file with `before`, and returns the status and the file.
    async fn each(&self, before: &[u8], parts: &[PatchPart], fields: Fields<'_>) -> (u16, Vec<u8>) {
        let mut formats = vec![
            Format::Multipart(whitetext::multipart::random_boundary().unwrap()),
            Format::Binary,
        ];
        if parts.len() == 1 {
            formats.push(Format::Message);
        }
        let mut answers = Vec::new();
        for format in formats {
            self.write("file", before);
            let head = self.head(Method::PATCH, "/file", fields);
            let patch = Patch::from(parts.to_vec());
            let request = byterange_patch::request(head, &patch, format).unwrap();
            let response = self.client.request(request).await.unwrap();
            answers.push((response.status().as_u16(), self.read("file")));
        }
        let answer = answers.pop().unwrap();
        assert!(answers.iter().all(|other| *other == answer), "{answers:?}");
        answer
    }

    async fn patch(&self, path: &str, content: &str, fields: Fields<'_>) -> Response<Body> {
        let mut head = self.head(Method::PATCH, path, fields);
        head.headers.append(
            HeaderName::CONTENT_TYPE,
            HeaderValue::from_static("message/byterange"),
        );
        let request = Request::new(head, Body::full(content));
        self.client.request(request).await.unwrap()
    }

    /// Starts a `PATCH` of `length` bytes and sends `content` of it.
    async fn begin(&self, path: &str, length: usize, content: &str) -> TcpStream {
        let mut stream = TcpStream::connect(&self.addr).await.unwrap();
        let request = format!(
            "PATCH {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: message/byterange\r\n\
             Prefer: transaction=persist\r\nContent-Length: {length}\r\n\
             Connection: close\r\n\r\n{content}",
            self.addr
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        stream
    }

    /// Waits until `HEAD` of `path` gives `length`.
    async fn reaches(&self, path: &str, length: u64) {
        for _ in 0..500 {
            let response = self.send(Method::HEAD, path, &[]).await;
            let value = response.headers().get(HeaderName::CONTENT_LENGTH);
            if response.status().is_success()
                && value.and_then(|value| value.to_str().ok()) == Some(&length.to_string())
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{path} never had {length} bytes");
    }

    fn write(&self, name: &str, data: &[u8]) {
        std::fs::write(self.dir.0.join(name), data).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.dir.0.join(name)).unwrap()
    }

    /// Waits until the staged files are these. They are removed in the
    /// background when a request ends.
    async fn staged(&self, expected: &[&[u8]]) {
        let staging = self.dir.0.join(".~whitetext-staging");
        let mut found = Vec::new();
        for _ in 0..500 {
            let files = std::fs::read_dir(&staging).into_iter().flatten().flatten();
            found = files.flat_map(|file| std::fs::read(file.path())).collect();
            if found == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("staged {found:?}");
    }
}

async fn status_line(mut stream: TcpStream) -> String {
    let mut response = [0; 12];
    stream.read_exact(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

fn field(response: &Response<Body>, name: &'static str) -> Option<String> {
    let value = response.headers().get(HeaderName::from_static(name))?;
    Some(value.to_str().unwrap().to_owned())
}

const PERSIST: (&str, &str) = ("prefer", "transaction=persist");

#[tokio::test]
async fn changes_files() {
    let fx = start().await;
    for fields in [&[][..], &[PERSIST]] {
        let parts = [
            PatchPart::write(2, "xy", None),
            PatchPart::write(9, "z!", Some(11)),
        ];
        let done = fx.each(b"0123456789", &parts, fields).await;
        assert_eq!(done, (204, b"01xy45678z!".to_vec()));
        let cut = fx
            .each(b"0123456789", &[PatchPart::set_length(4)], fields)
            .await;
        assert_eq!(cut, (204, b"0123".to_vec()));
        // Not beyond the end.
        let gap = fx
            .each(b"0123", &[PatchPart::write(5, "x", None)], fields)
            .await;
        assert_eq!(gap, (409, b"0123".to_vec()));
    }
    fx.staged(&[]).await;
}

#[tokio::test]
async fn is_off_by_default() {
    let fx = start_with(|fs| fs).await;
    fx.write("file", b"0123");
    let response = fx.patch("/file", "Content-Offset: 0\r\n\r\nab", &[]).await;
    assert_eq!(response.status().as_u16(), 405);
    assert!(!field(&response, "allow").unwrap().contains(" PATCH"));
    let options = fx.send(Method::OPTIONS, "/file", &[]).await;
    assert_eq!(field(&options, "accept-patch"), None);
}

#[tokio::test]
async fn says_what_it_takes() {
    let fx = start().await;
    let options = fx.send(Method::OPTIONS, "/file", &[]).await;
    assert_eq!(field(&options, "accept-patch").unwrap(), ACCEPT_PATCH);
    assert!(field(&options, "allow").unwrap().contains(", PATCH"));
    fx.write("file", b"0123");
    let json = [("content-type", "application/json-patch+json")];
    let refused = fx.send(Method::PATCH, "/file", &json).await;
    assert_eq!(refused.status().as_u16(), 415);
    assert_eq!(field(&refused, "accept-patch").unwrap(), ACCEPT_PATCH);

    let content = "Content-Offset: 0\r\n\r\nab";
    std::fs::create_dir(fx.dir.0.join("sub")).unwrap();
    for (path, status) in [("/", 405), ("/sub/", 405), ("/none/file", 409)] {
        let response = fx.patch(path, content, &[]).await;
        assert_eq!(response.status().as_u16(), status, "{path}");
    }
    let short = "Content-Range: bytes 0-3/9\r\n\r\nab";
    for (bad, status) in [("\r\nab", 422), (short, 400)] {
        let response = fx.patch("/file", bad, &[]).await;
        assert_eq!(response.status().as_u16(), status, "{bad:?}");
        assert_eq!(fx.read("file"), b"0123");
    }
}

#[tokio::test]
async fn makes_files() {
    let fx = start().await;
    let content = "Content-Range: bytes 0-3/8\r\n\r\nabcd";
    for (path, transaction) in [("/a", "atomic"), ("/b", "persist")] {
        let prefer = format!("transaction={transaction}");
        let fields = [("if-none-match", "*"), ("prefer", &*prefer)];
        let response = fx.patch(path, content, &fields).await;
        assert_eq!(response.status().as_u16(), 201);
        assert_eq!(field(&response, "preference-applied").unwrap(), prefer);
        let tag = field(&response, "etag").unwrap();
        assert_eq!(fx.read(&path[1..]), b"abcd");
        let again = fx.patch(path, content, &fields).await;
        assert_eq!(again.status().as_u16(), 412);

        // The next segment, of the file as it was left.
        let rest = "Content-Range: bytes 4-7/8\r\n\r\nefgh";
        let next = [("if-match", &*tag), ("prefer", &*prefer)];
        let response = fx.patch(path, rest, &next).await;
        assert_eq!(response.status().as_u16(), 204);
        assert_ne!(field(&response, "etag").unwrap(), tag);
        assert_eq!(fx.read(&path[1..]), b"abcdefgh");
        let stale = fx.patch(path, rest, &next).await;
        assert_eq!(stale.status().as_u16(), 412);
    }
    let gap = "Content-Range: bytes 4-7/8\r\n\r\nefgh";
    for fields in [&[][..], &[PERSIST]] {
        let response = fx.patch("/c", gap, fields).await;
        assert_eq!(response.status().as_u16(), 409);
        assert!(!fx.dir.0.join("c").exists());
    }
    fx.staged(&[]).await;
}

#[tokio::test]
async fn limits_the_length() {
    let fx = start_with(|fs| fs.with_byterange_patch().with_max_put(8)).await;
    for fields in [&[][..], &[PERSIST]] {
        let write = |data| [PatchPart::write(4, data, None)];
        let most = fx.each(b"0123", &write("4567"), fields).await;
        assert_eq!(most, (204, b"01234567".to_vec()));
        let more = fx.each(b"0123", &write("45678"), fields).await;
        assert_eq!(more, (400, b"0123".to_vec()));
        let intended = [PatchPart::write(4, "4", Some(9))];
        let intended = fx.each(b"0123", &intended, fields).await;
        assert_eq!(intended, (400, b"0123".to_vec()));
        let longer = fx.each(b"0123456789", &write("x"), fields).await;
        assert_eq!(longer, (400, b"0123456789".to_vec()));
    }
}

#[cfg(feature = "webdav-quota")]
#[tokio::test]
async fn keeps_to_the_quota() {
    let fx = start_with(|fs| fs.with_byterange_patch().with_quota(10)).await;
    fx.write("other", b"1234");
    for fields in [&[][..], &[PERSIST]] {
        let write = |data| [PatchPart::write(4, data, None)];
        let most = fx.each(b"0123", &write("45"), fields).await;
        assert_eq!(most, (204, b"012345".to_vec()));
        let more = fx.each(b"0123", &write("456"), fields).await;
        assert_eq!(more, (507, b"0123".to_vec()));
    }
}

#[tokio::test]
async fn respects_locks() {
    let fx = start().await;
    fx.write("file", b"0123");
    let dav = DavClient::new(fx.client.clone());
    let url = format!("http://{}/file", fx.addr);
    let info = LockInfo {
        scope: LockScope::Exclusive,
        owner: None,
    };
    let lock = dav.lock(&url, &info, Depth::Zero, &[], None).await.unwrap();
    let submitted = format!("(<{}>)", lock.token);
    let content = "Content-Offset: 4\r\n\r\n4";
    for fields in [&[][..], &[PERSIST]] {
        let refused = fx.patch("/file", content, fields).await;
        assert_eq!(refused.status().as_u16(), 423);
        let mut fields = fields.to_vec();
        fields.push(("if", &submitted));
        let done = fx.patch("/file", content, &fields).await;
        assert_eq!(done.status().as_u16(), 204);
        assert_eq!(fx.read("file"), b"01234");
    }
}

#[tokio::test]
async fn interrupted_uploads_go_on() {
    let fx = start().await;
    let head = "Content-Range: bytes 0-7/8\r\n\r\n";
    let length = head.len() + 8;
    // Atomic: nothing is left of it.
    let mut stream = TcpStream::connect(&fx.addr).await.unwrap();
    let request = format!(
        "PATCH /atomic HTTP/1.1\r\nHost: {}\r\nContent-Type: message/byterange\r\n\
         Content-Length: {length}\r\n\r\n{head}abc",
        fx.addr
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    drop(stream);

    let stream = fx.begin("/file", length, &format!("{head}abc")).await;
    // What arrived shows already.
    fx.reaches("/file", 3).await;
    drop(stream);
    let rest = "Content-Range: bytes 3-7/8\r\n\r\ndefgh";
    let response = fx.patch("/file", rest, &[PERSIST]).await;
    assert_eq!(response.status().as_u16(), 204);
    assert_eq!(fx.read("file"), b"abcdefgh");
    assert!(!fx.dir.0.join("atomic").exists());
}

#[tokio::test]
async fn a_later_upload_takes_over() {
    let fx = start().await;
    let head = "Content-Range: bytes 0-7/8\r\n\r\n";
    let length = head.len() + 8;
    // The connection hangs, which the server does not know.
    let hanging = fx.begin("/file", length, &format!("{head}abc")).await;
    fx.reaches("/file", 3).await;
    let rest = "Content-Range: bytes 3-7/8\r\n\r\ndefgh";
    let response = fx.patch("/file", rest, &[PERSIST]).await;
    assert_eq!(response.status().as_u16(), 204);
    assert_eq!(status_line(hanging).await, "HTTP/1.1 409");
    assert_eq!(fx.read("file"), b"abcdefgh");
}

#[tokio::test]
async fn a_replaced_file_is_not_changed() {
    let fx = start().await;
    let head = "Content-Range: bytes 0-7/8\r\n\r\n";
    let length = head.len() + 8;
    for atomic in [true, false] {
        let mut hanging = fx.begin("/file", length, &format!("{head}abc")).await;
        fx.reaches("/file", 3).await;
        if atomic {
            let one = fx
                .patch("/file", "Content-Offset: 0\r\n\r\nnew!", &[])
                .await;
            assert_eq!(one.status().as_u16(), 204);
        } else {
            let put = Request::new(fx.head(Method::PUT, "/file", &[]), Body::full("new!"));
            let put = fx.client.request(put).await.unwrap();
            assert_eq!(put.status().as_u16(), 204);
        }
        hanging.write_all(b"defgh").await.unwrap();
        assert_eq!(status_line(hanging).await, "HTTP/1.1 409");
        assert_eq!(fx.read("file"), b"new!");
        std::fs::remove_file(fx.dir.0.join("file")).unwrap();
    }
}

#[tokio::test]
async fn a_changed_file_is_not_replaced() {
    let fx = start().await;
    fx.write("file", b"0123");
    let (mut sender, body) = byterange_patch::channel(Format::Message, 1);
    let mut head = fx.head(Method::PATCH, "/file", &[]);
    head.headers.append(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("message/byterange"),
    );
    let client = fx.client.clone();
    let request = Request::new(head, body);
    let patch = tokio::spawn(async move { client.request(request).await.unwrap() });
    let target = byterange_patch::Target::Offset {
        start: byterange_patch::ContentOffset {
            offset: 0,
            complete: None,
        },
        length: None,
    };
    sender
        .part(&whitetext::HeaderMap::new(), &target)
        .await
        .unwrap();
    sender.send_data("ab").await.unwrap();
    // What came is kept, but the file is not copied for it yet.
    fx.staged(&[b"ab"]).await;
    let other = fx.patch("/file", "Content-Offset: 4\r\n\r\n4", &[PERSIST]);
    assert_eq!(other.await.status().as_u16(), 204);
    sender.finish().await.unwrap();
    assert_eq!(patch.await.unwrap().status().as_u16(), 409);
    assert_eq!(fx.read("file"), b"01234");
    fx.staged(&[]).await;
}

#[cfg(feature = "caldav")]
#[tokio::test]
async fn calendar_objects_are_not_patched() {
    let fx = start_with(|fs| fs.with_byterange_patch().with_caldav()).await;
    let made = fx.send(Method::MKCALENDAR, "/calendar/", &[]).await;
    assert_eq!(made.status().as_u16(), 201);
    let content = "Content-Offset: 0\r\n\r\nBEGIN:VCALENDAR";
    for fields in [&[][..], &[PERSIST]] {
        let response = fx.patch("/calendar/a.ics", content, fields).await;
        assert_eq!(response.status().as_u16(), 405);
        let response = fx.patch("/a.ics", content, fields).await;
        assert!(response.status().is_success());
    }
}

#[cfg(feature = "webdav-prefer")]
#[tokio::test]
async fn returns_the_file() {
    let fx = start().await;
    fx.write("file", b"0123");
    let prefer = [("prefer", "return=representation, transaction=persist")];
    let response = fx.patch("/file", "Content-Offset: 4\r\n\r\n45", &prefer);
    let response = response.await;
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(response.body.collect().await.unwrap(), b"012345");
}

/// Every kind of write to a file is recorded, and a new file starts afresh.
#[cfg(feature = "webdav-sync")]
#[tokio::test]
async fn records_changes() {
    let fx = start_with(|fs| fs.with_sync().with_byterange_patch()).await;
    let report = async |token: &str| {
        let head = fx.head(Method::REPORT, "/", &[("depth", "0")]);
        let query = format!(
            "<D:sync-collection xmlns:D=\"DAV:\"><D:sync-token>{token}</D:sync-token>\
             <D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>"
        );
        let response = fx.client.request(Request::new(head, Body::full(query)));
        let body = response.await.unwrap().body.collect().await.unwrap();
        String::from_utf8(body).unwrap()
    };
    let token = |answer: &str| {
        let (_, rest) = answer.split_once("sync-token>").unwrap();
        rest.split_once('<').unwrap().0.to_owned()
    };
    let mut last = token(&report("").await);
    for fields in [&[][..], &[PERSIST]] {
        for (content, status) in [("abc", 201), ("de", 204)] {
            let offset = if status == 201 { 0 } else { 3 };
            let patch = format!("Content-Offset: {offset}\r\n\r\n{content}");
            let response = fx.patch("/file", &patch, fields).await;
            assert_eq!(response.status().as_u16(), status);
            let answer = report(&last).await;
            assert!(answer.contains("/file<"), "{fields:?}: {answer}");
            last = token(&answer);
        }
        assert_eq!(
            fx.send(Method::DELETE, "/file", &[])
                .await
                .status()
                .as_u16(),
            204
        );
        last = token(&report(&last).await);
    }
}

#[tokio::test]
async fn new_files_have_no_old_properties() {
    let fx = start().await;
    for fields in [&[][..], &[PERSIST]] {
        fx.write("file", b"");
        let set = "<D:propertyupdate xmlns:D=\"DAV:\"><D:set><D:prop>\
            <x xmlns=\"urn:x\">old</x></D:prop></D:set></D:propertyupdate>";
        let head = fx.head(Method::PROPPATCH, "/file", &[]);
        let request = Request::new(head, Body::full(set));
        let response = fx.client.request(request).await.unwrap();
        assert_eq!(response.status().as_u16(), 207);
        // Not by the server, which would remove the property too.
        std::fs::remove_file(fx.dir.0.join("file")).unwrap();
        let made = fx.patch("/file", "Content-Offset: 0\r\n\r\nnew", fields);
        assert_eq!(made.await.status().as_u16(), 201);
        let found = fx.send(Method::PROPFIND, "/file", &[("depth", "0")]).await;
        let found = found.body.collect().await.unwrap();
        assert!(!String::from_utf8(found).unwrap().contains("urn:x"));
    }
}

#[tokio::test]
async fn failed_uploads_say_what_applied() {
    let fx = start().await;
    let gap = "Content-Range: bytes 9-9/10\r\n\r\nx";
    let nothing = fx.patch("/file", gap, &[PERSIST]).await;
    assert_eq!(nothing.status().as_u16(), 409);
    assert_eq!(field(&nothing, "preference-applied"), None);
    let short = "Content-Range: bytes 0-9/10\r\n\r\nabc";
    let kept = fx.patch("/file", short, &[PERSIST]).await;
    assert_eq!(kept.status().as_u16(), 400);
    let applied = field(&kept, "preference-applied");
    assert_eq!(applied.as_deref(), Some("transaction=persist"));
    assert_eq!(fx.read("file"), b"abc");
}

#[tokio::test]
async fn data_is_bounded_by_the_length_limit() {
    let fx = start_with(|fs| fs.with_max_put(10).with_byterange_patch()).await;
    // Parts that write the same bytes again.
    let part = PatchPart::write(0, "012345", None);
    let twice = [part.clone(), part.clone()];
    assert_eq!(fx.each(b"", &twice, &[]).await, (400, vec![]));
    assert_eq!(fx.each(b"", &[part], &[]).await.0, 204);
    fx.staged(&[]).await;
}
