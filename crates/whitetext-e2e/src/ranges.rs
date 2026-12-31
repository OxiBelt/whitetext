//! Byte range patches (draft-ietf-httpapi-patch-byterange-05).
//!
//! `range-client <protocol> <collection> <patch | whole>` writes files in
//! `collection`, a URL with a slash at the end:
//!
//! - `patch`, for `dav-server`, which takes the patches: in every format, at
//!   once and streamed, atomic and persisting, uploads in segments, also
//!   after an interruption, and what the server refuses;
//! - `whole`, for a server that has only `PUT`: an upload in segments turns
//!   into that of the whole file.
//!
//! The client prints a `PASS` or `FAIL` line per check and fails when any
//! check failed.

use std::io::Cursor;
use std::time::Duration;

use whitetext::byterange_patch::{self, ContentOffset, Format, Patch, PatchPart, Target};
use whitetext::client::{Client, SegmentOptions};
use whitetext::patch::AcceptPatch;
use whitetext::{Body, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, Request};
use whitetext::{RequestHead, Response, StatusCode, Uri};

use crate::transport;

/// The most content that the client reads.
const LIMIT: usize = 1 << 20;
/// The length of an uploaded file, and of a segment.
const UPLOAD: usize = 100_000;
const SEGMENT: usize = 30_000;
/// How long the client waits for all checks.
const TIMEOUT: Duration = Duration::from_secs(30);

/// The values of `Prefer`.
const TRANSACTIONS: [&str; 2] = ["transaction=atomic", "transaction=persist"];

/// Runs the client checks in `collection`.
pub(crate) async fn client(protocol: &str, collection: &str, mode: &str) -> Result<(), String> {
    let client = transport::client(protocol)?.build();
    let peer = Peer {
        client: &client,
        collection,
    };
    let checks = async {
        match mode {
            "patch" => Ok(vec![
                ("accept-patch", peer.accept_patch().await),
                ("formats", peer.formats().await),
                ("streamed", peer.streamed().await),
                ("segments", peer.segments(StatusCode::NO_CONTENT).await),
                ("interrupted", peer.interrupted().await),
                ("refused", peer.refused().await),
            ]),
            "whole" => Ok(vec![("segments", peer.segments(StatusCode::CREATED).await)]),
            _ => Err(format!("unknown mode {mode}")),
        }
    };
    let results = tokio::time::timeout(TIMEOUT, checks)
        .await
        .map_err(|_| format!("no result within {TIMEOUT:?}"))??;
    let mut failed = Vec::new();
    for (name, result) in results {
        match result {
            Ok(()) => println!("PASS {name}"),
            Err(failure) => {
                println!("FAIL {name}: {failure}");
                failed.push(name);
            }
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("checks failed: {}", failed.join(", ")))
    }
}

/// The server that the client checks.
struct Peer<'a> {
    client: &'a Client,
    collection: &'a str,
}

/// Bytes that tell their place.
fn content(length: usize) -> Vec<u8> {
    (0..length).map(|n| (n % 251) as u8).collect()
}

fn formats() -> Result<[Format; 3], String> {
    let boundary = whitetext::multipart::random_boundary().map_err(|error| error.to_string())?;
    Ok([Format::Message, Format::Multipart(boundary), Format::Binary])
}

impl Peer<'_> {
    fn head(&self, method: Method, name: &str) -> Result<RequestHead, String> {
        let uri = format!("{}{name}", self.collection);
        let uri = Uri::from_bytes(uri.as_bytes()).map_err(|error| format!("{uri}: {error}"))?;
        Ok(RequestHead::from_uri(method, uri))
    }

    /// Sends `request`, whose answer must have `status`.
    async fn send(
        &self,
        request: Request<Body>,
        status: StatusCode,
    ) -> Result<Response<Body>, String> {
        let method = request.method().clone();
        let response = self
            .client
            .request(request)
            .await
            .map_err(|error| format!("{method}: {error}"))?;
        if response.status() == status {
            Ok(response)
        } else {
            let got = response.status();
            Err(format!("{method}: {got}, expected {status}"))
        }
    }

    async fn put(&self, name: &str, data: &[u8]) -> Result<(), String> {
        let request = Request::new(self.head(Method::PUT, name)?, Body::full(data));
        let response = self.client.request(request).await;
        let status = response.map_err(|error| error.to_string())?.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(format!("PUT: {status}"))
        }
    }

    /// Checks that the file `name` has the content `expected`, and removes
    /// it.
    async fn take(&self, name: &str, expected: &[u8]) -> Result<(), String> {
        let get = Request::new(self.head(Method::GET, name)?, Body::empty());
        let response = self.send(get, StatusCode::OK).await?;
        let got = response.body.collect_limited(LIMIT).await;
        let got = got.map_err(|error| format!("GET: {error}"))?;
        if got != expected {
            let (got, expected) = (got.len(), expected.len());
            return Err(format!("{got} bytes, not the {expected} expected"));
        }
        let delete = Request::new(self.head(Method::DELETE, name)?, Body::empty());
        self.send(delete, StatusCode::NO_CONTENT).await.map(drop)
    }

    /// `OPTIONS` names the formats (§5).
    async fn accept_patch(&self) -> Result<(), String> {
        let request = Request::new(self.head(Method::OPTIONS, "")?, Body::empty());
        let response = self.send(request, StatusCode::OK).await?;
        let accepted = AcceptPatch::from_headers(&response.head.headers);
        let accepted = accepted.ok().flatten().ok_or("no Accept-Patch")?;
        for format in formats()? {
            if !accepted.accepts(format.essence().as_bytes()) {
                return Err(format!("no {} in Accept-Patch", format.essence()));
            }
        }
        Ok(())
    }

    /// The head of a `PATCH` that prefers `transaction`.
    fn patch(&self, name: &str, transaction: &'static str) -> Result<RequestHead, String> {
        let mut head = self.head(Method::PATCH, name)?;
        let prefer = HeaderValue::from_static(transaction);
        head.headers.append(HeaderName::PREFER, prefer);
        Ok(head)
    }

    /// Every format changes and extends a file.
    async fn formats(&self) -> Result<(), String> {
        for format in formats()? {
            for transaction in TRANSACTIONS {
                let mut parts = vec![PatchPart::write(8, "89ab", Some(12))];
                let mut expected = b"0123456789ab".to_vec();
                if format != Format::Message {
                    parts.push(PatchPart::write(0, "xyz", None));
                    parts.push(PatchPart::set_length(11));
                    expected = b"xyz3456789a".to_vec();
                }
                self.put("formats", b"0123456789").await?;
                let head = self.patch("formats", transaction)?;
                let request = byterange_patch::request(head, &parts.into(), format.clone())
                    .map_err(|error| error.to_string())?;
                let changed = async {
                    let response = self.send(request, StatusCode::NO_CONTENT).await?;
                    let applied = response.headers().get(HeaderName::PREFERENCE_APPLIED);
                    if applied.map(HeaderValue::as_bytes) != Some(transaction.as_bytes()) {
                        return Err(format!("Preference-Applied: {applied:?}"));
                    }
                    self.take("formats", &expected).await
                };
                let changed = changed.await;
                changed.map_err(|error| format!("{} {transaction}: {error}", format.essence()))?;
            }
        }
        Ok(())
    }

    /// A patch whose end is not known when it starts.
    async fn streamed(&self) -> Result<(), String> {
        for format in formats()? {
            let mut head = self.patch("streamed", TRANSACTIONS[1])?;
            let content_type = format.content_type();
            head.headers.append(HeaderName::CONTENT_TYPE, content_type);
            let (mut sender, body) = byterange_patch::channel(format, 1);
            let data = content(UPLOAD);
            let sending = async {
                let start = ContentOffset {
                    offset: 0,
                    complete: None,
                };
                let target = Target::Offset {
                    start,
                    length: None,
                };
                sender.part(&HeaderMap::new(), &target).await?;
                for piece in data.chunks(7000) {
                    sender.send_data(piece).await?;
                }
                sender.finish().await
            };
            let request = self.send(Request::new(head, body), StatusCode::CREATED);
            let (sent, response) = tokio::join!(sending, request);
            response?;
            sent.map_err(|error: whitetext::Error| error.to_string())?;
            self.take("streamed", &data).await?;
        }
        Ok(())
    }

    async fn upload(&self, name: &str, data: &[u8], resume: bool) -> Result<StatusCode, String> {
        let options = SegmentOptions::new()
            .segment(SEGMENT)
            .retry_delay(Duration::from_millis(100))
            .unique(true)
            .resume(resume);
        let head = self.head(Method::PATCH, name)?;
        let mut data = Cursor::new(data);
        let response = self
            .client
            .upload_in_segments(head, &mut data, &options)
            .await;
        Ok(response.map_err(|error| error.to_string())?.status())
    }

    /// An upload in segments (§6), whose last answer has `status`.
    async fn segments(&self, status: StatusCode) -> Result<(), String> {
        let data = content(UPLOAD);
        let got = self.upload("segments", &data, false).await?;
        if got != status {
            return Err(format!("{got}, expected {status}"));
        }
        self.take("segments", &data).await
    }

    /// An upload whose first request breaks off goes on.
    async fn interrupted(&self) -> Result<(), String> {
        let data = content(UPLOAD);
        let mut head = self.patch("interrupted", TRANSACTIONS[1])?;
        let content_type = Format::Message.content_type();
        head.headers.append(HeaderName::CONTENT_TYPE, content_type);
        let (mut sender, body) = byterange_patch::channel(Format::Message, 1);
        let sending = async {
            let target = Target::Range {
                range: 0..UPLOAD as u64,
                complete: Some(UPLOAD as u64),
            };
            sender.part(&HeaderMap::new(), &target).await?;
            sender.send_data(&data[..SEGMENT]).await?;
            // It shows before the request ends.
            tokio::time::sleep(Duration::from_millis(300)).await;
            sender.abort(ErrorKind::BodyIncomplete.into()).await;
            Ok(())
        };
        let request = self.client.request(Request::new(head, body));
        let (sent, response) = tokio::join!(sending, request);
        sent.map_err(|error: whitetext::Error| error.to_string())?;
        if let Ok(response) = response {
            return Err(format!("{} to half a request", response.status()));
        }
        let head = Request::new(self.head(Method::HEAD, "interrupted")?, Body::empty());
        let response = self.send(head, StatusCode::OK).await?;
        let length = response.headers().get(HeaderName::CONTENT_LENGTH);
        if length.map(HeaderValue::as_bytes) != Some(SEGMENT.to_string().as_bytes()) {
            return Err(format!("Content-Length: {length:?}, expected {SEGMENT}"));
        }
        // Not without the wish to.
        let again = self.upload("interrupted", &data, false).await?;
        if again != StatusCode::PRECONDITION_FAILED {
            return Err(format!("{again} to a new upload"));
        }
        let status = self.upload("interrupted", &data, true).await?;
        if !status.is_success() {
            return Err(format!("{status} to the rest"));
        }
        self.take("interrupted", &data).await
    }

    /// Refused patches leave the file as it was.
    async fn refused(&self) -> Result<(), String> {
        self.put("refused", b"0123").await?;
        for transaction in TRANSACTIONS {
            for (part, status) in [
                (PatchPart::write(5, "x", None), StatusCode::CONFLICT),
                // Above the quota of the server.
                (
                    PatchPart::write(4, "x", Some(1 << 30)),
                    StatusCode::INSUFFICIENT_STORAGE,
                ),
            ] {
                let head = self.patch("refused", transaction)?;
                let patch = Patch::from(vec![part]);
                let request = byterange_patch::request(head, &patch, Format::Message)
                    .map_err(|error| error.to_string())?;
                self.send(request, status).await?;
            }
        }
        self.take("refused", b"0123").await
    }
}
