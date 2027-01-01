use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::etag::EntityTag;
use crate::{HeaderName, Method, RequestHead, ResponseHead, StatusCode, Uri};

const DOCUMENT: &[u8] = b"The document that is uploaded.";

fn head() -> RequestHead {
    let uri = Uri::from_bytes(b"http://example.com/document").unwrap();
    let mut head = RequestHead::from_uri(Method::POST, uri);
    for (name, value) in [
        (HeaderName::CONTENT_TYPE, "text/plain"),
        (HeaderName::CONTENT_LENGTH, "30"),
        (HeaderName::IF_MATCH, "\"old\""),
        (HeaderName::PREFER, "return=minimal"),
    ] {
        head.headers.append(name, HeaderValue::from_static(value));
    }
    head
}

fn answer(status: u16, fields: &[(&str, &str)]) -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::from_u16(status).unwrap());
    for (name, value) in fields {
        let name = name.parse().unwrap();
        head.headers.append(name, value.parse().unwrap());
    }
    head
}

fn field(request: &UploadRequest, name: &str) -> Vec<String> {
    let values = request.head.headers.get_all(name);
    values.map(|v| v.to_str().unwrap().into()).collect()
}

fn next(upload: &SegmentedUpload) -> UploadRequest {
    upload.request(&head()).unwrap().unwrap()
}

/// What a request does, in short.
fn does(upload: &SegmentedUpload) -> String {
    match upload.request(&head()).unwrap() {
        Some(request) => format!("{} {:?}", request.head.method, request.range),
        None => format!("{:?}", upload.outcome().unwrap()),
    }
}

/// A server that keeps what it gets, with an entity tag per change.
#[derive(Default)]
struct Server {
    document: Option<Vec<u8>>,
    version: u32,
}

impl Server {
    fn fields(&self) -> (String, String) {
        let length = self.document.as_ref().map_or(0, Vec::len);
        (format!("{length}"), format!("\"{}\"", self.version))
    }

    /// Handles the first `most` bytes of the content of `request`. If there
    /// are more, there is no answer.
    fn handle(&mut self, request: &UploadRequest, most: usize) -> Option<ResponseHead> {
        let (length, tag) = self.fields();
        if request.head.method == Method::HEAD {
            assert_eq!(request.content_length(), 0);
            return Some(match self.document {
                Some(_) => answer(200, &[("content-length", &length), ("etag", &tag)]),
                None => answer(404, &[]),
            });
        }
        assert_eq!(request.head.method, Method::PATCH);
        assert_eq!(
            field(request, "prefer"),
            ["transaction=persist", "return=minimal"]
        );
        let exists = self.document.is_some();
        let made = field(request, "if-none-match") == ["*"];
        let changed = field(request, "if-match").iter().any(|t| *t != tag);
        if (made && exists) || changed {
            return Some(answer(412, &[]));
        }
        assert!(made || exists);

        let range = request.range.start as usize..request.range.end as usize;
        let content = [&request.before, &DOCUMENT[range], &request.after].concat();
        assert_eq!(content.len() as u64, request.content_length());
        let media_type = field(request, "content-type").remove(0);
        let media_type = MediaType::parse(media_type.as_bytes()).unwrap();
        let format = Format::from_media_type(&media_type).unwrap();
        let mut parser = Parser::new(&format, Limits::default());
        parser.push(&content[..most.min(content.len())]);
        let whole = most >= content.len();
        if whole {
            parser.finish();
        }
        let length = self.document.as_ref().map_or(0, Vec::len) as u64;
        let mut resource = Resource::new(length, ApplyLimits::default());
        while let Some(event) = parser.next().unwrap() {
            match event {
                Event::Part(part) => {
                    let name = HeaderName::CONTENT_TYPE;
                    assert_eq!(part.headers.get(name).unwrap().as_bytes(), b"text/plain");
                    if resource.part(&part.target).is_err() {
                        return Some(answer(409, &[]));
                    }
                }
                Event::Data(data) => {
                    let start = resource.position() as usize;
                    resource.write(data.len() as u64).unwrap();
                    let document = self.document.get_or_insert_default();
                    document.truncate(start);
                    document.extend_from_slice(&data);
                    self.version += 1;
                }
                _ => {}
            }
        }
        whole.then(|| {
            self.document.get_or_insert_default();
            let (_, tag) = self.fields();
            answer(if exists { 204 } else { 201 }, &[("etag", &tag)])
        })
    }
}

/// Uploads with every request of `cuts` interrupted after so many bytes, or
/// before the answer.
fn run(mut upload: SegmentedUpload, cuts: &[usize]) -> Server {
    let mut server = Server::default();
    let mut cuts = cuts.iter();
    for _ in 0..200 {
        let Some(request) = upload.request(&head()).unwrap() else {
            assert_eq!(upload.outcome(), Some(Ok(())));
            return server;
        };
        let cut = cuts.next();
        let most = cut.copied().unwrap_or(usize::MAX);
        match server.handle(&request, most) {
            Some(response) if cut.is_none() => upload.on_response(&response),
            _ => upload.on_interruption(),
        }
    }
    panic!("the upload does not end: {upload:?}");
}

#[test]
fn uploads_whatever_is_interrupted() {
    let total = DOCUMENT.len() as u64;
    for format in [Format::Message, Format::Binary, {
        Format::Multipart(Boundary::new("b").unwrap())
    }] {
        for segment in [1, 7, 29, 30, 100] {
            let upload = SegmentedUpload::new(total, segment)
                .unique(true)
                .formats(vec![format.clone()]);
            for cuts in [
                &[][..],
                &[0],
                &[90],
                &[200],
                &[95, 0, 95],
                &[90, 200, 0, 90],
                &[200, 200, 200],
            ] {
                let server = run(upload.clone(), cuts);
                assert_eq!(server.document.as_deref(), Some(DOCUMENT), "{cuts:?}");
            }
        }
    }
    for cuts in [&[][..], &[0], &[200, 0, 200]] {
        let server = run(SegmentedUpload::new(0, 5).unique(true), cuts);
        assert_eq!(server.document.as_deref(), Some(&b""[..]));
    }
}

#[test]
fn goes_on_with_an_earlier_upload() {
    for length in [0, 12, 30] {
        let mut server = Server {
            document: Some(DOCUMENT[..length].to_vec()),
            version: 5,
        };
        let mut upload = SegmentedUpload::resume(30, 10);
        assert_eq!(does(&upload), "HEAD 0..0");
        while let Some(request) = upload.request(&head()).unwrap() {
            upload.on_response(&server.handle(&request, usize::MAX).unwrap());
        }
        assert_eq!(server.document.as_deref(), Some(DOCUMENT));
        assert_eq!((upload.offset(), upload.stalled()), (30, 0));
    }
}

#[test]
fn guards_the_document() {
    let mut upload = SegmentedUpload::new(30, 10);
    let first = next(&upload);
    assert_eq!(field(&first, "if-none-match"), ["*"]);
    assert_eq!(field(&first, "if-match"), [""; 0]);
    assert_eq!(field(&first, "content-length"), [""; 0]);
    upload.on_response(&answer(201, &[("etag", "\"1\"")]));
    let second = next(&upload);
    assert_eq!(field(&second, "if-none-match"), [""; 0]);
    assert_eq!(field(&second, "if-match"), ["\"1\""]);
    // A weak one would never match.
    upload.on_response(&answer(204, &[("etag", "W/\"2\"")]));
    assert_eq!(field(&next(&upload), "if-match"), [""; 0]);
    assert!(EntityTag::parse(b"W/\"2\"").unwrap().is_weak());

    // Something else is there from the start.
    let mut upload = SegmentedUpload::new(30, 10);
    upload.on_response(&answer(412, &[]));
    assert_eq!(upload.outcome(), refused(412));
    // Or later on, whatever `HEAD` would say.
    let mut upload = SegmentedUpload::new(30, 10);
    upload.on_response(&answer(201, &[("etag", "\"1\"")]));
    upload.on_response(&answer(412, &[]));
    assert_eq!(upload.outcome(), Some(Err(UploadFailure::Changed)));
}

fn refused(status: u16) -> Option<Result<(), UploadFailure>> {
    let status = StatusCode::from_u16(status).unwrap();
    Some(Err(UploadFailure::Refused(status)))
}

#[test]
fn does_not_go_on_with_another_document() {
    let head = |length: &str, tag: &str| answer(200, &[("content-length", length), ("etag", tag)]);
    // One that was there before the first request, maybe.
    for unique in [false, true] {
        let mut upload = SegmentedUpload::new(30, 10).unique(unique);
        upload.on_interruption();
        upload.on_response(&head("5", "\"x\""));
        if unique {
            assert_eq!(does(&upload), "PATCH 5..15");
            assert_eq!(field(&next(&upload), "if-match"), ["\"x\""]);
        } else {
            assert_eq!(upload.outcome(), Some(Err(UploadFailure::Exists)));
        }
    }
    // One that came after a success: ten bytes were confirmed.
    for (length, tag, goes_on) in [
        ("10", "\"1\"", true),
        ("10", "W/\"2\"", true),
        ("10", "\"2\"", false),
        ("9", "\"1\"", false),
        ("15", "\"2\"", true),
        ("21", "\"2\"", false),
    ] {
        let mut upload = SegmentedUpload::new(30, 10);
        upload.on_response(&answer(201, &[("etag", "\"1\"")]));
        upload.on_interruption();
        upload.on_response(&head(length, tag));
        let changed = Some(Err(UploadFailure::Changed));
        let expected = if goes_on { None } else { changed };
        assert_eq!(upload.outcome(), expected, "{length} {tag}");
        if goes_on {
            // The one that was interrupted may have come in meanwhile.
            upload.on_response(&answer(412, &[]));
            assert_eq!(does(&upload), "HEAD 0..0");
        }
    }
    // With nobody else, the server lost some, and gets it again.
    let mut upload = SegmentedUpload::new(30, 10).unique(true);
    upload.on_response(&answer(201, &[("etag", "\"1\"")]));
    upload.on_interruption();
    let mut other = upload.clone();
    upload.on_response(&head("4", "\"2\""));
    assert_eq!(does(&upload), "PATCH 4..14");
    assert_eq!(upload.stalled(), 1);
    // Up to where it was before, with the entity tag of then.
    upload.on_interruption();
    upload.on_response(&head("10", "\"3\""));
    assert_eq!(does(&upload), "PATCH 10..20");
    // But the same length with another entity tag is none of that.
    other.on_response(&head("10", "\"2\""));
    assert_eq!(other.outcome(), Some(Err(UploadFailure::Changed)));
    // It went, and another came.
    let mut upload = SegmentedUpload::new(30, 10);
    upload.on_response(&answer(201, &[]));
    upload.on_interruption();
    upload.on_response(&answer(404, &[]));
    assert_eq!(does(&upload), "PATCH 0..10");
    upload.on_response(&answer(412, &[]));
    upload.on_response(&head("5", "\"x\""));
    assert_eq!(upload.outcome(), Some(Err(UploadFailure::Exists)));
}

#[test]
fn sends_the_last_segment_again() {
    // The length may come before the data, so it does not say that all is
    // there.
    let mut upload = SegmentedUpload::new(30, 20);
    upload.on_response(&answer(201, &[]));
    for _ in 0..2 {
        assert_eq!(does(&upload), "PATCH 20..30");
        upload.on_interruption();
        upload.on_response(&answer(200, &[("content-length", "30")]));
    }
    assert_eq!(
        (does(&upload).as_str(), upload.stalled()),
        ("PATCH 20..30", 2)
    );
    upload.on_response(&answer(204, &[]));
    assert_eq!(upload.outcome(), Some(Ok(())));
}

#[test]
fn passes_over_interim_responses() {
    let mut upload = SegmentedUpload::new(30, 20);
    for expected in ["PATCH 0..20", "PATCH 20..30"] {
        for status in [100, 102, 103] {
            upload.on_response(&answer(status, &[]));
            assert_eq!(does(&upload), expected);
        }
        upload.on_response(&answer(201, &[]));
    }
    assert_eq!(upload.outcome(), Some(Ok(())));
}

#[test]
fn replaces_what_conflicts() {
    let mut head = head();
    for (name, value) in [
        (HeaderName::CONTENT_OFFSET, "5"),
        (HeaderName::PREFER, "transaction=atomic"),
    ] {
        head.headers.append(name, HeaderValue::from_static(value));
    }
    let request = SegmentedUpload::new(30, 20)
        .request(&head)
        .unwrap()
        .unwrap();
    assert_eq!(field(&request, "content-offset"), [""; 0]);
    let prefer = field(&request, "prefer");
    let prefer = crate::prefer::Prefer::parse(prefer.iter().map(String::as_bytes));
    assert_eq!(
        prefer.transaction(),
        Some(crate::prefer::Transaction::Persist)
    );
    let longest = SegmentedUpload::new(u64::MAX, u64::MAX);
    assert_eq!(next(&longest).content_length(), u64::MAX);
}

#[test]
fn sends_smaller_segments() {
    let mut upload = SegmentedUpload::new(30, 100);
    for range in ["0..30", "0..15", "0..7"] {
        assert_eq!(does(&upload), format!("PATCH {range}"));
        upload.on_response(&answer(413, &[]));
    }
    assert_eq!(
        (does(&upload).as_str(), upload.segment()),
        ("PATCH 0..3", 3)
    );
    upload.on_response(&answer(413, &[]));
    assert_eq!(does(&upload), "PATCH 0..1");
    upload.on_response(&answer(413, &[]));
    assert_eq!(upload.outcome(), refused(413));
}

#[test]
fn falls_back() {
    let all = || {
        let boundary = Boundary::new("b").unwrap();
        let formats = vec![Format::Message, Format::Multipart(boundary), Format::Binary];
        SegmentedUpload::new(30, 10).formats(formats)
    };
    // To another format.
    let mut upload = all();
    let binary = [("accept-patch", "text/x, application/byteranges")];
    upload.on_response(&answer(415, &binary));
    let request = next(&upload);
    assert_eq!(field(&request, "content-type"), [APPLICATION_BYTERANGES]);
    // To a `PUT`.
    upload.on_response(&answer(415, &binary));
    let request = next(&upload);
    assert_eq!(request.head.method, Method::PUT);
    assert_eq!(field(&request, "content-type"), ["text/plain"]);
    assert_eq!(field(&request, "if-none-match"), ["*"]);
    assert_eq!(field(&request, "prefer"), ["return=minimal"]);
    assert_eq!((request.range, request.before), (0..30, vec![]));
    let mut interrupted = upload.clone();
    interrupted.on_interruption();
    let outcome = interrupted.outcome();
    assert_eq!(outcome, Some(Err(UploadFailure::Interrupted)));
    upload.on_response(&answer(201, &[]));
    assert_eq!(upload.outcome(), Some(Ok(())));

    for status in [404, 405, 415, 501] {
        let mut upload = all();
        upload.on_response(&answer(status, &[]));
        assert_eq!(does(&upload), "PUT 0..30", "{status}");
        // But not once the document is there.
        let mut upload = all();
        upload.on_response(&answer(201, &[]));
        upload.on_response(&answer(status, &binary));
        assert_eq!(upload.outcome(), refused(status), "{status}");
    }
}

#[test]
fn counts_failures() {
    let mut upload = SegmentedUpload::new(30, 10);
    upload.on_response(&answer(503, &[]));
    upload.on_response(&answer(429, &[]));
    upload.on_interruption();
    assert_eq!((does(&upload).as_str(), upload.stalled()), ("HEAD 0..0", 3));
    // Nothing was made: this is no progress yet.
    upload.on_response(&answer(404, &[]));
    assert_eq!(
        (does(&upload).as_str(), upload.stalled()),
        ("PATCH 0..10", 3)
    );
    upload.on_response(&answer(201, &[]));
    assert_eq!(upload.stalled(), 0);
    upload.on_response(&answer(500, &[]));
    upload.on_response(&answer(200, &[("content-length", "14")]));
    assert_eq!(
        (does(&upload).as_str(), upload.stalled()),
        ("PATCH 14..24", 0)
    );
    upload.on_response(&answer(204, &[]));
    assert_eq!((upload.offset(), upload.stalled()), (24, 0));

    for fields in [
        &[][..],
        &[("content-length", "x")],
        &[("content-length", "+1")],
    ] {
        let mut upload = SegmentedUpload::resume(30, 10);
        upload.on_response(&answer(200, fields));
        assert_eq!(upload.outcome(), Some(Err(UploadFailure::NoLength)));
    }
}
