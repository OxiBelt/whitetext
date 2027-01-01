//! `byterange_upload`: uploads in segments
//! (draft-ietf-httpapi-patch-byterange-05 §6) to a server that fails.
//!
//! The input is a document, a segment size and formats, bits for the kind of
//! server, client and document that is there, then what the server does with
//! each request.

use whitetext_core::byterange_patch::{
    ApplyLimits, Event, Format, Limits, Parser, Resource, SegmentedUpload, UploadFailure,
    UploadRequest,
};
use whitetext_core::media_type::MediaType;
use whitetext_core::{HeaderName, HeaderValue, Method, RequestHead, ResponseHead, StatusCode, Uri};

use crate::byterange_patch::format;
use crate::input::Input;

/// Answers without doing what the request asks for.
const REFUSALS: [u16; 16] = [
    302, 400, 401, 404, 405, 408, 409, 410, 412, 413, 415, 429, 500, 501, 503, 507,
];

/// What the server is like, as bits.
mod mode {
    /// It gives entity tags.
    pub const TAGS: u8 = 1;
    /// The client says that the URI is unique.
    pub const UNIQUE: u8 = 2;
    /// The client goes on with an earlier upload.
    pub const RESUME: u8 = 4;
    /// There is a document of somebody else.
    pub const OTHER: u8 = 8;
    /// There is a start of the document.
    pub const START: u8 = 16;
    /// The document gets its whole length with the first part.
    pub const ALLOCATES: u8 = 32;
}

/// The `byterange_upload` fuzz target.
pub fn byterange_upload(data: &[u8]) {
    let mut input = Input::new(data);
    let document = input.short_field();
    let segment = u64::from(input.byte());
    let formats = (0..input.choose(4)).map(|n| format(input.byte().wrapping_add(n as u8)));
    let formats: Vec<Format> = formats.collect();
    let total = document.len() as u64;
    let bits = input.byte();
    let is = |bit| bits & bit != 0;
    let mut server = Server {
        document,
        stored: None,
        version: 0,
        tags: is(mode::TAGS),
        allocates: is(mode::ALLOCATES),
    };
    let upload = if is(mode::RESUME) {
        SegmentedUpload::resume(total, segment)
    } else {
        SegmentedUpload::new(total, segment).unique(is(mode::UNIQUE))
    };
    let mut upload = upload.formats(formats);
    // Whether the client takes what is there for its own.
    let adopts = is(mode::RESUME) || is(mode::UNIQUE);
    // A document that must stay as it is.
    let mut kept = None;
    // Whether somebody else changed the document in a way that the client
    // cannot always see, and whether it may say that somebody did.
    let mut unseen = false;
    let mut changed = is(mode::ALLOCATES);
    if is(mode::OTHER) {
        server.replace(input.byte());
        unseen = adopts;
        changed = true;
        kept = server.stored.clone().filter(|_| !adopts);
    } else if is(mode::START) {
        let length = usize::from(input.byte()).min(document.len());
        server.stored = Some(document[..length].to_vec());
        // It can be longer than the first segment.
        changed |= length as u64 > segment.max(1);
        // Its length says how much there is, except with these.
        unseen = is(mode::ALLOCATES);
        kept = server.stored.clone().filter(|_| !adopts);
    }

    let uri = Uri::from_bytes(b"http://example.com/document").unwrap();
    let mut head = RequestHead::from_uri(Method::PATCH, uri);
    head.headers.append(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );

    let mut last = None;
    let mut requests = 0;
    let mut no_length = false;
    // Whether the last `PATCH` succeeded, and nothing is in doubt since.
    let mut clean = !is(mode::RESUME);
    // Up to where the last one that succeeded wrote.
    let mut confirmed = 0;
    // The input ends, and with it what goes wrong.
    while let Some(request) = upload.request(&head).unwrap() {
        requests += 1;
        assert!(requests < 1200, "the upload does not end: {upload:?}");
        assert!(upload.outcome().is_none() && upload.offset() <= total);
        assert!(request.range.end <= total && upload.segment() > 0);
        let stalled = upload.stalled();
        let action = input.byte();
        let response = match action {
            // It gets only a part of the request.
            1 => {
                server.handle(&request, u64::from(input.byte()));
                None
            }
            // Its answer is lost.
            2 => {
                server.handle(&request, u64::MAX);
                None
            }
            3 => {
                let mut head = answer(*input.pick(&REFUSALS));
                if input.bool() {
                    let accepts = format(input.byte()).content_type();
                    head.headers.append(HeaderName::ACCEPT_PATCH, accepts);
                }
                Some(head)
            }
            // It loses data first.
            4 => {
                if let Some(stored) = &mut server.stored {
                    stored.truncate(usize::from(input.byte()));
                    server.version += 1;
                    // Zeros can be left of what it had allocated.
                    unseen |= !document.starts_with(stored);
                }
                changed = true;
                kept = None;
                server.handle(&request, u64::MAX)
            }
            5 => {
                server.stored = None;
                changed = true;
                kept = None;
                server.handle(&request, u64::MAX)
            }
            // Somebody else writes first.
            6 => {
                let length = input.byte();
                server.replace(length);
                changed = true;
                kept = None;
                let response = server.handle(&request, u64::MAX);
                if clean && (server.tags || requests == 1) {
                    kept = server.stored.clone();
                } else {
                    // Seen in what `HEAD` says, compared with what the
                    // server confirmed.
                    let shorter = !adopts && u64::from(length) < confirmed;
                    let same = server.tags && u64::from(length) == confirmed;
                    unseen |= confirmed == 0 || !(shorter || same);
                }
                response
            }
            7 => {
                let before = upload.clone();
                for status in [100, 102, 103] {
                    upload.on_response(&answer(status));
                }
                assert_eq!(format!("{before:?}"), format!("{upload:?}"));
                server.handle(&request, u64::MAX)
            }
            8 if request.head.method == Method::HEAD => {
                no_length = true;
                Some(answer(200))
            }
            _ => server.handle(&request, u64::MAX),
        };
        match &response {
            Some(response) => upload.on_response(response),
            None => upload.on_interruption(),
        }
        if action == 6 && kept.is_some() {
            // It is told at once.
            assert!(matches!(upload.outcome(), Some(Err(_))));
        }
        assert!(upload.stalled() <= stalled + 1);
        last = response.map(|response| response.status);
        if request.head.method == Method::PATCH {
            confirmed = match last {
                Some(status) if status.is_success() => request.range.end,
                _ => confirmed,
            };
        } else if matches!(last.map(|status| status.as_u16()), Some(404 | 410)) {
            confirmed = 0;
        }
        let success = last.is_some_and(StatusCode::is_success);
        clean = success && (clean || request.head.method == Method::PATCH);
    }

    if let Some(kept) = kept {
        assert_eq!(server.stored, Some(kept));
        assert!(matches!(upload.outcome(), Some(Err(_))));
    }
    match upload.outcome().unwrap() {
        Ok(()) => {
            assert!(last.unwrap().is_success());
            assert!(unseen || server.stored.as_deref() == Some(document));
        }
        Err(UploadFailure::Interrupted) => assert_eq!(last, None),
        Err(UploadFailure::Refused(status)) => {
            assert!(!status.is_success() && last == Some(status));
        }
        Err(UploadFailure::NoLength) => assert!(no_length || !last.unwrap().is_success()),
        Err(UploadFailure::Exists) => assert!(!adopts),
        // Or the server says so.
        Err(UploadFailure::Changed) => assert!(changed || last.unwrap() == 412),
        Err(failure) => panic!("{failure:?}"),
    }
}

/// A server that stores what it gets, whether or not the request ends.
struct Server<'a> {
    document: &'a [u8],
    stored: Option<Vec<u8>>,
    /// Counts the changes, for the entity tag.
    version: u32,
    tags: bool,
    allocates: bool,
}

fn answer(status: u16) -> ResponseHead {
    ResponseHead::new(StatusCode::from_u16(status).unwrap())
}

impl Server<'_> {
    fn tag(&self) -> HeaderValue {
        HeaderValue::from_vec(format!("\"{}\"", self.version).into_bytes()).unwrap()
    }

    fn describe(&self, status: u16) -> ResponseHead {
        let mut head = answer(status);
        if self.tags {
            head.headers.append(HeaderName::ETAG, self.tag());
        }
        head
    }

    /// Puts another document of `length` bytes in the place of this one.
    fn replace(&mut self, length: u8) {
        let other = self.document.iter().map(|byte| !byte);
        let other = other.chain(core::iter::repeat(b'x'));
        self.stored = Some(other.take(usize::from(length)).collect());
        self.version += 1;
    }

    fn write(&mut self, start: usize, data: &[u8]) {
        let stored = self.stored.get_or_insert_default();
        // Only what the client has can come.
        assert_eq!(data, &self.document[start..start + data.len()]);
        stored.resize(stored.len().max(start + data.len()), 0);
        stored[start..start + data.len()].copy_from_slice(data);
        self.version += 1;
    }

    /// Handles the first `most` bytes of the content; if there are more,
    /// nothing is answered.
    fn handle(&mut self, request: &UploadRequest, most: u64) -> Option<ResponseHead> {
        let headers = &request.head.headers;
        if request.head.method == Method::HEAD {
            assert_eq!(request.content_length(), 0);
            let Some(stored) = &self.stored else {
                return Some(answer(404));
            };
            let length = HeaderValue::from_u64(stored.len() as u64);
            let mut head = self.describe(200);
            head.headers.append(HeaderName::CONTENT_LENGTH, length);
            return Some(head);
        }
        let creates = headers.contains(HeaderName::IF_NONE_MATCH);
        let expected = headers.get(HeaderName::IF_MATCH);
        assert!(!creates || expected.is_none());
        let stale = expected.is_some_and(|tag| self.stored.is_none() || *tag != self.tag());
        if stale || creates && self.stored.is_some() {
            return Some(answer(412));
        }
        let range = &request.range;
        let range = usize::try_from(range.start).unwrap()..usize::try_from(range.end).unwrap();
        let data = &self.document[range];
        let content = [&request.before, data, &request.after].concat();
        assert_eq!(content.len() as u64, request.content_length());
        if request.head.method == Method::PUT {
            assert!(creates && content == self.document);
            if most < content.len() as u64 {
                return None;
            }
            self.write(0, &content);
            return Some(self.describe(201));
        }
        assert_eq!(request.head.method, Method::PATCH);
        let media_type = headers.get(HeaderName::CONTENT_TYPE).unwrap();
        let media_type = MediaType::parse(media_type.as_bytes()).unwrap();
        let format = Format::from_media_type(&media_type).unwrap();
        let cut = usize::try_from(most).map_or(content.len(), |most| most.min(content.len()));
        self.patch(&format, &content[..cut], cut == content.len())
    }

    fn patch(&mut self, format: &Format, content: &[u8], whole: bool) -> Option<ResponseHead> {
        if let Format::Multipart(boundary) = format
            && boundary.occurs_in(self.document)
        {
            // What a random boundary makes sure of.
            return Some(answer(400));
        }
        let mut parser = Parser::new(format, Limits::default());
        parser.push(content);
        if whole {
            parser.finish();
        }
        let length = self.stored.as_ref().map_or(0, Vec::len);
        let mut resource = Resource::new(length as u64, ApplyLimits::default());
        while let Some(event) = parser.next().unwrap() {
            match event {
                Event::Part(part) => {
                    let total = self.document.len() as u64;
                    assert_eq!(part.target.complete(), Some(total));
                    if resource.part(&part.target).is_err() {
                        return Some(answer(409));
                    }
                    if self.allocates {
                        let stored = self.stored.get_or_insert_default();
                        stored.resize(self.document.len().max(length), 0);
                        self.version += 1;
                    }
                }
                Event::Data(data) => {
                    let start = usize::try_from(resource.position()).unwrap();
                    resource.write(data.len() as u64).unwrap();
                    self.write(start, &data);
                }
                Event::PartEnd | Event::End => {}
            }
        }
        whole.then(|| {
            self.stored.get_or_insert_default();
            self.describe(204)
        })
    }
}
