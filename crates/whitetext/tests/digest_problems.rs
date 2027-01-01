//! `server::CheckIntegrity` and `integrity::read_problem`: the problem types
//! of draft-ietf-httpapi-digest-fields-problem-types-06 between the client
//! and the server.

#![cfg(all(
    feature = "h1",
    feature = "digest-problem-types",
    feature = "rustcrypto"
))]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use whitetext::client::Client;
use whitetext::integrity::{Integrity, IntegrityError, read_problem};
use whitetext::problem_details::ProblemDetails;
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::digest_fields::problem::{
    DigestProblem, InvalidDigest, MismatchedDigest, UnsupportedAlgorithm,
};
use whitetext::security::digest_fields::{Algorithm, IntegrityField};
use whitetext::server::{CheckIntegrity, Server, Service};
use whitetext::{
    Body, ErrorKind, Frame, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead,
    Response, ResponseHead, StatusCode, Uri,
};

/// The content and digest of the draft's figure 7, before it was changed.
const CONTENT: &str = "{\"hello\": \"world\"}\n";
const DIGEST: &str = "sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:";
const MD5: &str = "md5=:Uwq9xB4MJtDTknVOSEE1WA==:";
const SHORT: &str = "sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4:";

const REPR: HeaderName = IntegrityField::Representation.name();
const CONTENT_FIELD: HeaderName = IntegrityField::Content.name();

fn integrity() -> Integrity {
    Integrity::new(provider())
}

/// A service that reads the content and says 200 if it could, 418 if its
/// integrity check failed, and how often it was called.
fn service() -> (impl Service, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let service = move |request: Request<Body>| {
        counter.fetch_add(1, Ordering::Relaxed);
        async move {
            let status = match request.body.collect().await {
                Ok(_) => StatusCode::OK,
                Err(e) if matches!(e.kind(), ErrorKind::Integrity(_)) => {
                    StatusCode::from_u16(418).unwrap()
                }
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
            };
            Response::new(ResponseHead::new(status), Body::empty())
        }
    };
    (service, calls)
}

async fn serve(service: impl Service) -> SocketAddr {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    addr
}

fn put(addr: SocketAddr, fields: &[(HeaderName, &str)], body: Body) -> Request<Body> {
    let uri = Uri::from_bytes(format!("http://{addr}/items/123").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::PUT, uri);
    for (name, value) in fields {
        let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
        head.headers.append(name.clone(), value);
    }
    Request::new(head, body)
}

/// Sends the request; its status, header section and problem.
async fn send(request: Request<Body>) -> (StatusCode, HeaderMap, Option<DigestProblem>) {
    let response = Client::new().request(request).await.unwrap();
    let headers = response.headers().clone();
    let status = response.status();
    let problem = read_problem(&headers, response.body, 1 << 16)
        .await
        .unwrap();
    (status, headers, problem)
}

/// A streamed body with `trailers`.
fn streamed(content: &'static str, trailers: &[(HeaderName, &str)]) -> Body {
    let mut section = HeaderMap::new();
    for (name, value) in trailers {
        let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
        section.append(name.clone(), value);
    }
    let (mut tx, body) = Body::channel(4);
    tokio::spawn(async move {
        for piece in content.as_bytes().chunks(5) {
            if tx.send_data(piece.to_vec()).await.is_err() {
                return;
            }
        }
        let _ = tx.send_trailers(section).await;
    });
    body
}

fn unsupported(entries: &[(&str, &str)]) -> Option<DigestProblem> {
    let entries = entries.iter().map(|(algorithm, header)| {
        let (algorithm, header) = (Some((*algorithm).into()), Some((*header).into()));
        UnsupportedAlgorithm { algorithm, header }
    });
    Some(DigestProblem::UnsupportedAlgorithms(entries.collect()))
}

fn mismatched(header: &str) -> Option<DigestProblem> {
    let digest = whitetext::security::digest_fields::DigestField::parse(DIGEST.as_bytes()).unwrap();
    Some(DigestProblem::MismatchedValues(vec![MismatchedDigest {
        algorithm: Some("sha-256".into()),
        provided_digest: digest.get(Algorithm::Sha256).map(<[u8]>::to_vec),
        header: Some(header.into()),
    }]))
}

fn invalid(header: &str) -> Option<DigestProblem> {
    Some(DigestProblem::InvalidValues(vec![InvalidDigest {
        algorithm: Some("sha-512".into()),
        header: Some(header.into()),
        reason: Some("digest value is not 64 bytes long".into()),
    }]))
}

#[tokio::test]
async fn good_requests_pass() {
    let (service, calls) = service();
    let addr = serve(CheckIntegrity::new(integrity(), service)).await;
    let cases: [&[(HeaderName, &str)]; 5] = [
        &[],
        &[(REPR, DIGEST), (CONTENT_FIELD, DIGEST)],
        // Ignored: unsupported, not parsable, and a preference.
        &[(REPR, MD5)],
        &[(REPR, "sha-256=1")],
        &[(
            IntegrityField::Representation.preference_name(),
            "unixsum=3",
        )],
    ];
    for fields in cases {
        let (status, _, problem) = send(put(addr, fields, Body::from(CONTENT))).await;
        assert_eq!((status, problem), (StatusCode::OK, None), "{fields:?}");
    }
    let body = streamed(CONTENT, &[(REPR, DIGEST)]);
    assert_eq!(send(put(addr, &[], body)).await.0, StatusCode::OK);
    assert_eq!(calls.load(Ordering::Relaxed), 6);
}

#[tokio::test]
async fn mismatches_are_reported() {
    let (service, calls) = service();
    let addr = serve(CheckIntegrity::new(integrity(), service)).await;
    // Figures 7 and 8.
    let changed = "{\"hello\": \"woXYZ\"}\n";
    let request = put(addr, &[(REPR, DIGEST)], Body::from(changed));
    let (status, headers, problem) = send(request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(problem, mismatched("Repr-Digest"));
    assert!(!headers.contains(IntegrityField::Representation.preference_name()));
    // The service was called, and its response dropped.
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    let request = put(addr, &[], streamed(changed, &[(CONTENT_FIELD, DIGEST)]));
    assert_eq!(send(request).await.2, mismatched("Content-Digest"));

    // Both fields of both sections.
    let body = streamed(changed, &[(CONTENT_FIELD, DIGEST)]);
    let Some(DigestProblem::MismatchedValues(entries)) =
        send(put(addr, &[(REPR, DIGEST)], body)).await.2
    else {
        panic!("another problem");
    };
    assert_eq!(entries.len(), 2);

    // A digest of the whole representation cannot be checked on a part.
    let range = [
        (HeaderName::CONTENT_RANGE, "bytes 0-18/40"),
        (REPR, DIGEST),
        (CONTENT_FIELD, DIGEST),
    ];
    let request = put(addr, &range, Body::from(changed));
    assert_eq!(send(request).await.2, mismatched("Content-Digest"));
    let request = put(addr, &range, Body::from(CONTENT));
    assert_eq!(send(request).await.0, StatusCode::OK);
}

#[tokio::test]
async fn invalid_values_are_reported() {
    let (service, calls) = service();
    let addr = serve(CheckIntegrity::new(integrity(), service)).await;
    // Figures 5 and 6: the service is not even called.
    let request = put(addr, &[(REPR, SHORT)], Body::from(CONTENT));
    let (status, _, problem) = send(request).await;
    assert_eq!(
        (status, problem),
        (StatusCode::BAD_REQUEST, invalid("Repr-Digest"))
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    // In the trailer section, also in a field that cannot be checked.
    for fields in [&[][..], &[(HeaderName::CONTENT_RANGE, "bytes 0-18/40")]] {
        let request = put(addr, fields, streamed(CONTENT, &[(REPR, SHORT)]));
        assert_eq!(send(request).await.2, invalid("Repr-Digest"));
    }
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn unsupported_algorithms_are_reported_on_demand() {
    let strict = CheckIntegrity::new(integrity(), service().0)
        .refuse_unsupported()
        .refuse_unsupported_preferences();
    let required = integrity().require(IntegrityField::Representation);
    let required = CheckIntegrity::new(required, service().0);
    let (strict, required) = (serve(strict).await, serve(required).await);
    let want_repr = IntegrityField::Representation.preference_name();
    let want_content = IntegrityField::Content.preference_name();
    for addr in [strict, required] {
        let request = put(addr, &[(REPR, MD5)], Body::from(CONTENT));
        let (status, headers, problem) = send(request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(problem, unsupported(&[("md5", "Repr-Digest")]));
        let want = headers.get(&want_repr).unwrap();
        assert_eq!(want, "sha-512=10, sha-256=10, md5=0");
        assert!(!headers.contains(&want_content));

        // The client sends it again with an algorithm of the response.
        let again = integrity().accepted_by(&headers, IntegrityField::Representation);
        let again = again.unwrap().add_to_request(
            put(addr, &[], Body::from(CONTENT)),
            &[IntegrityField::Representation],
        );
        let digest = again.headers().get(REPR).unwrap().as_bytes();
        assert!(digest.starts_with(b"sha-512=:"));
        assert_eq!(send(again).await.0, StatusCode::OK);

        let request = put(addr, &[], streamed(CONTENT, &[(REPR, "foo=1")]));
        assert_eq!(
            send(request).await.2,
            unsupported(&[("foo", "Repr-Digest")])
        );
    }
    assert!(
        integrity()
            .accepted_by(&HeaderMap::new(), IntegrityField::Content)
            .is_none()
    );

    // Only the strict server minds another field, and preferences.
    let request = |addr| {
        let fields = [(REPR, DIGEST), (CONTENT_FIELD, MD5)];
        put(addr, &fields, Body::from(CONTENT))
    };
    assert_eq!(send(request(required)).await.0, StatusCode::OK);
    let (_, headers, problem) = send(request(strict)).await;
    assert_eq!(problem, unsupported(&[("md5", "Content-Digest")]));
    assert!(headers.contains(&want_content));
    let request = |addr| {
        let fields = [(REPR, DIGEST), (want_content.clone(), "md5=10")];
        put(addr, &fields, Body::from(CONTENT))
    };
    assert_eq!(send(request(required)).await.0, StatusCode::OK);
    assert_eq!(
        send(request(strict)).await.2,
        unsupported(&[("md5", "Want-Content-Digest")])
    );
}

#[tokio::test]
async fn sections_are_judged_together() {
    let required = integrity().require(IntegrityField::Representation);
    let (service, calls) = service();
    let addr = serve(CheckIntegrity::new(required, service)).await;
    for (header, trailer) in [(MD5, DIGEST), (DIGEST, MD5)] {
        let request = put(
            addr,
            &[(REPR, header)],
            streamed(CONTENT, &[(REPR, trailer)]),
        );
        assert_eq!(send(request).await.0, StatusCode::OK, "{header}");
    }
    // Neither has a supported algorithm.
    let request = put(addr, &[(REPR, MD5)], streamed(CONTENT, &[(REPR, "foo=1")]));
    let both = unsupported(&[("md5", "Repr-Digest"), ("foo", "Repr-Digest")]);
    assert_eq!(send(request).await.2, both);
    assert_eq!(calls.load(Ordering::Relaxed), 3);
    // No trailer section can follow.
    let request = put(addr, &[(REPR, MD5)], Body::from(CONTENT));
    assert_eq!(
        send(request).await.2,
        unsupported(&[("md5", "Repr-Digest")])
    );
    assert_eq!(calls.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn empty_content_is_checked_first() {
    // A service that does not read what is empty.
    let service = |request: Request<Body>| async move {
        assert!(request.body.is_empty());
        Response::new(ResponseHead::new(StatusCode::OK), Body::empty())
    };
    let addr = serve(CheckIntegrity::new(integrity(), service)).await;
    let request = put(addr, &[(REPR, DIGEST)], Body::empty());
    assert_eq!(send(request).await.2, mismatched("Repr-Digest"));
    let empty = "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:";
    for fields in [&[][..], &[(REPR, empty)]] {
        let request = put(addr, fields, Body::empty());
        assert_eq!(send(request).await.0, StatusCode::OK);
    }
    let required = integrity().require(IntegrityField::Representation);
    let addr = serve(CheckIntegrity::new(required, service)).await;
    let (_, problem) = blank(put(addr, &[], Body::empty())).await;
    assert_eq!(problem.detail(), Some("no usable repr-digest"));
}

#[tokio::test]
async fn empty_content_ends_as_it_did() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let service = move |request: Request<Body>| {
        let mut body = request.body;
        let tx = tx.clone();
        async move {
            assert!(body.is_empty());
            tx.send(body.frame().await).unwrap();
            Response::new(ResponseHead::new(StatusCode::OK), Body::empty())
        }
    };
    let service = CheckIntegrity::new(integrity(), service);
    let addr = SocketAddr::from(([127, 0, 0, 1], 80));
    let body = streamed("", &[(HeaderName::ETAG, "\"1\"")]).with_length(0);
    let response = service.call(put(addr, &[], body)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let Some(Some(Ok(Frame::Trailers(trailers)))) = rx.recv().await else {
        panic!("no trailers");
    };
    assert_eq!(trailers.get(HeaderName::ETAG).unwrap(), "\"1\"");

    // A body that its sender does not finish.
    let (sender, body) = Body::channel(1);
    drop(sender);
    service.call(put(addr, &[], body.with_length(0))).await;
    let Some(Some(Err(error))) = rx.recv().await else {
        panic!("no error");
    };
    assert!(matches!(error.kind(), ErrorKind::BodyIncomplete));
}

/// The problem details of a response whose problem is not of the draft.
async fn blank(request: Request<Body>) -> (HeaderMap, ProblemDetails) {
    let response = Client::new().request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let headers = response.headers().clone();
    let json = response.body.collect().await.unwrap();
    let copy = Body::from(json.clone());
    assert_eq!(read_problem(&headers, copy, 1 << 16).await.unwrap(), None);
    (headers, ProblemDetails::parse(&json).unwrap())
}

#[tokio::test]
async fn missing_fields_have_no_type() {
    let required = integrity().require(IntegrityField::Representation);
    let addr = serve(CheckIntegrity::new(required, service().0)).await;
    let want = IntegrityField::Representation.preference_name();
    for fields in [&[][..], &[(REPR, "sha-256=1")]] {
        let (headers, problem) = blank(put(addr, fields, Body::from(CONTENT))).await;
        assert_eq!(problem.problem_type(), "about:blank");
        assert_eq!(problem.detail(), Some("no usable repr-digest"));
        assert_eq!(headers.get(&want).unwrap(), "sha-512=10, sha-256=10");
    }
    let range = [(HeaderName::CONTENT_RANGE, "bytes 0-18/40"), (REPR, DIGEST)];
    let (headers, problem) = blank(put(addr, &range, Body::from(CONTENT))).await;
    let detail = "repr-digest cannot be checked on this message";
    assert_eq!(problem.detail(), Some(detail));
    assert!(!headers.contains(&want));
}

#[tokio::test]
async fn details_can_be_left_out() {
    let required = integrity().require(IntegrityField::Representation);
    let service = CheckIntegrity::new(required, service().0).without_details();
    let addr = serve(service).await;
    for fields in [&[][..], &[(REPR, MD5)], &[(REPR, SHORT)], &[(REPR, DIGEST)]] {
        let (headers, problem) = blank(put(addr, fields, Body::from("changed"))).await;
        assert_eq!(problem, ProblemDetails::for_status(StatusCode::BAD_REQUEST));
        assert!(!headers.contains(IntegrityField::Representation.preference_name()));
    }
}

#[tokio::test]
async fn the_service_sees_the_error() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let service = move |request: Request<Body>| {
        let tx = tx.clone();
        async move {
            let error = request.body.collect().await.unwrap_err();
            tx.send(error.into_kind()).unwrap();
            Response::new(ResponseHead::new(StatusCode::OK), Body::empty())
        }
    };
    let addr = serve(CheckIntegrity::new(integrity(), service).refuse_unsupported()).await;
    for (trailers, expected) in [
        (
            [(REPR, MD5)],
            IntegrityError::Missing(IntegrityField::Representation),
        ),
        (
            [(CONTENT_FIELD, SHORT)],
            IntegrityError::Mismatch(IntegrityField::Content),
        ),
        (
            [(REPR, DIGEST)],
            IntegrityError::Mismatch(IntegrityField::Representation),
        ),
    ] {
        let request = put(addr, &[], streamed("changed", &trailers));
        assert_eq!(send(request).await.0, StatusCode::BAD_REQUEST);
        let Some(ErrorKind::Integrity(error)) = rx.recv().await else {
            panic!("another error");
        };
        assert_eq!(error, expected);
    }
}

#[tokio::test]
async fn other_content_is_no_problem() {
    let mut headers = HeaderMap::new();
    let none = read_problem(&headers, Body::from("x"), 10).await.unwrap();
    assert_eq!(none, None);
    let json = HeaderValue::from_static("application/problem+json; charset=utf-8");
    headers.insert(HeaderName::CONTENT_TYPE, json);
    for body in ["[]", "{}", r#"{"type": 1}"#] {
        let none = read_problem(&headers, Body::from(body), 100).await.unwrap();
        assert_eq!(none, None);
    }
    assert!(read_problem(&headers, Body::from("{"), 100).await.is_err());
    assert!(read_problem(&headers, Body::from(" {}"), 2).await.is_err());
}
