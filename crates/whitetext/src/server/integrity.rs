//! Integrity fields of requests, and the problem types for them
//! (draft-ietf-httpapi-digest-fields-problem-types-06).

use whitetext_core::problem_details::{MEDIA_TYPE, ProblemDetails};
use whitetext_core::{HeaderName, HeaderValue, Method, Request, Response};
use whitetext_core::{ResponseHead, StatusCode};
use whitetext_security::digest_fields::IntegrityField;
use whitetext_security::digest_fields::problem::DigestProblem;

use super::Service;
use crate::body::{Body, Frame};
use crate::integrity::{Integrity, IntegrityError, Refusal, Report};

/// Wraps a [`Service`] so that the integrity fields of requests are checked
/// ([`Integrity::verify_request`]), and that a request which fails the check
/// gets a 400 (Bad Request) that says why, as
/// `application/problem+json` (RFC 9457) with the problem types of
/// draft-ietf-httpapi-digest-fields-problem-types-06.
///
/// - A digest whose length is not that of its algorithm is an "invalid
///   value" (§3.2). In the header section it is found before the service is
///   called, so the client need not send the content (`Expect:
///   100-continue`).
/// - A digest that is not that of the content is a "mismatched value"
///   (§3.3). The response has the digest of the request, not the one that the
///   server computed.
/// - A field with only unsupported algorithms is a problem (§3.1) if
///   [`Integrity::require`] names it or
///   [`refuse_unsupported`](Self::refuse_unsupported) is on. The response
///   then says in `Want-*` fields which algorithms are supported. Otherwise
///   the field is ignored, as RFC 9530 allows. This too is found before the
///   service is called, unless the content is of unknown length or the
///   request has `Trailer`: a trailer section may then bring a supported
///   algorithm.
/// - A required field that is absent, cannot be parsed or does not apply to
///   the message has no problem type in the draft, so the problem has the
///   type `about:blank`.
///
/// The content is checked as the service reads it, and its body ends with
/// [`ErrorKind::Integrity`](crate::ErrorKind::Integrity) if the check fails.
/// **A service must read the body to its end before it acts on it**: until
/// it gives `None`, not only until all the data is there. What it answers
/// after such an error is dropped for the 400. A service that answers first
/// and reads on after that, to stream a response say, has its response sent,
/// and one that does not read the body to its end gets no check. Only a body
/// that is known to be empty is checked before the service is called.
/// `CONNECT` requests, which have no content, are not checked at all.
///
/// The details tell a client something about the server and about
/// intermediaries that change requests;
/// [`without_details`](Self::without_details) leaves them out (§4).
///
/// ```
/// # #[cfg(feature = "rustcrypto")]
/// # fn run() {
/// use whitetext::integrity::Integrity;
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::security::digest_fields::IntegrityField;
/// use whitetext::server::CheckIntegrity;
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let integrity = Integrity::new(provider()).require(IntegrityField::Content);
/// let service = CheckIntegrity::new(integrity, |request: Request<Body>| async move {
///     let status = match request.body.collect_limited(1 << 20).await {
///         Ok(_intact) => StatusCode::NO_CONTENT,
///         // Not sent if the check of the content failed.
///         Err(_) => StatusCode::BAD_REQUEST,
///     };
///     Response::new(ResponseHead::new(status), Body::empty())
/// });
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct CheckIntegrity<S> {
    inner: S,
    integrity: Integrity,
    unsupported: bool,
    unsupported_preferences: bool,
    details: bool,
}

impl<S> CheckIntegrity<S> {
    /// Checks the requests for `inner` with `integrity`.
    pub fn new(integrity: Integrity, inner: S) -> Self {
        Self {
            inner,
            integrity,
            unsupported: false,
            unsupported_preferences: false,
            details: true,
        }
    }

    /// Refuses each request with an integrity field that has digests, but
    /// none of a supported algorithm, also if the field is not required.
    pub fn refuse_unsupported(mut self) -> Self {
        self.unsupported = true;
        self
    }

    /// Refuses each request with an integrity preference field (`Want-*`)
    /// that accepts algorithms, but none that is supported. Preferences are
    /// hints (RFC 9530 §4), so by default such a field is ignored.
    pub fn refuse_unsupported_preferences(mut self) -> Self {
        self.unsupported_preferences = true;
        self
    }

    /// Answers every failed check alike, with a problem of the type
    /// `about:blank` that has no details, and without `Want-*` fields.
    pub fn without_details(mut self) -> Self {
        self.details = false;
        self
    }

    /// The problem that shows in the header section of a request.
    fn problem(&self, report: &Report, request: &Request<Body>) -> Option<DigestProblem> {
        let headers = &request.head.headers;
        let more = request.body.length().is_none() || headers.contains(HeaderName::TRAILER);
        report.of_headers(headers, more).or_else(|| {
            if !self.unsupported_preferences {
                return None;
            }
            let provider = self.integrity.provider();
            DigestProblem::unsupported_preferences(provider, headers, IntegrityField::ALL)
        })
    }

    fn refuse(&self, refusal: &Refusal) -> Response<Body> {
        let mut head = ResponseHead::new(StatusCode::BAD_REQUEST);
        let media_type = HeaderValue::from_static(MEDIA_TYPE);
        head.headers.insert(HeaderName::CONTENT_TYPE, media_type);
        let blank = ProblemDetails::for_status(head.status);
        let details = match refusal {
            _ if !self.details => blank,
            Refusal::Problem(problem) => {
                for (name, value) in problem.preferences(self.integrity.provider()) {
                    head.headers.insert(name, value);
                }
                problem.to_problem_details()
            }
            Refusal::Unusable(error) => {
                if let IntegrityError::Missing(field) = error
                    && let Some(want) = self.integrity.wanted()
                {
                    head.headers.insert(field.preference_name(), want);
                }
                blank.with_detail(error.to_string())
            }
        };
        Response::new(head, Body::from(details.to_json()))
    }
}

/// Reads a body without data to its end, and gives one that ends the same
/// way: with the same trailer section or error.
async fn read_empty(mut body: Body) -> Body {
    let end = loop {
        match body.frame().await {
            None => return body,
            Some(Ok(Frame::Data(_))) => {}
            Some(Ok(Frame::Trailers(trailers))) => break Ok(trailers),
            Some(Err(error)) => break Err(error),
        }
    };
    // There is room for the only frame, so that this does not wait.
    let (sender, mut again) = Body::channel_with_length(1, Some(0));
    match end {
        Ok(trailers) => {
            let _ = sender.send_trailers(trailers).await;
        }
        Err(error) => sender.abort(error).await,
    }
    again.inherit(&body);
    again
}

impl<S: Service> Service for CheckIntegrity<S> {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        if request.head.method == Method::CONNECT {
            return self.inner.call(request).await;
        }
        let report = Report::new(&self.integrity, self.unsupported);
        if let Some(problem) = self.problem(&report, &request) {
            return self.refuse(&Refusal::Problem(problem));
        }
        let mut request = self.integrity.verify_and_report(request, report.clone());
        if request.body.is_empty() {
            // Services do not read these.
            request.body = read_empty(request.body).await;
            if let Some(refusal) = report.refusal() {
                return self.refuse(refusal);
            }
        }
        let response = self.inner.call(request).await;
        match report.refusal() {
            Some(refusal) => self.refuse(refusal),
            None => response,
        }
    }
}
