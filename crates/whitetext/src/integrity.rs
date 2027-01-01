//! The integrity fields of messages: `Content-Digest` and `Repr-Digest`
//! (RFC 9530) and, with the feature `unencoded-digest`, `Unencoded-Digest`
//! (draft-ietf-httpbis-unencoded-digest-05), added to bodies as they are
//! sent and checked as they are read.
//!
//! [`Integrity`] adds the fields to a request or a response
//! ([`add_to_request`](Integrity::add_to_request),
//! [`add_to_response`](Integrity::add_to_response)), or the ones a request
//! asks for in its `Want-*` fields
//! ([`answer_preferences`](Integrity::answer_preferences)), and checks the
//! fields of a received message while its body is read
//! ([`verify_request`](Integrity::verify_request),
//! [`verify_response`](Integrity::verify_response)).
//!
//! A body held in memory gets the fields in its header section. A streamed
//! body is hashed as it is sent and gets them in its trailer section, which
//! RFC 9530 §6.4 and the draft (§3) allow; an HTTP/1.1 peer receives them
//! only if the body is sent chunked.
//!
//! # Which fields apply
//!
//! This module digests the bytes of a message's content as they are,
//! without decoding or encoding them:
//!
//! - `Content-Digest` always covers them.
//! - `Repr-Digest` covers them when they are the whole selected
//!   representation: not for a response to `HEAD`, nor a 206 (Partial
//!   Content), 226 (IM Used, such as a delta), 204 (No Content) or 304 (Not
//!   Modified), nor a request with `Content-Range`.
//! - `Unencoded-Digest` (feature `unencoded-digest`) covers them when they
//!   are the whole representation and it has no content coding
//!   (`digest_fields::is_unencoded`). A message whose `Content-Encoding`
//!   names a coding does not get it, and it cannot be checked before the
//!   message is decoded (`whitetext::compression`, which removes the other
//!   two fields, as they are then unusable); a sender that knows the digest
//!   of the decoded representation adds it with
//!   [`Digests::to_header_value`]. It is never added to an `aes128gcm`
//!   message, where it would reveal information about the plaintext (draft
//!   §7).
//!
//! # Verification
//!
//! A checked body passes its data on as it arrives, hashing it with every
//! algorithm the provider supports, and checks the fields of the header and
//! trailer sections at its end. A digest that does not match ends the body
//! with [`ErrorKind::Integrity`] instead of its end, so the data read so
//! far must not be trusted until the body ends without an error. A field
//! that does not apply to the message, cannot be parsed (RFC 9651 §4.2) or
//! has no supported algorithm is ignored, unless it is
//! [required](Integrity::require). The fields protect against accidental
//! corruption, not against an attacker on the path who can change both
//! the content and the fields (RFC 9530 §6.1).
//!
//! With the feature `digest-problem-types`, `read_problem` reads what a
//! server found wrong with the fields of a request
//! (draft-ietf-httpapi-digest-fields-problem-types-06), and
//! `server::CheckIntegrity` (with `h1`) checks requests and answers so.
//!
//! Bodies are digested as they are read: nothing of the original body is
//! taken before the new one is read, and dropping that one drops both.
//!
//! [`Digests::to_header_value`]: whitetext_security::digest_fields::Digests::to_header_value

#[cfg(feature = "digest-problem-types")]
mod problem;

use std::fmt;

use whitetext_core::{HeaderMap, Method, Request, Response, StatusCode};
use whitetext_security::crypto::CryptoProvider;
use whitetext_security::digest_fields::{
    self, Algorithm, DigestHasher, Digests, IntegrityField, VerifyError,
};
#[cfg(feature = "unencoded-digest")]
use whitetext_security::digest_fields::{is_unencoded, unencoded_digest_is_sensitive};

use crate::body::{Body, Frame};
use crate::error::{Error, ErrorKind};

#[cfg(feature = "digest-problem-types")]
pub use problem::read_problem;
#[cfg(all(feature = "digest-problem-types", feature = "h1"))]
pub(crate) use problem::{Refusal, Report};

/// Why a body failed its integrity check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IntegrityError {
    /// A digest of the field does not match the content.
    Mismatch(IntegrityField),
    /// A required field is absent, cannot be parsed or has no digest of a
    /// supported algorithm.
    Missing(IntegrityField),
    /// A required field does not apply to the message (see the [module
    /// documentation](self)), so it cannot be checked.
    NotApplicable(IntegrityField),
}

impl fmt::Display for IntegrityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mismatch(field) => write!(f, "{} does not match", field.name()),
            Self::Missing(field) => write!(f, "no usable {}", field.name()),
            Self::NotApplicable(field) => {
                write!(f, "{} cannot be checked on this message", field.name())
            }
        }
    }
}

impl std::error::Error for IntegrityError {}

/// What a message's content is, for deciding which fields apply.
#[derive(Clone, Copy, Debug)]
struct Scope {
    /// The content is the whole selected representation.
    whole: bool,
    /// The representation has no content coding.
    #[cfg(feature = "unencoded-digest")]
    unencoded: bool,
    /// The representation has an encrypting content coding.
    #[cfg(feature = "unencoded-digest")]
    sensitive: bool,
    /// The message has no content whatever its body: a response to
    /// `HEAD`, a 1xx, 204 or 304 response (RFC 9530 §2, Appendix B.2).
    no_content: bool,
}

impl Scope {
    fn of_request(headers: &HeaderMap) -> Self {
        Self::new(
            !headers.contains(whitetext_core::HeaderName::CONTENT_RANGE),
            headers,
        )
    }

    fn of_response(method: &Method, status: StatusCode, headers: &HeaderMap) -> Self {
        let no_content = *method == Method::HEAD
            || matches!(status.as_u16(), 204 | 304)
            || status.is_informational();
        let mut scope = Self::new(
            !no_content && !matches!(status.as_u16(), 206 | 226),
            headers,
        );
        scope.no_content = no_content;
        scope
    }

    #[cfg_attr(not(feature = "unencoded-digest"), allow(unused_variables))]
    fn new(whole: bool, headers: &HeaderMap) -> Self {
        Self {
            whole,
            #[cfg(feature = "unencoded-digest")]
            unencoded: is_unencoded(headers),
            #[cfg(feature = "unencoded-digest")]
            sensitive: unencoded_digest_is_sensitive(headers),
            no_content: false,
        }
    }

    /// Whether the content's digest is the field's value.
    fn applies(self, field: IntegrityField) -> bool {
        match field {
            IntegrityField::Content => true,
            IntegrityField::Representation => self.whole,
            #[cfg(feature = "unencoded-digest")]
            IntegrityField::Unencoded => self.whole && self.unencoded,
            // A field this module does not know.
            _ => false,
        }
    }

    /// Whether the field may be added.
    fn may_add(self, field: IntegrityField) -> bool {
        #[cfg(feature = "unencoded-digest")]
        if field == IntegrityField::Unencoded && self.sensitive {
            return false;
        }
        self.applies(field)
    }
}

/// Adds and checks the integrity fields of messages with the hashes of a
/// crypto provider (see the [module documentation](self)).
///
/// ```no_run
/// # #[cfg(feature = "rustcrypto")]
/// # async fn run() -> Result<(), whitetext::Error> {
/// use whitetext::client::Client;
/// use whitetext::integrity::Integrity;
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::security::digest_fields::IntegrityField;
/// use whitetext::{Body, HeaderName, HeaderValue, Method, Request, RequestHead, Uri};
///
/// let integrity = Integrity::new(provider()).require(IntegrityField::Representation);
/// let uri = Uri::from_bytes(b"http://example.com/report").expect("a valid URI");
/// let mut head = RequestHead::from_uri(Method::GET, uri);
/// head.headers.insert(
///     IntegrityField::Representation.preference_name(),
///     HeaderValue::from_static("sha-256=10"),
/// );
/// let response = Client::new().request(Request::new(head, Body::empty())).await?;
/// let response = integrity.verify_response(&Method::GET, response);
/// // Fails with ErrorKind::Integrity if the digest is wrong or missing.
/// let report = response.body.collect().await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Integrity {
    provider: &'static CryptoProvider,
    algorithms: Vec<Algorithm>,
    required: Vec<IntegrityField>,
}

impl fmt::Debug for Integrity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Integrity")
            .field("algorithms", &self.algorithms)
            .field("required", &self.required)
            .finish_non_exhaustive()
    }
}

impl Integrity {
    /// Integrity fields with the hashes of `provider`, sent with `sha-256`
    /// and requiring nothing.
    pub fn new(provider: &'static CryptoProvider) -> Self {
        Self {
            provider,
            algorithms: vec![Algorithm::Sha256],
            required: Vec::new(),
        }
    }

    /// Sends digests of `algorithms` instead. Fails with
    /// [`digest_fields::Error::Deprecated`] for a deprecated algorithm and
    /// with [`digest_fields::Error::NoAlgorithm`] for none.
    pub fn algorithms(mut self, algorithms: &[Algorithm]) -> Result<Self, digest_fields::Error> {
        DigestHasher::new(self.provider, algorithms)?;
        self.algorithms = algorithms.to_vec();
        Ok(self)
    }

    /// Requires `field` on checked messages: a message without a usable
    /// one, or on which it does not apply, fails the check.
    pub fn require(mut self, field: IntegrityField) -> Self {
        if !self.required.contains(&field) {
            self.required.push(field);
        }
        self
    }

    /// Adds `fields` to `request`, those that apply to it.
    pub fn add_to_request(
        &self,
        request: Request<Body>,
        fields: &[IntegrityField],
    ) -> Request<Body> {
        let scope = Scope::of_request(request.headers());
        let plan = self.plan(scope, fields.iter().map(|&f| (f, self.algorithms.clone())));
        let (mut head, body) = request.into_parts();
        let body = add(
            self.provider,
            &mut head.headers,
            body,
            plan,
            scope.no_content,
        );
        Request::new(head, body)
    }

    /// Adds `fields` to `response`, an answer to a `method` request, those
    /// that apply to it.
    pub fn add_to_response(
        &self,
        method: &Method,
        response: Response<Body>,
        fields: &[IntegrityField],
    ) -> Response<Body> {
        let scope = Scope::of_response(method, response.status(), response.headers());
        let plan = self.plan(scope, fields.iter().map(|&f| (f, self.algorithms.clone())));
        let (mut head, body) = response.into_parts();
        let body = add(
            self.provider,
            &mut head.headers,
            body,
            plan,
            scope.no_content,
        );
        Response::new(head, body)
    }

    /// Adds to `response` the fields that `request` asks for with
    /// `Want-Content-Digest`, `Want-Repr-Digest` and
    /// `Want-Unencoded-Digest`, each with the request's most preferred
    /// algorithm that the provider supports. Preferences are hints (RFC
    /// 9530 §4): a field whose preference names no such algorithm, or that
    /// does not apply to the response, is not added.
    pub fn answer_preferences(
        &self,
        request: &whitetext_core::RequestHead,
        response: Response<Body>,
    ) -> Response<Body> {
        let scope = Scope::of_response(&request.method, response.status(), response.headers());
        let wanted = IntegrityField::ALL.iter().filter_map(|&field| {
            let want = field.preference_from_headers(&request.headers)?.ok()?;
            let algorithm = want.preferred_among(&self.supported())?;
            Some((field, vec![algorithm]))
        });
        let plan = self.plan(scope, wanted);
        let (mut head, body) = response.into_parts();
        let body = add(
            self.provider,
            &mut head.headers,
            body,
            plan,
            scope.no_content,
        );
        Response::new(head, body)
    }

    /// The algorithms that the provider has, strongest first.
    fn supported(&self) -> Vec<Algorithm> {
        Algorithm::SUPPORTED
            .iter()
            .copied()
            .filter(|&a| DigestHasher::new(self.provider, &[a]).is_ok())
            .collect()
    }

    /// Checks the integrity fields of a received `request` while its body
    /// is read (see the [module documentation](self#verification)).
    pub fn verify_request(&self, request: Request<Body>) -> Request<Body> {
        let scope = Scope::of_request(request.headers());
        let (head, body) = request.into_parts();
        let body = self.verify(scope, head.headers.clone(), body);
        Request::new(head, body)
    }

    /// Checks `request` as [`verify_request`](Self::verify_request) does and
    /// tells `report` why it failed.
    #[cfg(all(feature = "digest-problem-types", feature = "h1"))]
    pub(crate) fn verify_and_report(
        &self,
        request: Request<Body>,
        report: Report,
    ) -> Request<Body> {
        let scope = Scope::of_request(request.headers());
        let (head, body) = request.into_parts();
        let mut check = self.check(scope, head.headers.clone());
        check.report = Some(report);
        Request::new(head, self.checked(check, body))
    }

    #[cfg(all(feature = "digest-problem-types", feature = "h1"))]
    pub(crate) fn provider(&self) -> &'static CryptoProvider {
        self.provider
    }

    /// The value of a `Want-*` field that accepts every supported algorithm.
    #[cfg(all(feature = "digest-problem-types", feature = "h1"))]
    pub(crate) fn wanted(&self) -> Option<whitetext_core::HeaderValue> {
        let mut want = digest_fields::WantDigest::new();
        for algorithm in self.supported() {
            want.insert(algorithm, digest_fields::MAX_PREFERENCE).ok()?;
        }
        want.to_header_value().ok()
    }

    /// Checks the integrity fields of `response`, an answer to a `method`
    /// request, while its body is read.
    pub fn verify_response(&self, method: &Method, response: Response<Body>) -> Response<Body> {
        let scope = Scope::of_response(method, response.status(), response.headers());
        let (head, body) = response.into_parts();
        let body = self.verify(scope, head.headers.clone(), body);
        Response::new(head, body)
    }

    /// The fields to add and their algorithms, those that may be added.
    fn plan(
        &self,
        scope: Scope,
        fields: impl Iterator<Item = (IntegrityField, Vec<Algorithm>)>,
    ) -> Vec<(IntegrityField, Vec<Algorithm>)> {
        let mut plan: Vec<(IntegrityField, Vec<Algorithm>)> = Vec::new();
        for (field, algorithms) in fields {
            if scope.may_add(field) && !plan.iter().any(|(f, _)| *f == field) {
                plan.push((field, algorithms));
            }
        }
        plan
    }

    fn verify(&self, scope: Scope, headers: HeaderMap, body: Body) -> Body {
        self.checked(self.check(scope, headers), body)
    }

    fn check(&self, scope: Scope, headers: HeaderMap) -> Check {
        Check {
            required: self.required.clone(),
            scope,
            headers,
            #[cfg(all(feature = "digest-problem-types", feature = "h1"))]
            report: None,
        }
    }

    fn checked(&self, check: Check, body: Body) -> Body {
        let length = body.length();
        // A provider without any supported hash checks nothing: every
        // field is then unusable, which only a requirement refuses.
        let hasher = DigestHasher::supported_by(self.provider).ok();
        Body::digested(Digested::new(body, hasher, End::Check(check)), length)
    }
}

/// The check of a received body's fields at its end.
struct Check {
    required: Vec<IntegrityField>,
    scope: Scope,
    headers: HeaderMap,
    #[cfg(all(feature = "digest-problem-types", feature = "h1"))]
    report: Option<Report>,
}

impl Check {
    fn finish(
        &self,
        computed: Option<&Digests>,
        trailers: Option<&HeaderMap>,
    ) -> Result<(), IntegrityError> {
        let result = self.fields(computed, trailers);
        #[cfg(all(feature = "digest-problem-types", feature = "h1"))]
        if let Some(report) = &self.report {
            return report.finish(result, self.scope, computed, &self.headers, trailers);
        }
        result
    }

    fn fields(
        &self,
        computed: Option<&Digests>,
        trailers: Option<&HeaderMap>,
    ) -> Result<(), IntegrityError> {
        for &field in IntegrityField::ALL {
            let required = self.required.contains(&field);
            let sections = [Some(&self.headers), trailers];
            let mut usable = false;
            for section in sections.into_iter().flatten() {
                let Some(Ok(received)) = field.from_headers(section) else {
                    continue;
                };
                if !received.has_supported() {
                    continue;
                }
                if !self.scope.applies(field) {
                    continue;
                }
                let Some(computed) = computed else {
                    continue;
                };
                match received.verify(computed) {
                    Ok(_) => usable = true,
                    Err(VerifyError::Mismatch(_)) => return Err(IntegrityError::Mismatch(field)),
                    // Digests this side cannot compute (`NotComputed`,
                    // `NoSupportedDigest`) are ignored (RFC 9530 §6.6).
                    Err(_) => {}
                }
            }
            if required && !usable {
                return Err(if self.scope.applies(field) {
                    IntegrityError::Missing(field)
                } else {
                    IntegrityError::NotApplicable(field)
                });
            }
        }
        Ok(())
    }
}

/// Adds the fields of `plan` to `headers` (a body in memory) or to the
/// trailers of `body` (a streamed one).
fn add(
    provider: &'static CryptoProvider,
    headers: &mut HeaderMap,
    body: Body,
    plan: Vec<(IntegrityField, Vec<Algorithm>)>,
    no_content: bool,
) -> Body {
    if plan.is_empty() {
        return body;
    }
    let all: Vec<Algorithm> = plan.iter().flat_map(|(_, a)| a.iter().copied()).collect();
    let Ok(mut hasher) = DigestHasher::new(provider, &all) else {
        return body;
    };
    if no_content {
        // The body is never sent: the content is empty.
        insert(headers, &hasher.finish(), &plan);
        return body;
    }
    if let Some(data) = body.full_data() {
        hasher.update(data);
        insert(headers, &hasher.finish(), &plan);
        return body;
    }
    // Trailers need a body of unknown length: chunked in HTTP/1.1.
    Body::digested(Digested::new(body, Some(hasher), End::Add(plan)), None)
}

/// Inserts each field of `plan` with its algorithms' digests.
fn insert(headers: &mut HeaderMap, digests: &Digests, plan: &[(IntegrityField, Vec<Algorithm>)]) {
    for (field, algorithms) in plan {
        let known: Vec<(Algorithm, &[u8])> = algorithms
            .iter()
            .filter_map(|&a| digests.get(a).map(|d| (a, d)))
            .collect();
        let value = Digests::from_known(&known).and_then(|d| d.to_header_value());
        if let Ok(value) = value {
            headers.insert(field.name(), value);
        }
    }
}

/// Another body, digested as it is read.
pub(crate) struct Digested {
    source: Body,
    hasher: Option<DigestHasher>,
    /// What happens at the end; `None` after it.
    end: Option<End>,
}

/// What the digests of a body are for.
enum End {
    /// They are checked against the received fields.
    Check(Check),
    /// They are added to the trailers.
    Add(Vec<(IntegrityField, Vec<Algorithm>)>),
}

impl fmt::Debug for Digested {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Digested")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl Digested {
    fn new(source: Body, hasher: Option<DigestHasher>, end: End) -> Self {
        Self {
            source,
            hasher,
            end: Some(end),
        }
    }

    pub(crate) fn source(&self) -> &Body {
        &self.source
    }

    /// The next frame. Dropping the future loses nothing: it changes `self`
    /// only once the source has a frame.
    pub(crate) async fn frame(&mut self) -> Option<Result<Frame, Error>> {
        self.end.as_ref()?;
        // Boxed, since the source may be a digested body too.
        let trailers = match Box::pin(self.source.frame()).await {
            Some(Ok(Frame::Data(data))) => {
                if let Some(hasher) = &mut self.hasher {
                    hasher.update(&data);
                }
                return Some(Ok(Frame::Data(data)));
            }
            Some(Ok(Frame::Trailers(trailers))) => Some(trailers),
            Some(Err(error)) => return Some(Err(self.fail(error))),
            None => None,
        };
        let digests = self.hasher.take().map(DigestHasher::finish);
        match self.end.take()? {
            End::Check(check) => match check.finish(digests.as_ref(), trailers.as_ref()) {
                Ok(()) => trailers.map(|trailers| Ok(Frame::Trailers(trailers))),
                Err(error) => Some(Err(self.fail(Error::new(ErrorKind::Integrity(error))))),
            },
            End::Add(plan) => {
                let mut trailers = trailers.unwrap_or_default();
                if let Some(digests) = digests {
                    insert(&mut trailers, &digests, &plan);
                }
                Some(Ok(Frame::Trailers(trailers)))
            }
        }
    }

    /// Ends the body with `error`. Without its source, a connection knows
    /// that the rest is not wanted.
    fn fail(&mut self, error: Error) -> Error {
        self.end = None;
        self.source = Body::empty();
        error
    }
}
