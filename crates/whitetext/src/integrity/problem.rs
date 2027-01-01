//! The problem types of digest fields
//! (draft-ietf-httpapi-digest-fields-problem-types-06) in messages.

use whitetext_core::HeaderMap;
use whitetext_core::problem_details::{MEDIA_TYPE, ProblemDetails};
use whitetext_security::digest_fields::IntegrityField;
use whitetext_security::digest_fields::problem::DigestProblem;

use super::Integrity;
use crate::body::Body;
use crate::{content, json};

/// Reads from a response, with these header fields and at most `limit` bytes
/// of content, what a server found wrong with the digest fields of the
/// request (draft-ietf-httpapi-digest-fields-problem-types-06).
///
/// `None` if the content is not `application/problem+json`, of which nothing
/// is read then, or describes another problem. The algorithms that the
/// server takes may be in the `Want-*` fields of the response
/// ([`Integrity::accepted_by`]).
///
/// ```
/// # #[cfg(feature = "rustcrypto")]
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::integrity::{self, Integrity};
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::security::digest_fields::problem::DigestProblem;
/// use whitetext::security::digest_fields::{Algorithm, IntegrityField};
/// use whitetext::{Body, HeaderName, HeaderValue, Response, ResponseHead, StatusCode};
///
/// // What a server that only takes `sha-512` could answer.
/// let mut head = ResponseHead::new(StatusCode::BAD_REQUEST);
/// let problem_json = HeaderValue::from_static("application/problem+json");
/// head.headers.insert(HeaderName::CONTENT_TYPE, problem_json);
/// let want = HeaderValue::from_static("sha-512=10");
/// head.headers.insert(IntegrityField::Content.preference_name(), want);
/// let content = r#"{
///     "type": "https://iana.org/assignments/http-problem-types#digest-unsupported-algorithms",
///     "unsupported_algorithms": [{"algorithm": "sha-256", "header": "Content-Digest"}]
/// }"#;
/// let response = Response::new(head, Body::from(content));
///
/// let field = IntegrityField::Content;
/// let again = Integrity::new(provider()).accepted_by(response.headers(), field);
/// let problem = integrity::read_problem(&response.head.headers, response.body, 1 << 16).await?;
/// assert!(matches!(problem, Some(DigestProblem::UnsupportedAlgorithms(_))));
/// // Send the request again with a digest of `again`.
/// assert!(again.is_some());
/// # Ok(())
/// # }
/// # #[cfg(feature = "rustcrypto")]
/// # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(run()).unwrap();
/// ```
pub async fn read_problem(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<Option<DigestProblem>, json::ReadError> {
    if !content::media_type(headers).is_some_and(|media| media.is(MEDIA_TYPE)) {
        return Ok(None);
    }
    let json::Value::Object(object) = json::read(headers, body, limit).await? else {
        return Ok(None);
    };
    let details = ProblemDetails::from_object(object);
    Ok(DigestProblem::from_problem_details(&details))
}

impl Integrity {
    /// These settings, but sending digests of the algorithm that the `Want-*`
    /// field for `field` in `headers` prefers among those that the provider
    /// supports, to send a request again after a response said that its
    /// algorithms are not supported ([`read_problem`]).
    ///
    /// `None` if there is no such field, or no such algorithm in it.
    pub fn accepted_by(&self, headers: &HeaderMap, field: IntegrityField) -> Option<Self> {
        let want = field.preference_from_headers(headers)?.ok()?;
        let algorithm = want.preferred_among(&self.supported())?;
        self.clone().algorithms(&[algorithm]).ok()
    }
}

#[cfg(feature = "h1")]
pub(crate) use report::{Refusal, Report};

/// What a check of a request tells `server::CheckIntegrity`.
#[cfg(feature = "h1")]
mod report {
    use std::sync::{Arc, OnceLock};

    use whitetext_core::HeaderMap;
    use whitetext_security::crypto::CryptoProvider;
    use whitetext_security::digest_fields::problem::DigestProblem;
    use whitetext_security::digest_fields::{DigestHasher, Digests, IntegrityField};

    use super::super::{Integrity, IntegrityError, Scope};

    /// Why a request is refused.
    #[derive(Clone, Debug)]
    pub(crate) enum Refusal {
        /// A problem that has a type.
        Problem(DigestProblem),
        /// A required field is missing or cannot be checked.
        Unusable(IntegrityError),
    }

    /// Finds the reasons to refuse a request, and keeps that of its body.
    #[derive(Clone, Debug)]
    pub(crate) struct Report {
        provider: &'static CryptoProvider,
        /// The fields that must have a supported algorithm if they are there.
        strict: Vec<IntegrityField>,
        refusal: Arc<OnceLock<Refusal>>,
    }

    impl Report {
        pub(crate) fn new(integrity: &Integrity, refuse_unsupported: bool) -> Self {
            Self {
                provider: integrity.provider,
                strict: if refuse_unsupported {
                    IntegrityField::ALL.to_vec()
                } else {
                    integrity.required.clone()
                },
                refusal: Arc::default(),
            }
        }

        /// The problem that shows in the header section without the content.
        /// If a trailer section may follow (`more`), fields without a
        /// supported algorithm are left for the end, as it may bring one.
        pub(crate) fn of_headers(&self, headers: &HeaderMap, more: bool) -> Option<DigestProblem> {
            DigestProblem::invalid_values(headers, IntegrityField::ALL).or_else(|| {
                if more {
                    None
                } else {
                    self.unsupported(headers, None)
                }
            })
        }

        /// The strict fields that have digests in the sections, but none of
        /// a supported algorithm in either.
        fn unsupported(
            &self,
            headers: &HeaderMap,
            trailers: Option<&HeaderMap>,
        ) -> Option<DigestProblem> {
            let sections = || [Some(headers), trailers].into_iter().flatten();
            let is_usable = |field: IntegrityField| {
                sections()
                    .filter_map(|section| field.from_headers(section)?.ok())
                    .any(|digests| DigestHasher::for_field(self.provider, &digests).is_ok())
            };
            let fields: Vec<IntegrityField> = self
                .strict
                .iter()
                .copied()
                .filter(|&field| !is_usable(field))
                .collect();
            let mut all = Vec::new();
            for section in sections() {
                if let Some(DigestProblem::UnsupportedAlgorithms(entries)) =
                    DigestProblem::unsupported_algorithms(self.provider, section, &fields)
                {
                    all.extend(entries);
                }
            }
            (!all.is_empty()).then_some(DigestProblem::UnsupportedAlgorithms(all))
        }

        /// The reason that the body gave, once it was read to its end.
        pub(crate) fn refusal(&self) -> Option<&Refusal> {
            self.refusal.get()
        }

        /// Notes why the check of a body ends with `result`, or makes it fail
        /// for a problem that it passes over.
        pub(in super::super) fn finish(
            &self,
            result: Result<(), IntegrityError>,
            scope: Scope,
            computed: Option<&Digests>,
            headers: &HeaderMap,
            trailers: Option<&HeaderMap>,
        ) -> Result<(), IntegrityError> {
            // Those of the header section were refused before.
            let problem = trailers
                .and_then(|trailers| DigestProblem::invalid_values(trailers, IntegrityField::ALL))
                .or_else(|| self.unsupported(headers, trailers))
                .or_else(|| mismatched(scope, computed?, headers, trailers));
            let (refusal, error) = match (problem, result) {
                (None, Ok(())) => return Ok(()),
                (None, Err(error)) => (Refusal::Unusable(error), error),
                (Some(problem), result) => {
                    let error = match result {
                        Err(error) => error,
                        Ok(()) => passed_over(&problem),
                    };
                    (Refusal::Problem(problem), error)
                }
            };
            // Only one body is checked for each report.
            let _ = self.refusal.set(refusal);
            Err(error)
        }
    }

    /// The digests of both sections that differ from `computed`.
    fn mismatched(
        scope: Scope,
        computed: &Digests,
        headers: &HeaderMap,
        trailers: Option<&HeaderMap>,
    ) -> Option<DigestProblem> {
        let applicable: Vec<IntegrityField> = IntegrityField::ALL
            .iter()
            .copied()
            .filter(|&field| scope.applies(field))
            .collect();
        let mut all = Vec::new();
        for section in [Some(headers), trailers].into_iter().flatten() {
            if let Some(DigestProblem::MismatchedValues(entries)) =
                DigestProblem::mismatched_values(section, computed, &applicable)
            {
                all.extend(entries);
            }
        }
        (!all.is_empty()).then_some(DigestProblem::MismatchedValues(all))
    }

    /// The error for a problem that is none for [`Integrity`]: an invalid
    /// digest in a field that does not apply to the message, or a field with
    /// unsupported algorithms only.
    fn passed_over(problem: &DigestProblem) -> IntegrityError {
        let (header, mismatch) = match problem {
            DigestProblem::UnsupportedAlgorithms(entries) => {
                (entries.first().and_then(|e| e.header.as_deref()), false)
            }
            DigestProblem::InvalidValues(entries) => {
                (entries.first().and_then(|e| e.header.as_deref()), true)
            }
            _ => (None, true),
        };
        let field = IntegrityField::ALL
            .iter()
            .copied()
            .find(|field| header.is_some_and(|h| h.eq_ignore_ascii_case(field.name().as_str())))
            .unwrap_or(IntegrityField::Content);
        if mismatch {
            IntegrityError::Mismatch(field)
        } else {
            IntegrityError::Missing(field)
        }
    }
}
