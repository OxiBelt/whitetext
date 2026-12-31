//! The error responses (§2.7).

use alloc::string::String;

use crate::link::{InvalidLink, Link};
use crate::problem_details::{self, ProblemDetails};
use crate::{HeaderName, HeaderValue, ResponseHead, StatusCode};

/// Where a resource documents what it does with idempotency keys. Error
/// responses link to it (§2.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Documentation(Link);

impl Documentation {
    /// The documentation at `uri`, an HTML page. An absolute URI is best,
    /// since it is also the problem type (RFC 9457 §3.1.1).
    pub fn new(uri: impl Into<String>) -> Result<Self, InvalidLink> {
        Link::new(uri)?
            .with_rel("describedby")?
            .with_media_type("text/html")
            .map(Self)
    }

    /// The URI.
    pub fn uri(&self) -> &str {
        self.0.target()
    }
}

/// Why a resource refuses a request for its idempotency key (§2.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Refusal {
    /// The operation requires a key and the request has none: 400 (Bad
    /// Request).
    Missing,
    /// The field is not a String, or the key does not have the format that
    /// the resource published (§5): 400.
    Invalid,
    /// The key was used for another request: 422 (Unprocessable Content).
    Reused,
    /// The first request with the key is still being processed: 409
    /// (Conflict). The only one that a client may repeat as it is.
    InProgress,
}

impl Refusal {
    /// The status code.
    pub fn status(self) -> StatusCode {
        match self {
            Self::Missing | Self::Invalid => StatusCode::BAD_REQUEST,
            Self::Reused => StatusCode::UNPROCESSABLE_CONTENT,
            Self::InProgress => StatusCode::CONFLICT,
        }
    }

    /// The problem details (RFC 9457) for the content of the response.
    /// Their type is the URI of `documentation`; without one there is none.
    pub fn problem(self, documentation: Option<&Documentation>) -> ProblemDetails {
        let (title, detail) = match self {
            Self::Missing => (
                "Idempotency-Key is missing",
                "This operation requires an Idempotency-Key.",
            ),
            Self::Invalid => (
                "Idempotency-Key is invalid",
                "The Idempotency-Key does not have the format that this operation requires.",
            ),
            Self::Reused => (
                "Idempotency-Key is already used",
                "This Idempotency-Key was used for a different request. Send a new request with a new key.",
            ),
            Self::InProgress => (
                "A request is outstanding for this Idempotency-Key",
                "A request with the same Idempotency-Key is still being processed.",
            ),
        };
        let problem = ProblemDetails::new()
            .with_status(self.status())
            .with_title(title)
            .with_detail(detail);
        match documentation {
            Some(documentation) => problem.with_type(documentation.uri()),
            None => problem,
        }
    }

    /// The head of the response whose content is
    /// [`problem`](Self::problem), with a `Link` to `documentation`.
    pub fn head(self, documentation: Option<&Documentation>) -> ResponseHead {
        let mut head = ResponseHead::new(self.status());
        head.headers.insert(
            HeaderName::CONTENT_TYPE,
            HeaderValue::from_static(problem_details::MEDIA_TYPE),
        );
        head.headers
            .insert(HeaderName::CONTENT_LANGUAGE, HeaderValue::from_static("en"));
        if let Some(Documentation(link)) = documentation {
            head.headers
                .insert(HeaderName::LINK, link.to_header_value());
        }
        head
    }
}
