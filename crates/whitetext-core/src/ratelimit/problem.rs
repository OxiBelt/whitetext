//! The problem types of §8 (RFC 9457).

use alloc::vec::Vec;

use super::PolicyName;
use crate::StatusCode;
use crate::json::Value;
use crate::problem_details::ProblemDetails;

/// The extension member with the names of the policies whose quota was
/// exceeded (§8).
pub const VIOLATED_POLICIES: &str = "violated-policies";

/// Why a server refuses a request because of quotas (§8).
///
/// ```
/// use whitetext_core::ratelimit::{PolicyName, Problem};
///
/// let details = Problem::QuotaExceeded.details(&[PolicyName::new("daily")?]);
/// assert_eq!(Problem::of(&details), Some(Problem::QuotaExceeded));
/// assert_eq!(Problem::violated_policies(&details)[0], "daily");
/// # Ok::<(), whitetext_core::ratelimit::InvalidField>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Problem {
    /// The client's requests exceed quota policies (§8.1).
    QuotaExceeded,
    /// The server has less capacity for the time being (§8.2).
    TemporaryReducedCapacity,
    /// The client's requests follow a pattern that suggests a mistake or
    /// malice (§8.3).
    AbnormalUsageDetected,
}

impl Problem {
    const ALL: [Self; 3] = [
        Self::QuotaExceeded,
        Self::TemporaryReducedCapacity,
        Self::AbnormalUsageDetected,
    ];

    /// The problem type URI.
    pub fn uri(self) -> &'static str {
        match self {
            Self::QuotaExceeded => "https://iana.org/assignments/http-problem-types#quota-exceeded",
            Self::TemporaryReducedCapacity => {
                "https://iana.org/assignments/http-problem-types#temporary-reduced-capacity"
            }
            Self::AbnormalUsageDetected => {
                "https://iana.org/assignments/http-problem-types#abnormal-usage-detected"
            }
        }
    }

    /// The title that §11.2 registers.
    pub fn title(self) -> &'static str {
        match self {
            Self::QuotaExceeded => "Quota Exceeded",
            Self::TemporaryReducedCapacity => "Temporary Reduced Capacity",
            Self::AbnormalUsageDetected => "Abnormal Usage Detected",
        }
    }

    /// The recommended status code (§11.2).
    pub fn status(self) -> StatusCode {
        match self {
            Self::QuotaExceeded | Self::AbnormalUsageDetected => StatusCode::TOO_MANY_REQUESTS,
            Self::TemporaryReducedCapacity => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// The problem details, with the policies whose quota was exceeded.
    pub fn details(self, violated: &[PolicyName]) -> ProblemDetails {
        let problem = ProblemDetails::new()
            .with_type(self.uri())
            .with_status(self.status())
            .with_title(self.title());
        let violated: Vec<_> = violated.iter().map(|p| Value::from(p.as_str())).collect();
        // The name of the member is not reserved by RFC 9457 §3.1.
        match problem.clone().with_extension(VIOLATED_POLICIES, violated) {
            Ok(problem) => problem,
            Err(_) => problem,
        }
    }

    /// The problem that `details` are of, if it is one of these.
    pub fn of(details: &ProblemDetails) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|problem| problem.uri() == details.problem_type())
    }

    /// The policies that `details` name as exceeded; what is not a name is
    /// left out.
    pub fn violated_policies(details: &ProblemDetails) -> Vec<PolicyName> {
        let names = details
            .extension(VIOLATED_POLICIES)
            .and_then(Value::as_array);
        let names = names.unwrap_or_default().iter();
        names
            .filter_map(|name| PolicyName::new(name.as_str()?).ok())
            .collect()
    }
}
