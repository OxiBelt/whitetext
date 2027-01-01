//! The problem types of digest fields
//! (draft-ietf-httpapi-digest-fields-problem-types-06).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::StatusCode;
use whitetext_core::header::{HeaderMap, HeaderName, HeaderValue};
use whitetext_core::json::{Object, Value};
use whitetext_core::problem_details::ProblemDetails;
use whitetext_core::sf::{BareItem, Dictionary, Item};

use super::{Algorithm, DigestField, Digests, IntegrityField, MAX_PREFERENCE, WantDigest};
use crate::crypto::{CryptoProvider, constant_time_eq};

/// The problem type of a request that refers to hashing algorithms which
/// the server does not support (draft §3.1).
pub const UNSUPPORTED_ALGORITHMS: &str =
    "https://iana.org/assignments/http-problem-types#digest-unsupported-algorithms";
/// The problem type of a request with digests that their algorithms cannot
/// generate (draft §3.2).
pub const INVALID_VALUES: &str =
    "https://iana.org/assignments/http-problem-types#digest-invalid-values";
/// The problem type of a request with digests that are not those of its
/// content or representation (draft §3.3).
pub const MISMATCHED_VALUES: &str =
    "https://iana.org/assignments/http-problem-types#digest-mismatched-values";

/// The most unsupported algorithms that the functions of [`DigestProblem`]
/// which look at a message report for each field. The keys of a field come
/// from the peer, and an entry is much longer than the key that it is about.
pub const MAX_ENTRIES: usize = 16;

const ALGORITHM: &str = "algorithm";
const HEADER: &str = "header";
const REASON: &str = "reason";
const PROVIDED_DIGEST: &str = "provided_digest";

/// A problem with the integrity or integrity preference fields of a request
/// (draft-ietf-httpapi-digest-fields-problem-types-06 §3).
///
/// A server finds the problems of a request with
/// [`invalid_values`](Self::invalid_values),
/// [`unsupported_algorithms`](Self::unsupported_algorithms) and
/// [`unsupported_preferences`](Self::unsupported_preferences) before it
/// reads the content, and with [`mismatched_values`](Self::mismatched_values)
/// after it, and answers with [`to_problem_details`](Self::to_problem_details).
/// Whether a problem is a reason to refuse the request is its own choice
/// (§1): RFC 9530 lets it ignore the fields. A client reads the answer with
/// [`from_problem_details`](Self::from_problem_details).
///
/// The digest that the server computed is never part of a problem, since it
/// could serve as an oracle (§3.3, §4). The details still tell something
/// about the server, such as its algorithms, or about an intermediary that
/// changed the request; a server that does not want that sends a problem
/// without a type of its own, as [`ProblemDetails::for_status`] makes it
/// (§4).
///
/// ```
/// # #[cfg(feature = "rustcrypto")] {
/// use whitetext_core::header::{HeaderMap, HeaderValue};
/// use whitetext_core::problem_details::ProblemDetails;
/// use whitetext_security::crypto::rustcrypto::provider;
/// use whitetext_security::digest_fields::problem::DigestProblem;
/// use whitetext_security::digest_fields::{IntegrityField, REPR_DIGEST};
///
/// // The server gets a digest that it cannot check.
/// let mut headers = HeaderMap::new();
/// let md5 = HeaderValue::from_static("md5=:Uwq9xB4MJtDTknVOSEE1WA==:");
/// headers.insert(REPR_DIGEST, md5);
/// let fields = IntegrityField::ALL;
/// let problem =
///     DigestProblem::unsupported_algorithms(provider(), &headers, fields).unwrap();
/// let json = problem.to_problem_details().to_json();
/// let (name, value) = &problem.preferences(provider())[0];
/// assert_eq!(name.as_str(), "want-repr-digest");
/// assert_eq!(value, "sha-512=10, sha-256=10, md5=0");
///
/// // The client reads what was wrong.
/// let details = ProblemDetails::parse(json.as_bytes())?;
/// let Some(DigestProblem::UnsupportedAlgorithms(entries)) =
///     DigestProblem::from_problem_details(&details)
/// else {
///     panic!("another problem");
/// };
/// assert_eq!(entries[0].algorithm.as_deref(), Some("md5"));
/// assert_eq!(entries[0].header.as_deref(), Some("Repr-Digest"));
/// # }
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DigestProblem {
    /// The server does not support algorithms that the request refers to
    /// (§3.1). The client could try again with others.
    UnsupportedAlgorithms(Vec<UnsupportedAlgorithm>),
    /// Digests of the request are none that their algorithm generates
    /// (§3.2). The same request will fail again.
    InvalidValues(Vec<InvalidDigest>),
    /// Digests of the request are not those of what the server received
    /// (§3.3). Something on the path may have changed it, so the client
    /// could try again.
    MismatchedValues(Vec<MismatchedDigest>),
}

/// An entry of `unsupported_algorithms` (draft §3.1). A server may leave
/// members out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnsupportedAlgorithm {
    /// The algorithm's key.
    pub algorithm: Option<String>,
    /// The name of the integrity or integrity preference field.
    pub header: Option<String>,
}

/// An entry of `invalid_digests` (draft §3.2). A server may leave members
/// out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InvalidDigest {
    /// The algorithm's key.
    pub algorithm: Option<String>,
    /// The name of the integrity field.
    pub header: Option<String>,
    /// Why the digest is invalid, for people.
    pub reason: Option<String>,
}

/// An entry of `mismatched_digests` (draft §3.3). A server may leave
/// members out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MismatchedDigest {
    /// The algorithm's key.
    pub algorithm: Option<String>,
    /// The digest of the request, which JSON has as a Byte Sequence of RFC
    /// 9651.
    pub provided_digest: Option<Vec<u8>>,
    /// The name of the integrity field.
    pub header: Option<String>,
}

impl DigestProblem {
    /// The algorithms of those of `fields` in `headers` (a header or trailer
    /// section) that have digests, but none of an algorithm that this module
    /// and `provider` support: such a field cannot be checked. `None` if
    /// there is no such field.
    ///
    /// Algorithms next to a supported one are no problem, as a sender may
    /// give several for recipients to choose from (RFC 9530 §2). A field
    /// that cannot be parsed counts as absent (RFC 9651 §4.2).
    pub fn unsupported_algorithms(
        provider: &CryptoProvider,
        headers: &HeaderMap,
        fields: &[IntegrityField],
    ) -> Option<Self> {
        unsupported(fields, |field| {
            let dict = dictionary(headers, field.name())?;
            DigestField::from_dictionary(&dict).ok()?;
            let keys = keys_unless_supported(provider, &dict, |_| true)?;
            Some((keys, name(field)))
        })
    }

    /// The algorithms of the integrity preference fields for `fields` in
    /// `headers` that accept some algorithm, but none that this module and
    /// `provider` support. `None` if there is no such field.
    ///
    /// An algorithm with the preference 0 is one that the client does not
    /// want, so it is not reported. The fields are hints that a server can
    /// ignore (RFC 9530 §4).
    pub fn unsupported_preferences(
        provider: &CryptoProvider,
        headers: &HeaderMap,
        fields: &[IntegrityField],
    ) -> Option<Self> {
        unsupported(fields, |field| {
            let dict = dictionary(headers, field.preference_name())?;
            WantDigest::from_dictionary(&dict).ok()?;
            let keys = keys_unless_supported(provider, &dict, |value| value != Some(0))?;
            Some((keys, preference_name(field)))
        })
    }

    /// The digests in those of `fields` in `headers` (a header or trailer
    /// section) whose length is not that of their algorithm, which show
    /// without the content that the request is wrong. `None` if there are
    /// none.
    ///
    /// Only digests of [supported](Algorithm::is_supported) algorithms are
    /// looked at. A field that cannot be parsed is not a problem of this
    /// type (§3.2).
    pub fn invalid_values(headers: &HeaderMap, fields: &[IntegrityField]) -> Option<Self> {
        let mut entries = Vec::new();
        for (field, algorithm, digest) in digests(headers, fields) {
            if let Some(len) = expected_len(algorithm).filter(|&len| len != digest.len()) {
                entries.push(InvalidDigest {
                    algorithm: Some(algorithm.key().into()),
                    header: Some(name(field).into()),
                    reason: Some(format!("digest value is not {len} bytes long")),
                });
            }
        }
        (!entries.is_empty()).then_some(Self::InvalidValues(entries))
    }

    /// The digests in those of `fields` in `headers` (a header or trailer
    /// section) that differ from `computed`, compared in constant time.
    /// `None` if there are none.
    ///
    /// `fields` are those whose digest `computed` is, as the [module
    /// documentation](super#which-bytes-to-digest) explains. Digests that
    /// were not computed are left out, and so are those of a wrong length,
    /// which are [invalid](Self::invalid_values).
    pub fn mismatched_values(
        headers: &HeaderMap,
        computed: &Digests,
        fields: &[IntegrityField],
    ) -> Option<Self> {
        let mut entries = Vec::new();
        for (field, algorithm, digest) in digests(headers, fields) {
            let differs = computed
                .get(algorithm)
                .is_some_and(|ours| ours.len() == digest.len() && !constant_time_eq(ours, &digest));
            if differs {
                entries.push(MismatchedDigest {
                    algorithm: Some(algorithm.key().into()),
                    provided_digest: Some(digest),
                    header: Some(name(field).into()),
                });
            }
        }
        (!entries.is_empty()).then_some(Self::MismatchedValues(entries))
    }

    /// The problem type URI.
    pub const fn problem_type(&self) -> &'static str {
        match self {
            Self::UnsupportedAlgorithms(_) => UNSUPPORTED_ALGORITHMS,
            Self::InvalidValues(_) => INVALID_VALUES,
            Self::MismatchedValues(_) => MISMATCHED_VALUES,
        }
    }

    /// The title of the problem type, as the draft's examples have it.
    pub const fn title(&self) -> &'static str {
        match self {
            Self::UnsupportedAlgorithms(_) => "Unsupported hashing algorithms",
            Self::InvalidValues(_) => "Invalid digest values",
            Self::MismatchedValues(_) => "Mismatched digest values",
        }
    }

    /// The recommended status of the response: 400 (Bad Request) (§5).
    pub const fn status(&self) -> StatusCode {
        StatusCode::BAD_REQUEST
    }

    /// The problem details object of the problem, with the recommended
    /// status and the extension member of its type.
    pub fn to_problem_details(&self) -> ProblemDetails {
        let (member, entries): (_, Vec<Value>) = match self {
            Self::UnsupportedAlgorithms(entries) => (
                "unsupported_algorithms",
                entries.iter().map(UnsupportedAlgorithm::to_json).collect(),
            ),
            Self::InvalidValues(entries) => (
                "invalid_digests",
                entries.iter().map(InvalidDigest::to_json).collect(),
            ),
            Self::MismatchedValues(entries) => (
                "mismatched_digests",
                entries.iter().map(MismatchedDigest::to_json).collect(),
            ),
        };
        let mut object = ProblemDetails::new()
            .with_type(self.problem_type())
            .with_status(self.status())
            .with_title(self.title())
            .to_object();
        object.insert(member, entries);
        ProblemDetails::from_object(object)
    }

    /// The problem that `details` describe, or `None` if they are of
    /// another type.
    ///
    /// The members of the draft are optional (§3), so the entries can lack
    /// some or all of them, and there may be no entries at all. Members and
    /// entries of the wrong JSON type are ignored, like those of
    /// [`ProblemDetails`] (RFC 9457 §3.1).
    pub fn from_problem_details(details: &ProblemDetails) -> Option<Self> {
        Some(match details.problem_type() {
            UNSUPPORTED_ALGORITHMS => Self::UnsupportedAlgorithms(
                entries(details, "unsupported_algorithms")
                    .map(UnsupportedAlgorithm::from_json)
                    .collect(),
            ),
            INVALID_VALUES => Self::InvalidValues(
                entries(details, "invalid_digests")
                    .map(InvalidDigest::from_json)
                    .collect(),
            ),
            MISMATCHED_VALUES => Self::MismatchedValues(
                entries(details, "mismatched_digests")
                    .map(MismatchedDigest::from_json)
                    .collect(),
            ),
            _ => return None,
        })
    }

    /// The integrity preference fields with which the response can tell the
    /// client what to use instead (§3.1): one for each integrity field, or
    /// its preference field, that an unsupported algorithm was in. They
    /// accept every algorithm that this module and `provider` support, and
    /// refuse the registered ones that the problem names. Empty for the
    /// other problems.
    pub fn preferences(&self, provider: &CryptoProvider) -> Vec<(HeaderName, HeaderValue)> {
        let Self::UnsupportedAlgorithms(entries) = self else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for &field in IntegrityField::ALL {
            let mut entries = entries
                .iter()
                .filter(|entry| entry.header.as_deref().is_some_and(|h| is_of(field, h)))
                .peekable();
            if entries.peek().is_none() {
                continue;
            }
            let mut want = WantDigest::new();
            for &algorithm in Algorithm::SUPPORTED {
                if is_supported(provider, algorithm) {
                    // Neither preference is above the maximum.
                    let _ = want.insert(algorithm, MAX_PREFERENCE);
                }
            }
            for entry in entries {
                let algorithm = entry.algorithm.as_deref().and_then(Algorithm::from_key);
                if let Some(algorithm) = algorithm.filter(|&a| !is_supported(provider, a)) {
                    let _ = want.insert(algorithm, 0);
                }
            }
            if let Ok(value) = want.to_header_value() {
                out.push((field.preference_name(), value));
            }
        }
        out
    }
}

impl fmt::Display for DigestProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.title())
    }
}

impl core::error::Error for DigestProblem {}

impl UnsupportedAlgorithm {
    fn to_json(&self) -> Value {
        object([
            (ALGORITHM, self.algorithm.as_deref()),
            (HEADER, self.header.as_deref()),
        ])
    }

    fn from_json(entry: &Object) -> Self {
        Self {
            algorithm: string(entry, ALGORITHM),
            header: string(entry, HEADER),
        }
    }
}

impl InvalidDigest {
    fn to_json(&self) -> Value {
        object([
            (ALGORITHM, self.algorithm.as_deref()),
            (HEADER, self.header.as_deref()),
            (REASON, self.reason.as_deref()),
        ])
    }

    fn from_json(entry: &Object) -> Self {
        Self {
            algorithm: string(entry, ALGORITHM),
            header: string(entry, HEADER),
            reason: string(entry, REASON),
        }
    }
}

impl MismatchedDigest {
    fn to_json(&self) -> Value {
        // A Byte Sequence always serializes.
        let digest = self
            .provided_digest
            .as_ref()
            .and_then(|digest| BareItem::ByteSequence(digest.clone()).serialize().ok());
        object([
            (ALGORITHM, self.algorithm.as_deref()),
            (PROVIDED_DIGEST, digest.as_deref()),
            (HEADER, self.header.as_deref()),
        ])
    }

    fn from_json(entry: &Object) -> Self {
        let digest = string(entry, PROVIDED_DIGEST)
            .and_then(|digest| Item::parse(digest.as_bytes()).ok())
            .and_then(|item| item.bare_item.as_byte_sequence().map(<[u8]>::to_vec));
        Self {
            algorithm: string(entry, ALGORITHM),
            provided_digest: digest,
            header: string(entry, HEADER),
        }
    }
}

/// A JSON object of the members that have a value.
fn object<const N: usize>(members: [(&str, Option<&str>); N]) -> Value {
    let mut object = Object::new();
    for (name, value) in members {
        if let Some(value) = value {
            object.insert(name, value);
        }
    }
    object.into()
}

fn string(object: &Object, name: &str) -> Option<String> {
    object.get(name)?.as_str().map(String::from)
}

/// The objects in the array that is the extension member `name`.
fn entries<'a>(details: &'a ProblemDetails, name: &str) -> impl Iterator<Item = &'a Object> {
    details
        .extension(name)
        .and_then(Value::as_array)
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_object)
}

/// The field `name` of `headers`, if there is one that parses.
fn dictionary(headers: &HeaderMap, name: HeaderName) -> Option<Dictionary> {
    Dictionary::parse_lines(headers.get_all(name)).ok()
}

/// The digests of registered algorithms in those of `fields` that parse.
fn digests(
    headers: &HeaderMap,
    fields: &[IntegrityField],
) -> impl Iterator<Item = (IntegrityField, Algorithm, Vec<u8>)> {
    fields.iter().flat_map(|&field| {
        let digests = field.from_headers(headers).and_then(Result::ok);
        let digests: Vec<_> = digests
            .iter()
            .flat_map(DigestField::iter)
            .map(|(algorithm, digest)| (field, algorithm, digest.to_vec()))
            .collect();
        digests
    })
}

/// The problem with the algorithms that `keys` finds in each field, with
/// the name of the field.
fn unsupported(
    fields: &[IntegrityField],
    keys: impl Fn(IntegrityField) -> Option<(Vec<String>, &'static str)>,
) -> Option<DigestProblem> {
    let mut entries = Vec::new();
    for (keys, header) in fields.iter().filter_map(|&field| keys(field)) {
        entries.extend(keys.into_iter().map(|algorithm| UnsupportedAlgorithm {
            algorithm: Some(algorithm),
            header: Some(header.into()),
        }));
    }
    (!entries.is_empty()).then_some(DigestProblem::UnsupportedAlgorithms(entries))
}

/// The keys of the members of `dict` that `counts` says count, given their
/// value if it is an Integer; `None` if one of them is a supported
/// algorithm.
fn keys_unless_supported(
    provider: &CryptoProvider,
    dict: &Dictionary,
    counts: impl Fn(Option<i64>) -> bool,
) -> Option<Vec<String>> {
    let mut keys = Vec::new();
    for (key, member) in dict.iter() {
        let value = member.as_item().and_then(|i| i.bare_item.as_integer());
        if !counts(value) {
            continue;
        }
        if Algorithm::from_key(key.as_str()).is_some_and(|a| is_supported(provider, a)) {
            return None;
        }
        if keys.len() < MAX_ENTRIES {
            keys.push(String::from(key.as_str()));
        }
    }
    Some(keys)
}

fn is_supported(provider: &CryptoProvider, algorithm: Algorithm) -> bool {
    algorithm
        .hash_algorithm()
        .is_some_and(|hash| provider.hash(hash).is_ok())
}

/// The length of the digests of a supported algorithm.
fn expected_len(algorithm: Algorithm) -> Option<usize> {
    algorithm.hash_algorithm().map(|hash| hash.output_len())
}

/// Whether `header` is `field` or its preference field.
fn is_of(field: IntegrityField, header: &str) -> bool {
    header.eq_ignore_ascii_case(name(field)) || header.eq_ignore_ascii_case(preference_name(field))
}

/// The name of an integrity field as its specification writes it.
const fn name(field: IntegrityField) -> &'static str {
    match field {
        IntegrityField::Content => "Content-Digest",
        IntegrityField::Representation => "Repr-Digest",
        #[cfg(feature = "unencoded-digest")]
        IntegrityField::Unencoded => "Unencoded-Digest",
    }
}

/// The name of an integrity preference field as its specification writes it.
const fn preference_name(field: IntegrityField) -> &'static str {
    match field {
        IntegrityField::Content => "Want-Content-Digest",
        IntegrityField::Representation => "Want-Repr-Digest",
        #[cfg(feature = "unencoded-digest")]
        IntegrityField::Unencoded => "Want-Unencoded-Digest",
    }
}
