//! Tests of the problem types, with the examples of
//! draft-ietf-httpapi-digest-fields-problem-types-06.

#![allow(clippy::panic, clippy::unwrap_used)]

use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::StatusCode;
use whitetext_core::header::{HeaderMap, HeaderName, HeaderValue};
use whitetext_core::problem_details::ProblemDetails;

use super::problem::*;
use super::*;

fn headers(fields: &[(HeaderName, &str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in fields {
        let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
        headers.append(name.clone(), value);
    }
    headers
}

/// The problem as JSON, which must read back as the same problem.
fn json(problem: &DigestProblem) -> String {
    let details = problem.to_problem_details();
    assert_eq!(details.status(), Some(StatusCode::BAD_REQUEST));
    let json = details.to_json();
    let read = ProblemDetails::parse(json.as_bytes()).unwrap();
    assert_eq!(
        DigestProblem::from_problem_details(&read).as_ref(),
        Some(problem)
    );
    json
}

/// The problem of an example of the draft, without its line wrapping.
fn example(json: &str) -> ProblemDetails {
    ProblemDetails::parse(json.as_bytes()).unwrap()
}

#[test]
fn invalid_values_of_section_3_2() {
    // Figure 5, whose Byte Sequence has no padding.
    let truncated = headers(&[(
        REPR_DIGEST,
        "sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4:",
    )]);
    let problem = DigestProblem::invalid_values(&truncated, IntegrityField::ALL).unwrap();
    let figure_6 = example(
        r#"{
          "type": "https://iana.org/assignments/http-problem-types#digest-invalid-values",
          "title": "Invalid digest values",
          "invalid_digests": [
            {
              "algorithm": "sha-512",
              "header": "Repr-Digest",
              "reason": "digest value is not 64 bytes long"
            }
          ]
        }"#,
    );
    assert_eq!(
        DigestProblem::from_problem_details(&figure_6).as_ref(),
        Some(&problem)
    );
    assert_eq!(
        json(&problem),
        r#"{"type":"https://iana.org/assignments/http-problem-types#digest-invalid-values","status":400,"title":"Invalid digest values","invalid_digests":[{"algorithm":"sha-512","header":"Repr-Digest","reason":"digest value is not 64 bytes long"}]}"#
    );

    let unparsable = headers(&[(
        REPR_DIGEST,
        "sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4:, sha-256=1",
    )]);
    assert_eq!(
        DigestProblem::invalid_values(&unparsable, IntegrityField::ALL),
        None
    );
    // Too long is as wrong as too short or empty; `md5` is not looked at.
    let several = headers(&[
        (
            CONTENT_DIGEST,
            "sha-256=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4A:, md5=:AA==:",
        ),
        (
            CONTENT_DIGEST,
            "sha-512=::, x=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4=:",
        ),
    ]);
    let Some(DigestProblem::InvalidValues(entries)) =
        DigestProblem::invalid_values(&several, IntegrityField::ALL)
    else {
        panic!("no invalid values");
    };
    let algorithms: Vec<_> = entries.iter().map(|e| e.algorithm.as_deref()).collect();
    assert_eq!(algorithms, [Some("sha-256"), Some("sha-512")]);
    // Only the fields that are asked about.
    assert_eq!(
        DigestProblem::invalid_values(&several, &[IntegrityField::Representation]),
        None
    );
}

#[test]
fn problems_can_lack_members() {
    // §3: a client cannot rely on any member.
    let details = ProblemDetails::new().with_type(UNSUPPORTED_ALGORITHMS);
    assert_eq!(
        DigestProblem::from_problem_details(&details),
        Some(DigestProblem::UnsupportedAlgorithms(Vec::new()))
    );
    let details = example(
        r#"{
          "type": "https://iana.org/assignments/http-problem-types#digest-mismatched-values",
          "mismatched_digests": [
            1, {}, {"algorithm": 5, "provided_digest": "AAAA", "header": "Repr-Digest"},
            {"provided_digest": ":AAAA:"}, {"provided_digest": "sha-256"}, null
          ]
        }"#,
    );
    let Some(DigestProblem::MismatchedValues(entries)) =
        DigestProblem::from_problem_details(&details)
    else {
        panic!("another problem");
    };
    let none = MismatchedDigest::default();
    let header = MismatchedDigest {
        header: Some("Repr-Digest".into()),
        ..none.clone()
    };
    let digest = MismatchedDigest {
        provided_digest: Some([0; 3].into()),
        ..none.clone()
    };
    assert_eq!(entries, [none.clone(), header, digest, none]);

    let wrong = example(
        r#"{
          "type": "https://iana.org/assignments/http-problem-types#digest-invalid-values",
          "invalid_digests": {"algorithm": "sha-256"}
        }"#,
    );
    assert_eq!(
        DigestProblem::from_problem_details(&wrong),
        Some(DigestProblem::InvalidValues(Vec::new()))
    );
    for other in [
        ProblemDetails::for_status(StatusCode::BAD_REQUEST),
        ProblemDetails::new().with_type("#digest-invalid-values"),
    ] {
        assert_eq!(DigestProblem::from_problem_details(&other), None);
    }
}

#[cfg(feature = "rustcrypto")]
mod with_hashes {
    use alloc::format;

    use whitetext_core::sf::Dictionary;

    use super::*;
    use crate::crypto::CryptoProvider;
    use crate::crypto::rustcrypto::provider;

    fn names(problem: Option<DigestProblem>) -> Vec<(String, String)> {
        match problem {
            Some(DigestProblem::UnsupportedAlgorithms(entries)) => entries
                .into_iter()
                .map(|e| (e.algorithm.unwrap(), e.header.unwrap()))
                .collect(),
            None => Vec::new(),
            Some(other) => panic!("{other:?}"),
        }
    }

    #[cfg(feature = "unencoded-digest")]
    #[test]
    fn unsupported_algorithms_of_section_3_1() {
        // Figures 1 and 2.
        let md5 = "md5=:Uwq9xB4MJtDTknVOSEE1WA==:";
        let request = headers(&[
            (REPR_DIGEST, md5),
            (CONTENT_DIGEST, md5),
            (UNENCODED_DIGEST, md5),
        ]);
        let fields = [
            IntegrityField::Representation,
            IntegrityField::Content,
            IntegrityField::Unencoded,
        ];
        let problem = DigestProblem::unsupported_algorithms(provider(), &request, &fields).unwrap();
        let figure_2 = example(
            r#"{
              "type": "https://iana.org/assignments/http-problem-types#digest-unsupported-algorithms",
              "title": "Unsupported hashing algorithms",
              "unsupported_algorithms": [
                {"algorithm": "md5", "header": "Repr-Digest"},
                {"algorithm": "md5", "header": "Content-Digest"},
                {"algorithm": "md5", "header": "Unencoded-Digest"}
              ]
            }"#,
        );
        assert_eq!(
            DigestProblem::from_problem_details(&figure_2).as_ref(),
            Some(&problem)
        );
        json(&problem);
        let preferences = problem.preferences(provider());
        let preferred: Vec<_> = preferences.iter().map(|(name, _)| name.clone()).collect();
        assert_eq!(
            preferred,
            [WANT_CONTENT_DIGEST, WANT_REPR_DIGEST, WANT_UNENCODED_DIGEST]
        );
        for (_, value) in preferences {
            assert_eq!(value, "sha-512=10, sha-256=10, md5=0");
        }
    }

    #[test]
    fn a_supported_algorithm_is_enough() {
        let digest = "sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:";
        for value in [
            digest,
            &format!("md5=:AA==:, {digest}"),
            &format!("{digest}, foo=:AA==:"),
            // Fields that do not parse are absent.
            "md5=1, foo=:AA==:",
            "md5",
            "foo=:AA==:, ,",
            "",
        ] {
            let request = headers(&[(CONTENT_DIGEST, value)]);
            let problem =
                DigestProblem::unsupported_algorithms(provider(), &request, IntegrityField::ALL);
            assert_eq!(problem, None, "{value}");
        }
        // Two lines of one field; the other field is fine.
        let request = headers(&[
            (CONTENT_DIGEST, "foo=1"),
            (CONTENT_DIGEST, "sha=:AA==:;a=1"),
            (REPR_DIGEST, digest),
        ]);
        let problem =
            DigestProblem::unsupported_algorithms(provider(), &request, IntegrityField::ALL);
        assert_eq!(
            names(problem.clone()),
            [
                ("foo".into(), "Content-Digest".into()),
                ("sha".into(), "Content-Digest".into())
            ]
        );
        let preferences = problem.unwrap().preferences(provider());
        assert_eq!(preferences.len(), 1);
        assert_eq!(preferences[0].1, "sha-512=10, sha-256=10, sha=0");

        // An algorithm that the provider lacks is unsupported.
        let none: &CryptoProvider = &CryptoProvider {
            hashes: &[],
            ..*provider()
        };
        let request = headers(&[(REPR_DIGEST, digest)]);
        let problem =
            DigestProblem::unsupported_algorithms(none, &request, IntegrityField::ALL).unwrap();
        assert_eq!(problem.preferences(none)[0].1, "sha-256=0");
    }

    #[test]
    fn unsupported_preferences_of_section_3_1() {
        // Figures 3 and 4.
        let request = headers(&[(WANT_REPR_DIGEST, "md5=10")]);
        let problem =
            DigestProblem::unsupported_preferences(provider(), &request, IntegrityField::ALL)
                .unwrap();
        assert_eq!(
            json(&problem),
            r#"{"type":"https://iana.org/assignments/http-problem-types#digest-unsupported-algorithms","status":400,"title":"Unsupported hashing algorithms","unsupported_algorithms":[{"algorithm":"md5","header":"Want-Repr-Digest"}]}"#
        );
        assert_eq!(problem.preferences(provider())[0].0, WANT_REPR_DIGEST);

        for (value, expected) in [
            ("md5=10, sha-256=1", &[][..]),
            ("md5=0", &[]),
            ("md5=0, foo=0", &[]),
            // Supported, but not acceptable.
            ("sha-256=0, foo=1, md5=0", &["foo"]),
            ("md5=11", &[]),
            ("md5=:AA==:", &[]),
        ] {
            let request = headers(&[(WANT_CONTENT_DIGEST, value)]);
            let problem =
                DigestProblem::unsupported_preferences(provider(), &request, IntegrityField::ALL);
            let names = names(problem);
            let keys: Vec<_> = names.iter().map(|(key, _)| key.as_str()).collect();
            assert_eq!(keys, expected, "{value}");
            // The other kind of field is not looked at.
            assert_eq!(
                DigestProblem::unsupported_algorithms(provider(), &request, IntegrityField::ALL),
                None
            );
        }
    }

    #[test]
    fn entries_are_limited() {
        let many: Vec<String> = (0..1000).map(|i| format!("k{i}=:AA==:")).collect();
        let many = many.join(", ");
        assert_eq!(Dictionary::parse(many.as_bytes()).unwrap().len(), 1000);
        let request = headers(&[(CONTENT_DIGEST, &many), (REPR_DIGEST, &many)]);
        let problem =
            DigestProblem::unsupported_algorithms(provider(), &request, IntegrityField::ALL);
        // For each field, so that the response names both `Want-*` fields.
        assert_eq!(names(problem.clone()).len(), 2 * MAX_ENTRIES);
        assert_eq!(problem.unwrap().preferences(provider()).len(), 2);
        // A supported algorithm after many others still counts.
        let digest = "sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:";
        let request = headers(&[(CONTENT_DIGEST, &many), (CONTENT_DIGEST, digest)]);
        assert_eq!(
            DigestProblem::unsupported_algorithms(provider(), &request, IntegrityField::ALL),
            None
        );
    }

    #[test]
    fn mismatched_values_of_section_3_3() {
        // Figures 7 and 8.
        let digest = "sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:";
        let request = headers(&[(REPR_DIGEST, digest)]);
        let digests = |data: &[u8]| Digests::compute(provider(), Algorithm::SUPPORTED, data);
        let received = digests(b"{\"hello\": \"woXYZ\"}\n").unwrap();
        let problem =
            DigestProblem::mismatched_values(&request, &received, IntegrityField::ALL).unwrap();
        let figure_8 = example(
            r#"{
              "type": "https://iana.org/assignments/http-problem-types#digest-mismatched-values",
              "title": "Mismatched digest values",
              "mismatched_digests": [
                {
                  "algorithm": "sha-256",
                  "provided_digest": ":RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:",
                  "header": "Repr-Digest"
                }
              ]
            }"#,
        );
        assert_eq!(
            DigestProblem::from_problem_details(&figure_8).as_ref(),
            Some(&problem)
        );
        // The digest that the server computed is not in it (§3.3).
        let json = json(&problem);
        let computed = received.serialize().unwrap();
        for digest in computed.split(", ") {
            let (_, digest) = digest.split_once('=').unwrap();
            assert!(!json.contains(digest));
        }
        assert!(problem.preferences(provider()).is_empty());

        let sent = digests(b"{\"hello\": \"world\"}\n").unwrap();
        assert_eq!(
            DigestProblem::mismatched_values(&request, &sent, IntegrityField::ALL),
            None
        );
        // Digests that were not computed, or have the wrong length.
        let sha512 = Digests::compute(provider(), &[Algorithm::Sha512], b"x").unwrap();
        assert_eq!(
            DigestProblem::mismatched_values(&request, &sha512, IntegrityField::ALL),
            None
        );
        let request = headers(&[(REPR_DIGEST, "sha-256=:AAAA:, md5=:AAAA:")]);
        assert_eq!(
            DigestProblem::mismatched_values(&request, &received, IntegrityField::ALL),
            None
        );
    }
}
