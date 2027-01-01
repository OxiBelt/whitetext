//! `sec_digest_problems`: the problem types of digest fields of
//! `whitetext_security::digest_fields::problem`
//! (draft-ietf-httpapi-digest-fields-problem-types-06).
//!
//! The first byte chooses the mode.
//!
//! - Fields: the content, then lines, each a selector of one of the
//!   integrity and integrity preference fields and a value. The problems
//!   found in this header section, whole and in each field alone, are those
//!   of a model that reads the Dictionaries itself: digests of a wrong
//!   length, digests that differ from those of the content, fields with
//!   digests or acceptable preferences for unsupported algorithms only.
//! - Document: a JSON document read as problem details. Only the three types
//!   give a problem.
//!
//! In both, a problem has the type and status it should, writes to JSON that
//! reads back equal, never names a digest computed from the content, and gives
//! `Want-*` fields that accept exactly the supported algorithms, for the fields
//! of its entries only.

use crate::input::{Input, put_short_field};
use whitetext_core::StatusCode;
use whitetext_core::header::{HeaderMap, HeaderValue};
use whitetext_core::problem_details::ProblemDetails;
use whitetext_core::sf::Dictionary;
use whitetext_security::crypto::rustcrypto::provider;
use whitetext_security::digest_fields::problem::{
    DigestProblem, INVALID_VALUES, MAX_ENTRIES, MISMATCHED_VALUES, UNSUPPORTED_ALGORITHMS,
};
use whitetext_security::digest_fields::{Algorithm, Digests, IntegrityField, WantDigest};

/// The `sec_digest_problems` fuzz target.
pub fn sec_digest_problems(data: &[u8]) {
    let mut input = Input::new(data);
    if input.bool() {
        document(input.rest());
    } else {
        fields(&mut input);
    }
}

/// An algorithm key and the lowercase name of its field.
type Entry = (String, String);

/// The entries of `problem` without what only its type has.
fn entries(problem: Option<&DigestProblem>) -> Vec<Entry> {
    let entry = |algorithm: &Option<String>, header: &Option<String>| {
        let header = header.as_ref().unwrap().to_ascii_lowercase();
        (algorithm.clone().unwrap(), header)
    };
    match problem {
        None => Vec::new(),
        Some(DigestProblem::UnsupportedAlgorithms(e)) => {
            e.iter().map(|e| entry(&e.algorithm, &e.header)).collect()
        }
        Some(DigestProblem::InvalidValues(e)) => {
            e.iter().map(|e| entry(&e.algorithm, &e.header)).collect()
        }
        Some(DigestProblem::MismatchedValues(e)) => {
            e.iter().map(|e| entry(&e.algorithm, &e.header)).collect()
        }
        Some(other) => panic!("unknown {other:?}"),
    }
}

/// The length of the digests of the supported algorithm `key`.
fn length(key: &str) -> Option<usize> {
    match key {
        "sha-512" => Some(64),
        "sha-256" => Some(32),
        _ => None,
    }
}

fn is_registered(key: &str) -> bool {
    Algorithm::ALL.iter().any(|a| a.key() == key)
}

/// What the model finds in one field.
#[derive(Default)]
struct Found {
    invalid: Vec<Entry>,
    mismatched: Vec<Entry>,
    unsupported: Vec<Entry>,
}

/// The digests in the integrity field `name`.
fn model_digests(headers: &HeaderMap, field: IntegrityField, computed: &Digests) -> Found {
    let mut found = Found::default();
    let name = field.name();
    let Ok(dict) = Dictionary::parse_lines(headers.get_all(&name)) else {
        return found;
    };
    let digest = |key: &str| dict.get(key)?.as_item()?.bare_item.as_byte_sequence();
    let keys: Vec<&str> = dict.keys().map(|k| k.as_str()).collect();
    if keys.iter().any(|k| is_registered(k) && digest(k).is_none()) {
        return found;
    }
    for &key in &keys {
        let entry = (key.to_owned(), name.as_str().to_owned());
        let Some(length) = length(key) else {
            found.unsupported.push(entry);
            continue;
        };
        let digest = digest(key).unwrap();
        if digest.len() != length {
            found.invalid.push(entry);
        } else if computed
            .get(Algorithm::from_key(key).unwrap())
            .is_some_and(|ours| ours != digest)
        {
            found.mismatched.push(entry);
        }
    }
    if keys.iter().any(|k| length(k).is_some()) {
        found.unsupported.clear();
    }
    found.unsupported.truncate(MAX_ENTRIES);
    found
}

/// The unsupported algorithms of the preference field for `field`.
fn model_preferences(headers: &HeaderMap, field: IntegrityField) -> Vec<Entry> {
    let name = field.preference_name();
    let Ok(dict) = Dictionary::parse_lines(headers.get_all(&name)) else {
        return Vec::new();
    };
    let value = |key: &str| dict.get(key)?.as_item()?.bare_item.as_integer();
    let keys: Vec<&str> = dict.keys().map(|k| k.as_str()).collect();
    if keys
        .iter()
        .any(|k| is_registered(k) && !value(k).is_some_and(|v| (0..=10).contains(&v)))
    {
        return Vec::new();
    }
    let wanted: Vec<&str> = keys.into_iter().filter(|k| value(k) != Some(0)).collect();
    if wanted.iter().any(|k| length(k).is_some()) {
        return Vec::new();
    }
    let entry = |key: &str| (key.to_owned(), name.as_str().to_owned());
    wanted.into_iter().take(MAX_ENTRIES).map(entry).collect()
}

fn fields(input: &mut Input<'_>) {
    let selector = input.byte();
    let content = input.short_field();
    let mut headers = HeaderMap::new();
    for line in input.rest().split(|&b| b == b'\n') {
        let Some((&which, value)) = line.split_first() else {
            continue;
        };
        let field = IntegrityField::ALL[usize::from(which) % IntegrityField::ALL.len()];
        let name = if which & 0x20 == 0 {
            field.name()
        } else {
            field.preference_name()
        };
        if let Ok(value) = HeaderValue::from_bytes(value) {
            headers.append(name, value);
        }
    }
    let algorithms = match selector % 3 {
        0 => Algorithm::SUPPORTED,
        1 => &[Algorithm::Sha256][..],
        _ => &[Algorithm::Sha512][..],
    };
    let computed = Digests::compute(provider(), algorithms, content).unwrap();
    compare(&headers, &computed, IntegrityField::ALL);
    for &field in IntegrityField::ALL {
        compare(&headers, &computed, &[field]);
    }
}

/// Compares what the library finds in `fields` with the model.
fn compare(headers: &HeaderMap, computed: &Digests, fields: &[IntegrityField]) {
    let mut expected = Found::default();
    let mut preferences = Vec::new();
    for &field in fields {
        let found = model_digests(headers, field, computed);
        expected.invalid.extend(found.invalid);
        expected.mismatched.extend(found.mismatched);
        expected.unsupported.extend(found.unsupported);
        preferences.extend(model_preferences(headers, field));
    }
    let invalid = DigestProblem::invalid_values(headers, fields);
    let mismatched = DigestProblem::mismatched_values(headers, computed, fields);
    let unsupported = DigestProblem::unsupported_algorithms(provider(), headers, fields);
    let unwanted = DigestProblem::unsupported_preferences(provider(), headers, fields);
    for (problem, expected, uri) in [
        (invalid, expected.invalid, INVALID_VALUES),
        (mismatched, expected.mismatched, MISMATCHED_VALUES),
        (unsupported, expected.unsupported, UNSUPPORTED_ALGORITHMS),
        (unwanted, preferences, UNSUPPORTED_ALGORITHMS),
    ] {
        assert_eq!(entries(problem.as_ref()), expected);
        let Some(problem) = problem else {
            continue;
        };
        // An empty problem is none.
        assert!(!expected.is_empty());
        assert_eq!(problem.problem_type(), uri);
        let json = check(&problem);
        if uri == MISMATCHED_VALUES {
            // Digests of the content are not told (§3.3). The peer's own
            // digests may be anything else.
            for (_, digest) in computed.iter() {
                let digest = whitetext_core::sf::BareItem::ByteSequence(digest.to_vec());
                let digest = digest.serialize().unwrap();
                assert!(!json.contains(digest.trim_matches(':')));
            }
        }
    }
}

/// Checks what holds for every problem and returns its JSON.
fn check(problem: &DigestProblem) -> String {
    let details = problem.to_problem_details();
    assert_eq!(details.problem_type(), problem.problem_type());
    assert_eq!(details.status(), Some(StatusCode::BAD_REQUEST));
    assert_eq!(details.title(), Some(problem.title()));
    assert_eq!(details.extensions().len(), 1);
    let json = details.to_json();
    let read = ProblemDetails::parse(json.as_bytes()).unwrap();
    assert_eq!(
        DigestProblem::from_problem_details(&read).as_ref(),
        Some(problem)
    );

    let preferences = problem.preferences(provider());
    let DigestProblem::UnsupportedAlgorithms(entries) = problem else {
        assert!(preferences.is_empty());
        return json;
    };
    for &field in IntegrityField::ALL {
        let named = entries.iter().any(|entry| {
            entry.header.as_ref().is_some_and(|header| {
                let header = header.to_ascii_lowercase();
                header == field.name().as_str() || header == field.preference_name().as_str()
            })
        });
        let want = preferences
            .iter()
            .filter(|(name, _)| *name == field.preference_name())
            .collect::<Vec<_>>();
        assert_eq!(want.len(), usize::from(named));
        for (_, value) in want {
            let want = WantDigest::parse(value.as_bytes()).unwrap();
            assert_eq!(want.preferred(), Some(Algorithm::Sha512));
            for (algorithm, preference) in want.iter() {
                assert_eq!(preference > 0, algorithm.is_supported());
            }
        }
    }
    json
}

fn document(json: &[u8]) {
    let Ok(details) = ProblemDetails::parse(json) else {
        return;
    };
    let types = [UNSUPPORTED_ALGORITHMS, INVALID_VALUES, MISMATCHED_VALUES];
    match DigestProblem::from_problem_details(&details) {
        Some(problem) => {
            assert_eq!(problem.problem_type(), details.problem_type());
            check(&problem);
        }
        None => assert!(!types.contains(&details.problem_type())),
    }
}

/// Seeds: the fields and problems of the draft's examples.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    // The selectors: 0 `Content-Digest`, 1 `Repr-Digest`, 2
    // `Unencoded-Digest`, and 0x20 more (` `, `!`, `"`) for `Want-*`.
    for (selector, content, lines) in [
        (
            0u8,
            &b"{\"hello\": \"woXYZ\"}\n"[..],
            &b"\x01sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:"[..],
        ),
        (
            1,
            b"{\"hello\": \"world\"}\n",
            b"\x01sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:\n\x00sha-256=:AA==:",
        ),
        (
            2,
            b"",
            b"\x01sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4:, md5=:AA==:",
        ),
        (
            0,
            b"{\"title\": \"New Title\"}\n",
            b"\x00md5=:Uwq9xB4MJtDTknVOSEE1WA==:\n\x01md5=:Uwq9xB4MJtDTknVOSEE1WA==:\n\x02foo=1",
        ),
        (
            0,
            b"",
            b" md5=10\n!sha-256=0, foo=3, sha=0\n\"unixsum=1\n\"sha-512=1",
        ),
    ] {
        let mut seed = vec![0, selector];
        put_short_field(&mut seed, content);
        seed.extend_from_slice(lines);
        seeds.push(seed);
    }
    for (uri, members) in [
        (
            UNSUPPORTED_ALGORITHMS,
            r#""unsupported_algorithms":[{"algorithm":"md5","header":"Want-Repr-Digest"},{}]"#,
        ),
        (
            INVALID_VALUES,
            r#""invalid_digests":[{"algorithm":"sha-512","header":"Repr-Digest","reason":"x"}]"#,
        ),
        (
            MISMATCHED_VALUES,
            r#""mismatched_digests":[{"algorithm":"sha-256","provided_digest":":AAAA:"},1]"#,
        ),
        ("about:blank", r#""status":400"#),
    ] {
        let mut seed = vec![1];
        seed.extend_from_slice(format!(r#"{{"type":"{uri}",{members}}}"#).as_bytes());
        seeds.push(seed);
    }
    seeds
}
