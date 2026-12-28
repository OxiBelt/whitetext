//! JSON Merge Patch (RFC 7396): a change to a JSON document, for the
//! `PATCH` method (RFC 5789), written like the document itself.
//!
//! ```
//! use whitetext_core::json::Value;
//! use whitetext_core::json_merge_patch;
//!
//! let mut document = Value::parse(br#"{"a": "b", "c": {"d": "e", "f": "g"}}"#)?;
//! let patch = Value::parse(br#"{"a": "z", "c": {"f": null}}"#)?;
//! json_merge_patch::apply(&mut document, patch);
//! assert_eq!(document.to_json(), r#"{"a":"z","c":{"d":"e"}}"#);
//! # Ok::<(), whitetext_core::json::ParseError>(())
//! ```
//!
//! Any JSON value is a merge patch. The members of an object are set in the
//! document, those that are `null` are removed from it, and objects are
//! merged the same way; everything else replaces what was there. So a merge
//! patch cannot set a member to `null` or change a part of an array: use
//! JSON Patch (RFC 6902, the `json-patch` feature) for that.
//!
//! A merge patch applies to every document, and what it means is for the
//! application to check: whether the client may make the change, and
//! whether the result is a valid state of the resource (RFC 7396 §5).

use alloc::collections::BTreeSet;
use alloc::string::String;

use crate::json::{Object, Value};

/// The media type of a JSON merge patch, `application/merge-patch+json`
/// (RFC 7396 §4).
pub const MEDIA_TYPE: &str = "application/merge-patch+json";

/// Applies `patch` to `document` (`MergePatch` in RFC 7396 §2). For a
/// resource that does not exist yet, `document` is [`Value::Null`], as the
/// result is the same as for the "undefined" target of the RFC.
///
/// Members keep their order, and new ones are added after them. Time and
/// memory are proportional to the size of both values, up to a logarithmic
/// factor, and the result does not nest deeper than the deeper of them.
pub fn apply(document: &mut Value, patch: Value) {
    let Value::Object(patch) = patch else {
        *document = patch;
        return;
    };
    match document {
        Value::Object(object) => merge(object, patch),
        _ => {
            let mut object = Object::new();
            merge(&mut object, patch);
            *document = object.into();
        }
    }
}

fn merge(object: &mut Object, patch: Object) {
    let mut removed: BTreeSet<String> = BTreeSet::new();
    for (name, value) in patch.into_members() {
        if value.is_null() {
            if object.contains_key(&name) {
                removed.insert(name);
            }
        } else if let Some(member) = object.get_mut(&name) {
            apply(member, value);
        } else {
            // The value without the members that are `null`.
            let mut member = Value::Null;
            apply(&mut member, value);
            object.insert(name, member);
        }
    }
    // Together, since removing one member takes time for all of them.
    object.remove_all(&removed);
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec::Vec;

    use super::*;
    use crate::json::MAX_DEPTH;

    fn parse(text: &str) -> Value {
        Value::parse(text.as_bytes()).unwrap()
    }

    fn patched(document: &str, patch: &str) -> String {
        let mut document = parse(document);
        apply(&mut document, parse(patch));
        document.to_json()
    }

    #[test]
    fn applies_the_test_cases_of_the_rfc() {
        // RFC 7396 Appendix A.
        for (original, patch, result) in [
            (r#"{"a":"b"}"#, r#"{"a":"c"}"#, r#"{"a":"c"}"#),
            (r#"{"a":"b"}"#, r#"{"b":"c"}"#, r#"{"a":"b","b":"c"}"#),
            (r#"{"a":"b"}"#, r#"{"a":null}"#, r#"{}"#),
            (r#"{"a":"b","b":"c"}"#, r#"{"a":null}"#, r#"{"b":"c"}"#),
            (r#"{"a":["b"]}"#, r#"{"a":"c"}"#, r#"{"a":"c"}"#),
            (r#"{"a":"c"}"#, r#"{"a":["b"]}"#, r#"{"a":["b"]}"#),
            (
                r#"{"a":{"b":"c"}}"#,
                r#"{"a":{"b":"d","c":null}}"#,
                r#"{"a":{"b":"d"}}"#,
            ),
            (r#"{"a":[{"b":"c"}]}"#, r#"{"a":[1]}"#, r#"{"a":[1]}"#),
            (r#"["a","b"]"#, r#"["c","d"]"#, r#"["c","d"]"#),
            (r#"{"a":"b"}"#, r#"["c"]"#, r#"["c"]"#),
            (r#"{"a":"foo"}"#, "null", "null"),
            (r#"{"a":"foo"}"#, r#""bar""#, r#""bar""#),
            (r#"{"e":null}"#, r#"{"a":1}"#, r#"{"e":null,"a":1}"#),
            ("[1,2]", r#"{"a":"b","c":null}"#, r#"{"a":"b"}"#),
            ("{}", r#"{"a":{"bb":{"ccc":null}}}"#, r#"{"a":{"bb":{}}}"#),
        ] {
            assert_eq!(patched(original, patch), result, "{original} {patch}");
        }
    }

    #[test]
    fn applies_the_example_of_the_rfc() {
        // RFC 7396 §3.
        let document = r#"{
            "title": "Goodbye!",
            "author": {"givenName": "John", "familyName": "Doe"},
            "tags": ["example", "sample"],
            "content": "This will be unchanged"
        }"#;
        let patch = r#"{
            "title": "Hello!",
            "phoneNumber": "+01-123-456-7890",
            "author": {"familyName": null},
            "tags": ["example"]
        }"#;
        let result = r#"{"title":"Hello!","author":{"givenName":"John"},"tags":["example"],"content":"This will be unchanged","phoneNumber":"+01-123-456-7890"}"#;
        assert_eq!(patched(document, patch), result);
    }

    #[test]
    fn nulls_in_arrays_and_unnamed_members_stay() {
        for (original, patch, result) in [
            (
                "null",
                r#"{"a":[null,{"b":null}]}"#,
                r#"{"a":[null,{"b":null}]}"#,
            ),
            (r#"{"a":{"b":null}}"#, r#"{"a":{}}"#, r#"{"a":{"b":null}}"#),
            (r#"{"a":1}"#, r#"{"a":{"b":null}}"#, r#"{"a":{}}"#),
            (r#"{"":1,"/":2}"#, r#"{"":null}"#, r#"{"/":2}"#),
        ] {
            assert_eq!(patched(original, patch), result, "{original} {patch}");
        }
    }

    #[test]
    fn removes_many_members_at_once() {
        let names: Vec<_> = (0..1000).map(|i| format!("member{i}")).collect();
        let all: Object = names.iter().map(|n| (n.as_str(), 1u64)).collect();
        let mut document = Value::from(all);
        let odd = names.iter().skip(1).step_by(2);
        let patch: Object = odd.map(|n| (n.as_str(), Value::Null)).collect();
        apply(&mut document, patch.into());
        let object = document.as_object().unwrap();
        assert_eq!(object.len(), 500);
        for (i, name) in names.iter().enumerate() {
            assert_eq!(object.get(name).is_some(), i % 2 == 0, "{name}");
        }
        // The rest is still found by name after another change.
        apply(
            &mut document,
            parse(r#"{"member0":null,"member2":2,"x":3}"#),
        );
        let object = document.as_object().unwrap();
        assert_eq!(object.get("member2").and_then(Value::as_u64), Some(2));
        assert_eq!(object.get("member998").and_then(Value::as_u64), Some(1));
        assert_eq!(object.iter().last().unwrap().0, "x");
        assert_eq!(object.len(), 500);
    }

    #[test]
    fn nests_as_deep_as_its_parts() {
        let deep = |value: &str| {
            let levels = MAX_DEPTH;
            format!("{}{value}{}", r#"{"a":"#.repeat(levels), "}".repeat(levels))
        };
        let result = patched(&deep("1"), &deep(r#""x""#));
        assert_eq!(result, deep(r#""x""#));
        assert!(Value::parse(result.as_bytes()).is_ok());
    }
}
