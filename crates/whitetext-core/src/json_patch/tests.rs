use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::ApplyErrorKind::{self, *};
use super::*;
use crate::StatusCode;
use crate::json::{MAX_DEPTH, Object};
use crate::json_pointer::JsonPointer;

fn parse(text: &str) -> Value {
    Value::parse(text.as_bytes()).unwrap()
}

fn patch(text: &str) -> Patch {
    Patch::parse(text.as_bytes()).unwrap()
}

fn pointer(text: &str) -> JsonPointer {
    JsonPointer::parse(text).unwrap()
}

/// The text of the changed document, or the failed operation and why.
fn apply(document: &str, operations: &str) -> Result<String, (usize, ApplyErrorKind)> {
    let result = patch(operations).apply(&parse(document));
    result
        .map(|v| v.to_json())
        .map_err(|e| (e.index(), e.kind()))
}

/// `levels` nested arrays.
fn nested(levels: usize) -> String {
    format!("{}{}", "[".repeat(levels), "]".repeat(levels))
}

#[test]
fn applies_the_document_of_the_rfc() {
    // RFC 6902 §3.
    let operations = r#"[
        { "op": "test", "path": "/a/b/c", "value": "foo" },
        { "op": "remove", "path": "/a/b/c" },
        { "op": "add", "path": "/a/b/c", "value": [ "foo", "bar" ] },
        { "op": "replace", "path": "/a/b/c", "value": 42 },
        { "op": "move", "from": "/a/b/c", "path": "/a/b/d" },
        { "op": "copy", "from": "/a/b/d", "path": "/a/b/e" }
    ]"#;
    let result = apply(r#"{"a":{"b":{"c":"foo"}}}"#, operations);
    assert_eq!(result.unwrap(), r#"{"a":{"b":{"d":42,"e":42}}}"#);
    let paths: Vec<_> = patch(operations)
        .operations()
        .iter()
        .map(|o| format!("{} {}", o.name(), o.path()))
        .collect();
    assert_eq!(
        paths,
        [
            "test /a/b/c",
            "remove /a/b/c",
            "add /a/b/c",
            "replace /a/b/c",
            "move /a/b/d",
            "copy /a/b/e"
        ]
    );
}

#[test]
fn a_failed_patch_changes_nothing() {
    // RFC 6902 §5.
    let document = parse(r#"{"a":{"b":{"c":"C"}}}"#);
    let before = document.clone();
    let patch = patch(
        r#"[
            { "op": "replace", "path": "/a/b/c", "value": 42 },
            { "op": "test", "path": "/a/b/c", "value": "C" }
        ]"#,
    );
    let error = patch.apply(&document).unwrap_err();
    assert_eq!((error.index(), error.kind()), (1, TestFailed));
    assert_eq!(error.status(), StatusCode::CONFLICT);
    assert_eq!(
        format!("{error}"),
        "operation 1 of the JSON Patch failed: the value is not the tested one"
    );
    assert_eq!(document, before);
}

#[test]
fn reads_and_writes_documents() {
    let text = r#"[{"op":"add","path":"/a","value":null},{"op":"remove","path":"/a"},{"op":"replace","path":"","value":{}},{"op":"move","from":"/a","path":"/b"},{"op":"copy","from":"/b","path":"/-"},{"op":"test","path":"/~01","value":1.0}]"#;
    let parsed = patch(text);
    assert_eq!(parsed.to_json(), text);
    let built: Patch = parsed.operations().iter().cloned().collect();
    assert_eq!(built, parsed);
    let mut pushed = Patch::new();
    assert_eq!(pushed.to_json(), "[]");
    pushed.push(Operation::Remove {
        path: pointer("/a"),
    });
    assert_eq!(pushed, Patch::from(vec![parsed.operations()[1].clone()]));

    // Members that the operation does not define are ignored, even where
    // they would be wrong for another one (RFC 6902 §4).
    let extra = patch(r#"[{"x":1,"value":2,"from":3,"path":"/a","op":"remove"}]"#);
    assert_eq!(extra, pushed);
}

#[test]
fn refuses_what_is_no_patch() {
    for (text, expected) in [
        ("{}", InvalidPatch::NotAnArray),
        ("null", InvalidPatch::NotAnArray),
        (r#"{"op":"remove","path":"/a"}"#, InvalidPatch::NotAnArray),
    ] {
        assert_eq!(Patch::parse(text.as_bytes()), Err(expected));
    }
    for (operation, expected) in [
        ("[]", "not an object"),
        ("null", "not an object"),
        (r#"{"path":"/a"}"#, "no \"op\""),
        (r#"{"op":null,"path":"/a"}"#, "\"op\" is not a string"),
        (r#"{"op":"Add","path":"/a","value":1}"#, "unknown \"op\""),
        (r#"{"op":"append","path":"/a","value":1}"#, "unknown \"op\""),
        (r#"{"op":"remove"}"#, "no \"path\""),
        (r#"{"op":"remove","path":0}"#, "\"path\" is not a string"),
        (
            r#"{"op":"remove","path":"a"}"#,
            "\"path\" is not a JSON Pointer",
        ),
        (
            r#"{"op":"remove","path":"/~2"}"#,
            "\"path\" is not a JSON Pointer",
        ),
        (r#"{"op":"add","path":"/a"}"#, "no \"value\""),
        (r#"{"op":"replace","path":"/a"}"#, "no \"value\""),
        (r#"{"op":"test","path":"/a"}"#, "no \"value\""),
        (r#"{"op":"move","path":"/a"}"#, "no \"from\""),
        (
            r#"{"op":"copy","path":"/a","from":[]}"#,
            "\"from\" is not a string",
        ),
        (
            r#"{"op":"copy","path":"/a","from":"b"}"#,
            "\"from\" is not a JSON Pointer",
        ),
    ] {
        let text = format!(r#"[{{"op":"remove","path":""}},{operation}]"#);
        let error = Patch::parse(text.as_bytes()).unwrap_err();
        let reason = expected;
        assert_eq!(error, InvalidPatch::Operation { index: 1, reason });
        assert!(format!("{error}").ends_with(reason));
    }
    // RFC 6902 §A.13.
    let repeated = br#"[{"op":"add","path":"/baz","value":"qux","op":"remove"}]"#;
    let error = Patch::parse(repeated).unwrap_err();
    assert!(matches!(error, InvalidPatch::Json(_)));
    assert!(core::error::Error::source(&error).is_some());
}

#[test]
fn works_on_the_whole_document() {
    let document = r#"{"a":[1]}"#;
    for (operations, expected) in [
        (r#"[{"op":"add","path":"","value":1}]"#, Ok("1")),
        (r#"[{"op":"replace","path":"","value":null}]"#, Ok("null")),
        (
            r#"[{"op":"test","path":"","value":{"a":[1e0]}}]"#,
            Ok(document),
        ),
        (r#"[{"op":"move","from":"/a/0","path":""}]"#, Ok("1")),
        (r#"[{"op":"copy","from":"/a","path":""}]"#, Ok("[1]")),
        (
            r#"[{"op":"copy","from":"","path":"/b"}]"#,
            Ok(r#"{"a":[1],"b":{"a":[1]}}"#),
        ),
        (r#"[{"op":"copy","from":"","path":""}]"#, Ok(document)),
        (r#"[{"op":"move","from":"","path":""}]"#, Ok(document)),
        (r#"[{"op":"remove","path":""}]"#, Err((0, RemovesDocument))),
        (
            r#"[{"op":"move","from":"","path":"/b"}]"#,
            Err((0, MovesIntoItself)),
        ),
    ] {
        let expected = expected.map(String::from);
        assert_eq!(apply(document, operations), expected, "{operations}");
    }
}

#[test]
fn moves_values() {
    let document = r#"{"a":[1,2,3],"b":{"c":4}}"#;
    for (from, path, expected) in [
        // Indices are those of the array without the value.
        ("/a/0", "/a/2", Ok(r#"{"a":[2,3,1],"b":{"c":4}}"#)),
        ("/a/0", "/a/-", Ok(r#"{"a":[2,3,1],"b":{"c":4}}"#)),
        ("/a/2", "/a/0", Ok(r#"{"a":[3,1,2],"b":{"c":4}}"#)),
        ("/a/0", "/a/3", Err(TargetNotFound)),
        ("/a/1", "/a/1", Ok(document)),
        ("/a", "/a", Ok(document)),
        ("/a/-", "/a/-", Err(SourceNotFound)),
        ("/a/3", "/a/3", Err(SourceNotFound)),
        ("/x", "/x", Err(SourceNotFound)),
        ("/a", "/b", Ok(r#"{"b":[1,2,3]}"#)),
        ("/b/c", "/b", Ok(r#"{"a":[1,2,3],"b":4}"#)),
        ("/b", "/b/c", Err(MovesIntoItself)),
        ("/b", "/bc", Ok(r#"{"a":[1,2,3],"bc":{"c":4}}"#)),
        // The array is one shorter once the value is gone.
        ("/a/0", "/b/c/d", Err(TargetNotFound)),
    ] {
        let operations = Patch::from(vec![Operation::Move {
            from: pointer(from),
            path: pointer(path),
        }]);
        let result = apply(document, &operations.to_json());
        let expected = expected.map(String::from).map_err(|kind| (0, kind));
        assert_eq!(result, expected, "{from} {path}");
    }
}

#[test]
fn tells_why_a_location_does_not_fit() {
    let document = r#"{"a":[1,2],"b":"text"}"#;
    for (operation, kind) in [
        (r#"{"op":"add","path":"/a/3","value":0}"#, TargetNotFound),
        (r#"{"op":"add","path":"/a/01","value":0}"#, TargetNotFound),
        (r#"{"op":"add","path":"/a/x","value":0}"#, TargetNotFound),
        (r#"{"op":"add","path":"/a/-/x","value":0}"#, TargetNotFound),
        (r#"{"op":"add","path":"/b/0","value":0}"#, TargetNotFound),
        (r#"{"op":"add","path":"/c/d","value":0}"#, TargetNotFound),
        (r#"{"op":"remove","path":"/a/-"}"#, TargetNotFound),
        (r#"{"op":"remove","path":"/a/2"}"#, TargetNotFound),
        (r#"{"op":"remove","path":"/b/0"}"#, TargetNotFound),
        (r#"{"op":"remove","path":"/c"}"#, TargetNotFound),
        (
            r#"{"op":"replace","path":"/a/-","value":0}"#,
            TargetNotFound,
        ),
        (r#"{"op":"replace","path":"/c","value":0}"#, TargetNotFound),
        (r#"{"op":"test","path":"/c","value":null}"#, TargetNotFound),
        (r#"{"op":"test","path":"/b","value":"Text"}"#, TestFailed),
        (r#"{"op":"copy","from":"/c","path":"/d"}"#, SourceNotFound),
        (r#"{"op":"copy","from":"/a","path":"/c/d"}"#, TargetNotFound),
        (r#"{"op":"move","from":"/c","path":"/d"}"#, SourceNotFound),
    ] {
        let result = apply(document, &format!("[{operation}]"));
        assert_eq!(result, Err((0, kind)), "{operation}");
    }
}

#[test]
fn keeps_the_nesting_parseable() {
    let deepest = nested(MAX_DEPTH);
    let below = nested(MAX_DEPTH - 1);
    let add = |value: &str| format!(r#"[{{"op":"add","path":"/0","value":{value}}}]"#);
    // The patch itself nests its values two levels down.
    let value = nested(MAX_DEPTH - 2);
    let mut patch = patch(&add(&value));
    assert_eq!(
        patch.apply(&parse("[]")).unwrap().to_json(),
        format!("[{value}]")
    );
    for (value, fits) in [(&below, true), (&deepest, false)] {
        for replace in [false, true] {
            let (path, value) = (pointer("/0"), parse(value));
            patch = Patch::from(vec![if replace {
                Operation::Replace { path, value }
            } else {
                Operation::Add { path, value }
            }]);
            match patch.apply(&parse("[0]")) {
                Ok(result) => {
                    assert!(fits);
                    assert_eq!(Value::parse(result.to_json().as_bytes()), Ok(result));
                }
                Err(error) => {
                    assert!(!fits);
                    assert_eq!(error.kind(), TooDeep);
                    assert_eq!(error.status(), StatusCode::UNPROCESSABLE_CONTENT);
                }
            }
        }
    }
    // At `/a`, the values nest as deep as they can, or one level less.
    let apply_deep = |levels, op, path| {
        let document = format!(r#"{{"a":{},"b":[]}}"#, nested(levels));
        let operation = format!(r#"[{{"op":"{op}","from":"/a","path":"{path}"}}]"#);
        apply(&document, &operation)
    };
    for op in ["copy", "move"] {
        for path in ["/c", "/b", "/b/0", ""] {
            let result = apply_deep(MAX_DEPTH - 2, op, path);
            assert!(result.is_ok(), "{op} {path}: {result:?}");
        }
        assert!(apply_deep(MAX_DEPTH - 1, op, "/c").is_ok());
        for path in ["/b/0", "/b/-"] {
            let result = apply_deep(MAX_DEPTH - 1, op, path);
            assert_eq!(result, Err((0, TooDeep)), "{op} {path}");
        }
    }
    // Each copy into the deepest object nests the document twice as deep.
    let double = |i| {
        let path = "/a".repeat(1usize << i);
        format!(r#"{{"op":"copy","from":"","path":"{path}"}}"#)
    };
    let operations: Vec<_> = (0..8).map(double).collect();
    let operations = format!("[{}]", operations.join(","));
    assert_eq!(apply("{}", &operations), Err((7, TooDeep)));
}

#[test]
fn limits_what_is_copied() {
    let double = r#"{"op":"copy","from":"/a","path":"/a/-"}"#;
    let operations = format!("[{}]", vec![double; 40].join(","));
    let error = apply(r#"{"a":["x"]}"#, &operations).unwrap_err();
    assert_eq!(error.1, TooMuchCopied);

    let copy = patch(r#"[{"op":"copy","from":"/a","path":"/b"}]"#);
    let document = parse(r#"{"a":{"name":["text",10,null,true]}}"#);
    // Six values, a name and their texts.
    let size = 6 * 32 + 24 + 4 + 4 + 2;
    let limits = |max_copied| ApplyLimits {
        max_copied,
        ..ApplyLimits::default()
    };
    assert!(copy.apply_with(&document, limits(size)).is_ok());
    let error = copy.apply_with(&document, limits(size - 1)).unwrap_err();
    assert_eq!(error.kind(), TooMuchCopied);
    assert_eq!(error.status(), StatusCode::UNPROCESSABLE_CONTENT);

    // An object of many members has an index with their names.
    let members: Object = (0..100).map(|i| (format!("{i:010}"), i as u64)).collect();
    let document = Value::from(
        [("a", Value::from(members))]
            .into_iter()
            .collect::<Object>(),
    );
    let digits = 10 + 90 * 2;
    let size = 32 + 100 * (32 + 24 + 10 + 40 + 10) + digits;
    assert!(copy.apply_with(&document, limits(size)).is_ok());
    let error = copy.apply_with(&document, limits(size - 1)).unwrap_err();
    assert_eq!(error.kind(), TooMuchCopied);
}

#[test]
fn limits_the_steps() {
    let array = Value::Array(vec![Value::Null; 1000]);
    let members = (0..1000).map(|i| (format!("{i}"), i as u64));
    let object = Value::from(members.collect::<Object>());
    let long = "1".repeat(3200);
    let text = parse(&format!(r#"["{long}",{long}]"#));
    for (document, operations, steps) in [
        (&array, r#"[{"op":"add","path":"/0","value":1}]"#, 1002),
        (&array, r#"[{"op":"add","path":"/-","value":1}]"#, 2),
        (&array, r#"[{"op":"remove","path":"/0"}]"#, 1001),
        (&array, r#"[{"op":"remove","path":"/999"}]"#, 2),
        (&array, r#"[{"op":"copy","from":"","path":""}]"#, 1002),
        (&array, r#"[{"op":"replace","path":"/0","value":1}]"#, 2),
        (&array, r#"[{"op":"move","from":"/0","path":"/0"}]"#, 1),
        // Gone from the front and added in front of the last.
        (&array, r#"[{"op":"move","from":"/0","path":"/998"}]"#, 1002),
        (&object, r#"[{"op":"remove","path":"/0"}]"#, 1001),
        (&object, r#"[{"op":"add","path":"/x","value":1}]"#, 2),
        (&text, r#"[{"op":"copy","from":"/0","path":"/0"}]"#, 104),
        (&text, r#"[{"op":"test","path":"/1","value":1}]"#, 102),
    ] {
        let patch = patch(operations);
        let limits = |max_steps| ApplyLimits {
            max_steps,
            ..ApplyLimits::DEFAULT
        };
        let enough = patch.apply_with(document, limits(steps));
        assert!(
            !matches!(enough, Err(e) if e.kind() == TooManySteps),
            "{operations}"
        );
        let error = patch.apply_with(document, limits(steps - 1)).unwrap_err();
        assert_eq!(error.kind(), TooManySteps, "{operations}");
        assert_eq!(error.status(), StatusCode::UNPROCESSABLE_CONTENT);
    }
}
