//! Runs the json-patch-tests suite (`tests/data/json-patch-tests`) against
//! `whitetext_core::json_patch`: every patch must give the expected
//! document or, where the suite expects an error, be refused or fail to
//! apply.

// Helpers of a test harness reading trusted test files.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::fs;
use std::path::Path;

use common::{Json, Reader};
use whitetext_core::json::Value;
use whitetext_core::json_patch::Patch;

/// The JSON text of a value, with repeated names, which one of the patches
/// has.
fn text(json: &Json) -> String {
    let string = |s: &str| Value::from(s).to_json();
    match json {
        Json::Null => "null".into(),
        Json::Bool(b) => b.to_string(),
        Json::Number(n) => n.clone(),
        Json::String(s) => string(s),
        Json::Array(items) => {
            let items: Vec<_> = items.iter().map(text).collect();
            format!("[{}]", items.join(","))
        }
        Json::Object(members) => {
            let members = members.iter();
            let members: Vec<_> = members
                .map(|(name, value)| format!("{}:{}", string(name), text(value)))
                .collect();
            format!("{{{}}}", members.join(","))
        }
    }
}

fn value(json: &Json) -> Value {
    Value::parse(text(json).as_bytes()).unwrap()
}

/// Runs the cases of a file and returns how many there are, and how many of
/// them have a patch that is refused before it is applied.
fn run_file(path: &Path) -> (usize, usize) {
    let content = fs::read(path).unwrap();
    let cases = Reader::new(&content).value();
    let (mut count, mut refused) = (0, 0);
    for (index, case) in cases.as_array().unwrap().iter().enumerate() {
        let comment = case.get("comment").and_then(Json::as_str).unwrap_or("");
        let name = format!("{} {index} ({comment})", path.display());
        // Some records are only a comment. The disabled cases run too.
        let (Some(document), Some(patch)) = (case.get("doc"), case.get("patch")) else {
            continue;
        };
        count += 1;
        let result = Patch::parse(text(patch).as_bytes())
            .map_err(|e| {
                refused += 1;
                e.to_string()
            })
            .and_then(|patch| {
                assert_eq!(Patch::parse(patch.to_json().as_bytes()), Ok(patch.clone()));
                patch.apply(&value(document)).map_err(|e| e.to_string())
            });
        match (result, case.get("error")) {
            (Ok(result), None) => {
                // Without an expected document, the patch must only apply.
                if let Some(expected) = case.get("expected") {
                    let same = result.is_equivalent(&value(expected));
                    assert!(same, "{name}: got {result}");
                }
            }
            (Err(_), Some(_)) => {}
            (Ok(result), Some(error)) => panic!("{name}: got {result}, not {error:?}"),
            (Err(error), None) => panic!("{name}: {error}"),
        }
    }
    (count, refused)
}

#[test]
fn json_patch_suite() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/json-patch-tests");
    assert_eq!(run_file(&dir.join("spec_tests.json")), (17, 1));
    assert_eq!(run_file(&dir.join("tests.json")), (78, 8));
}
