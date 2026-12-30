#![allow(clippy::unwrap_used)]

use alloc::string::String;
use alloc::vec::Vec;

use super::super::ApplyError::{Invalid, TooLarge};
use super::*;

const LIMIT: usize = 1 << 20;

const OLD: &str = "a\nb\nc\nd\ne\nf\ng\n";
const NEW: &str = "0\na\nB\n.\n.\nc\n.\nd\nf\ng\nh\n.\n";

/// What GNU diff 3.10 writes for `diff -e old new`.
const DELTA: &str =
    "7a\nh\n..\n.\ns/.//\n5d\n3a\n..\n.\ns/.//\n2c\nB\n..\n.\ns/.//\na\n..\n.\ns/.//\n0a\n0\n.\n";

fn applied(base: &str, delta: &str) -> Result<String, ApplyError> {
    apply(base.as_bytes(), delta.as_bytes(), LIMIT).map(|out| String::from_utf8(out).unwrap())
}

fn encoded(base: &str, target: &str) -> Option<String> {
    encode(base.as_bytes(), target.as_bytes()).map(|delta| String::from_utf8(delta).unwrap())
}

#[test]
fn applies_the_output_of_diff() {
    assert_eq!(applied(OLD, DELTA).unwrap(), NEW);
    assert_eq!(encoded(OLD, NEW).unwrap(), DELTA);
    let limited = |limit| apply(OLD.as_bytes(), DELTA.as_bytes(), limit);
    assert_eq!(limited(NEW.len()).unwrap(), NEW.as_bytes());
    assert_eq!(limited(NEW.len() - 1), Err(TooLarge));
    // That of BSD names the line with the dots each time.
    let bsd = "7a\nh\n..\n.\n9s/.//\n5d\n3a\n..\n.\n4s/.//\n2c\nB\n..\n.\n3s/.//\n3a\n..\n.\n4s/.//\n0a\n0\n.\n";
    assert_eq!(applied(OLD, bsd).unwrap(), NEW);
    let elsewhere = bsd.replace("9s/", "8s/");
    assert_eq!(applied(OLD, &elsewhere), Err(Invalid));
    // The older way to write a dot.
    let older = DELTA.replace("s/.//", "s/^\\.\\././");
    assert_eq!(applied(OLD, &older).unwrap(), NEW);
}

#[test]
fn applies_each_command() {
    for (delta, expected) in [
        ("", "a\nb\nc\n"),
        ("0a\nx\n.\n", "x\na\nb\nc\n"),
        ("3a\nx\ny\n.\n", "a\nb\nc\nx\ny\n"),
        ("1,3d\n", ""),
        ("2d\n", "a\nc\n"),
        ("2,3c\nx\n.\n", "a\nx\n"),
        ("2c\n.\n", "a\nc\n"),
        ("3d\n1c\nx\n.\n", "x\nb\n"),
        // The changes touch.
        ("2c\nx\n.\n1a\ny\n.\n1d\n", "y\nx\nc\n"),
        ("2a\n...\n .\n.\n", "a\nb\n...\n .\nc\n"),
    ] {
        assert_eq!(applied("a\nb\nc\n", delta).unwrap(), expected, "{delta:?}");
    }
}

#[test]
fn refuses_what_diff_does_not_write() {
    for delta in [
        "!touch x\n",
        "w x\n",
        "q\n",
        "r /etc/passwd\n",
        "1!touch x\n",
        "1d",
        "d\n",
        "1,d\n",
        ",1d\n",
        "1 d\n",
        "+1d\n",
        "1dw\n",
        "$d\n",
        "0d\n",
        "0c\nx\n.\n",
        "2,1d\n",
        "4d\n",
        "4a\nx\n.\n",
        "1,2a\nx\n.\n",
        // Not from the last change to the first.
        "1d\n2d\n",
        "2,3d\n2a\nx\n.\n",
        // Text without an end, and `s` where there are no two dots.
        "1a\nx\n",
        "1a\nx\n.",
        "1a\nx\n.\ns/.//\n",
        "1a\n.\ns/.//\n",
        "1d\ns/.//\n",
        "1a\n..\n.\ns/../x/\n",
        "1a\nx\n.\na\ny\n.\n",
        "99999999999999999999999d\n",
    ] {
        assert_eq!(applied("a\nb\nc\n", delta), Err(Invalid), "{delta:?}");
    }
    assert_eq!(applied("a\nb", "1d\n"), Err(Invalid));
}

#[test]
fn encodes_only_text_of_whole_lines() {
    assert_eq!(encoded("a\n", "b"), None);
    assert_eq!(encoded("a", "b\n"), None);
    assert_eq!(encoded("a\n", "\0\n"), None);
    assert_eq!(encoded("", "").unwrap(), "");
    assert_eq!(encoded("a\n", "").unwrap(), "1d\n");
    assert_eq!(encoded("", "a\n").unwrap(), "0a\na\n.\n");
}

#[test]
fn finds_small_changes() {
    let lines = |n: core::ops::Range<u32>| n.map(|n| alloc::format!("line {n}\n"));
    let base: Vec<String> = lines(0..1000).collect();
    let mut target = base.clone();
    target[10] = String::from("another\n");
    target.remove(500);
    target.insert(800, String::from("line 3\n"));
    let (base, target) = (base.concat(), target.concat());
    let delta = encoded(&base, &target).unwrap();
    assert_eq!(delta, "801a\nline 3\n.\n501d\n11c\nanother\n.\n");
    assert_eq!(applied(&base, &delta).unwrap(), target);
}
