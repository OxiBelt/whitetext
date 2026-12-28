//! `json_pointer`, `json_patch` and `json_merge_patch`: changes to JSON
//! documents (RFC 6901, RFC 6902, RFC 7396).
//!
//! The models here work on the [`Value`]s of the library, but have their
//! own pointers, operations, comparison and costs: they look at all members
//! and elements in turn, rebuild every array and object on the way to a
//! change, and compare numbers written out in full (the library's
//! comparison decides for exponents beyond 2000). A patch gives what the
//! model gives, or stops at the same operation. What it cost lies between
//! two estimates by the model, so that a limit is neither passed nor
//! reached too early.

use whitetext_core::json::{MAX_DEPTH, Number, Object, Value};
use whitetext_core::json_merge_patch;
use whitetext_core::json_patch::{ApplyErrorKind, ApplyLimits, Operation, Patch};
use whitetext_core::json_pointer::JsonPointer;

/// Low enough for the models, which take time for the whole document at
/// each operation.
const LIMITS: ApplyLimits = ApplyLimits {
    max_steps: 100_000,
    max_copied: 1 << 16,
};

/// The tokens of a pointer, or `None` if it is none (RFC 6901 §3, §4).
fn tokens(text: &str) -> Option<Vec<String>> {
    let mut parts = text.split('/');
    if parts.next() != Some("") {
        return None;
    }
    parts
        .map(|token| {
            // With a space, or `~~01` would leave a `~1`.
            let stray = token.replace("~0", " ").replace("~1", " ");
            (!stray.contains('~')).then(|| token.replace("~1", "/").replace("~0", "~"))
        })
        .collect()
}

/// The element that a token names in an array of `len` elements.
fn index(token: &str, len: usize) -> Option<usize> {
    (0..len).find(|i| i.to_string() == token)
}

fn find<'v>(value: &'v Value, tokens: &[String]) -> Option<&'v Value> {
    let Some((first, rest)) = tokens.split_first() else {
        return Some(value);
    };
    let inner = match value {
        Value::Object(object) => object.iter().find(|(name, _)| name == first)?.1,
        Value::Array(array) => &array[index(first, array.len())?],
        _ => return None,
    };
    find(inner, rest)
}

/// What to do at the end of a path.
#[derive(Clone, Copy)]
enum Edit<'v> {
    Add(&'v Value),
    Remove,
}

/// The document with a change, or `None` if there is no such place. The
/// path is not empty.
fn edit(value: &Value, tokens: &[String], change: Edit<'_>) -> Option<Value> {
    let (first, rest) = tokens.split_first()?;
    match value {
        Value::Object(object) => {
            let mut members = Vec::new();
            let mut found = false;
            for (name, member) in object.iter() {
                if name != first {
                    members.push((name, member.clone()));
                    continue;
                }
                found = true;
                match change {
                    _ if !rest.is_empty() => members.push((name, edit(member, rest, change)?)),
                    Edit::Add(new) => members.push((name, new.clone())),
                    Edit::Remove => {}
                }
            }
            if !found {
                match change {
                    Edit::Add(new) if rest.is_empty() => members.push((first, new.clone())),
                    _ => return None,
                }
            }
            Some(members.into_iter().collect::<Object>().into())
        }
        Value::Array(array) => {
            let mut items = array.clone();
            match change {
                _ if !rest.is_empty() => {
                    let i = index(first, array.len())?;
                    items[i] = edit(&array[i], rest, change)?;
                }
                Edit::Add(new) if first == "-" => items.push(new.clone()),
                Edit::Add(new) => items.insert(index(first, array.len() + 1)?, new.clone()),
                Edit::Remove => {
                    items.remove(index(first, array.len())?);
                }
            }
            Some(items.into())
        }
        _ => None,
    }
}

fn add(document: &Value, path: &[String], new: &Value) -> Option<Value> {
    if path.is_empty() {
        return Some(new.clone());
    }
    edit(document, path, Edit::Add(new))
}

/// An operation on `document` (RFC 6902 §4), or `None` if it fails.
fn step(document: &Value, operation: &Operation) -> Option<Value> {
    let path = tokens(operation.path().as_str()).unwrap();
    match operation {
        Operation::Add { value, .. } => add(document, &path, value),
        Operation::Remove { .. } => edit(document, &path, Edit::Remove),
        Operation::Replace { value, .. } => {
            find(document, &path)?;
            // An array would get another element otherwise.
            let parent = &path[..path.len().saturating_sub(1)];
            if !path.is_empty() && matches!(find(document, parent)?, Value::Array(_)) {
                return add(&edit(document, &path, Edit::Remove)?, &path, value);
            }
            add(document, &path, value)
        }
        Operation::Move { from, .. } => {
            let from = tokens(from.as_str()).unwrap();
            let value = find(document, &from)?;
            if path == from {
                return Some(document.clone());
            }
            if path.starts_with(&from) {
                return None;
            }
            add(&edit(document, &from, Edit::Remove)?, &path, value)
        }
        Operation::Copy { from, .. } => {
            let value = find(document, &tokens(from.as_str()).unwrap())?;
            add(document, &path, value)
        }
        Operation::Test { value, .. } => {
            let equal = equal(find(document, &path)?, value);
            equal.then(|| document.clone())
        }
    }
}

/// A number written without an exponent, a sign on zero or zeros that do
/// not count, or `None` if that is long.
fn plain(number: &Number) -> Option<String> {
    let text = number.as_str();
    let (sign, text) = match text.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", text),
    };
    let text = text.to_ascii_lowercase();
    let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
    let (integer, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let mut digits = format!("{integer}{fraction}");
    if digits.bytes().all(|b| b == b'0') {
        return Some("0".into());
    }
    let exponent: i64 = exponent.parse().ok()?;
    // First, or an exponent close to the limits of `i64` would overflow.
    if !(-2000..2000).contains(&exponent) {
        return None;
    }
    let mut point = integer.len() as i64 + exponent;
    while point < 0 {
        digits.insert(0, '0');
        point += 1;
    }
    while (digits.len() as i64) < point {
        digits.push('0');
    }
    let (integer, fraction) = digits.split_at(point as usize);
    let integer = integer.trim_start_matches('0');
    let fraction = fraction.trim_end_matches('0');
    Some(format!("{sign}{integer}.{fraction}"))
}

/// RFC 6902 §4.6.
fn equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => match (plain(a), plain(b)) {
            (Some(a), Some(b)) => a == b,
            _ => a.is_equivalent(b),
        },
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| equal(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            let has = |(name, a): (&str, &Value)| b.iter().any(|(n, b)| n == name && equal(a, b));
            a.len() == b.len() && a.iter().all(has)
        }
        _ => a == b,
    }
}

fn depth(value: &Value) -> usize {
    let inner = match value {
        Value::Array(items) => items.iter().map(depth).max(),
        Value::Object(object) => object.iter().map(|(_, v)| depth(v)).max(),
        _ => return 0,
    };
    1 + inner.unwrap_or(0)
}

/// The most elements or members of an array or object in `value`.
fn widest(value: &Value) -> usize {
    let (len, inner) = match value {
        Value::Array(items) => (items.len(), items.iter().map(widest).max()),
        Value::Object(object) => {
            let inner = object.iter().map(|(_, v)| widest(v)).max();
            (object.len(), inner)
        }
        _ => return 0,
    };
    len.max(inner.unwrap_or(0))
}

/// Adds up `text` of each number, string and name (which is `true` for a
/// name) and `one` for each value.
fn sum(value: &Value, one: usize, text: &impl Fn(&str, bool) -> usize) -> usize {
    one + match value {
        Value::Null | Value::Bool(_) => 0,
        Value::Number(number) => text(number.as_str(), false),
        Value::String(string) => text(string, false),
        Value::Array(items) => items.iter().map(|v| sum(v, one, text)).sum(),
        Value::Object(object) => object
            .iter()
            .map(|(name, v)| text(name, true) + sum(v, one, text))
            .sum(),
    }
}

/// The least and the most that something takes.
#[derive(Clone, Copy, Default)]
struct Range {
    least: usize,
    most: usize,
}

impl Range {
    fn add(&mut self, other: Self) {
        self.least += other.least;
        self.most += other.most;
    }
}

/// The memory of a copy as `ApplyLimits::max_copied` counts it. An object
/// has an index if it has more than 8 members, and may have one if it had
/// as many before.
fn memory(value: &Value) -> Range {
    fn indexes(value: &Value) -> usize {
        match value {
            Value::Array(items) => items.iter().map(indexes).sum(),
            Value::Object(object) => {
                let names = object.iter().map(|(name, _)| name.len() + 40);
                let own = if object.len() > 8 { names.sum() } else { 0 };
                own + object.iter().map(|(_, v)| indexes(v)).sum::<usize>()
            }
            _ => 0,
        }
    }
    let plain = |text: &str, name| text.len() + if name { 24 } else { 0 };
    let index = |text: &str, name| if name { text.len() + 40 } else { 0 };
    let least = sum(value, 32, &plain);
    Range {
        least: least + indexes(value),
        most: least + sum(value, 0, &index),
    }
}

/// The steps (`ApplyLimits::max_steps`) and the memory of copies that an
/// operation on `document` takes, if it applies; it takes no more than the
/// most if it does not.
fn cost(document: &Value, operation: &Operation) -> (Range, Range) {
    let path = tokens(operation.path().as_str()).unwrap();
    let from = match operation {
        Operation::Move { from, .. } | Operation::Copy { from, .. } => {
            Some(tokens(from.as_str()).unwrap())
        }
        Operation::Test { .. } => Some(path.clone()),
        _ => None,
    };
    let source = from.as_ref().and_then(|from| find(document, from));
    let given = match operation {
        Operation::Add { value, .. }
        | Operation::Replace { value, .. }
        | Operation::Test { value, .. } => Some(value),
        _ => None,
    };
    // The elements that make or close a gap at a place, and the members
    // that are looked at to remove one.
    let moved = |path: &[String], removes: bool| {
        let (last, parent) = path.split_last()?;
        match find(document, parent)? {
            Value::Array(items) => index(last, items.len()).map(|i| items.len() - i),
            Value::Object(object) => removes.then(|| object.len()),
            _ => None,
        }
    };
    let read = |v: &Value| sum(v, 1, &|text, name| text.len() / 32 + usize::from(name));
    let (looked_at, moved) = match (operation, &from) {
        (Operation::Add { value, .. }, _) => (read(value), moved(&path, false)),
        (Operation::Remove { .. }, _) => (0, moved(&path, true)),
        (Operation::Replace { value, .. }, _) => (read(value), None),
        // A gap at the new place is left out.
        (Operation::Move { .. }, Some(from)) if *from == path => (0, None),
        (Operation::Move { .. }, Some(from)) => (0, moved(from, true)),
        (Operation::Copy { .. }, _) => (source.map_or(0, read), moved(&path, false)),
        // The names and texts of both values are read in one.
        (Operation::Test { value, .. }, _) => (sum(value, 1, &|_, _| 0), None),
        (Operation::Move { .. }, None) => unreachable!(),
    };
    let least = 1 + looked_at + moved.unwrap_or(0);
    let most = 1 + given.map_or(0, read) + source.map_or(0, read) + 2 * widest(document);
    let copied = match operation {
        Operation::Copy { .. } => source.map(memory).unwrap_or_default(),
        _ => Range::default(),
    };
    (Range { least, most }, copied)
}

/// The document and the patch, split at the first line feed: a document
/// can be written without one.
fn split(data: &[u8]) -> (&[u8], &[u8]) {
    match data.iter().position(|&b| b == b'\n') {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, &[]),
    }
}

/// The `json_pointer` fuzz target.
pub fn json_pointer(data: &[u8]) {
    // At the last line feed, for a pointer can have some.
    let (pointer, document) = match data.iter().rposition(|&b| b == b'\n') {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, &[][..]),
    };
    let Ok(text) = std::str::from_utf8(pointer) else {
        return;
    };
    // As a fragment, the text names the pointer that it decodes to.
    if let Ok(pointer) = JsonPointer::from_fragment(text) {
        assert_eq!(
            JsonPointer::from_fragment(&pointer.to_fragment()),
            Ok(pointer)
        );
    }
    let parsed = JsonPointer::parse(text).ok();
    let expected = tokens(text).or_else(|| text.is_empty().then(Vec::new));
    assert_eq!(parsed.is_some(), expected.is_some());
    let (Some(pointer), Some(tokens)) = (parsed, expected) else {
        return;
    };
    assert_eq!(pointer.as_str(), text);
    assert!(pointer.tokens().eq(tokens.iter().map(String::as_str)));
    assert_eq!(JsonPointer::from_tokens(&tokens), pointer);
    let fragment = pointer.to_fragment();
    assert!(fragment.is_ascii() && !fragment.contains(['#', ' ', '"']));
    assert_eq!(JsonPointer::from_fragment(&fragment), Ok(pointer.clone()));
    match pointer.split_last() {
        Some((mut parent, last)) => {
            assert_eq!(tokens.last().map(String::as_str), Some(&*last));
            assert!(parent.is_proper_prefix_of(&pointer));
            assert!(!pointer.is_proper_prefix_of(&parent));
            parent.push(&last);
            assert_eq!(parent, pointer);
        }
        None => assert!(tokens.is_empty() && pointer.is_root()),
    }
    if let Ok(mut document) = Value::parse(document) {
        let expected = find(&document, &tokens).cloned();
        assert_eq!(pointer.resolve(&document), expected.as_ref());
        assert_eq!(pointer.resolve_mut(&mut document).cloned(), expected);
    }
}

/// The `json_patch` fuzz target.
pub fn json_patch(data: &[u8]) {
    let (document, patch) = split(data);
    let (Ok(document), Ok(patch)) = (Value::parse(document), Patch::parse(patch)) else {
        return;
    };
    assert_eq!(Patch::from_value(patch.to_value()), Ok(patch.clone()));
    let result = patch.apply_with(&document, LIMITS);
    let stop = match &result {
        Ok(_) => patch.operations().len(),
        Err(error) => error.index(),
    };
    let mut model = document;
    let (mut steps, mut copied) = (Range::default(), Range::default());
    for operation in &patch.operations()[..stop] {
        let (more_steps, more_copied) = cost(&model, operation);
        steps.add(more_steps);
        copied.add(more_copied);
        model = step(&model, operation).expect("the operation applies");
        assert!(depth(&model) <= MAX_DEPTH);
    }
    assert!(steps.least as u64 <= LIMITS.max_steps);
    assert!(copied.least <= LIMITS.max_copied);
    match result {
        Ok(result) => {
            assert_eq!(result, model);
            assert_eq!(Value::parse(result.to_json().as_bytes()), Ok(result));
        }
        Err(error) => {
            let operation = &patch.operations()[stop];
            let (more_steps, more_copied) = cost(&model, operation);
            steps.add(more_steps);
            copied.add(more_copied);
            let failed = step(&model, operation);
            match error.kind() {
                ApplyErrorKind::TooDeep => {
                    assert!(failed.is_none_or(|v| depth(&v) > MAX_DEPTH));
                }
                ApplyErrorKind::TooManySteps => {
                    assert!(steps.most as u64 > LIMITS.max_steps);
                }
                ApplyErrorKind::TooMuchCopied => {
                    assert!(copied.most > LIMITS.max_copied);
                }
                _ => assert!(failed.is_none()),
            }
        }
    }
}

/// `MergePatch` as RFC 7396 §2 writes it.
fn merge_patch(target: Option<&Value>, patch: &Value) -> Value {
    let Value::Object(patch) = patch else {
        return patch.clone();
    };
    let mut members: Vec<(String, Value)> = match target {
        Some(Value::Object(target)) => {
            let members = target.iter();
            members.map(|(n, v)| (n.to_owned(), v.clone())).collect()
        }
        _ => Vec::new(),
    };
    for (name, value) in patch.iter() {
        let at = members.iter().position(|(n, _)| n == name);
        match (at, value) {
            (Some(at), Value::Null) => {
                members.remove(at);
            }
            (None, Value::Null) => {}
            (Some(at), value) => members[at].1 = merge_patch(Some(&members[at].1), value),
            (None, value) => members.push((name.to_owned(), merge_patch(None, value))),
        }
    }
    members.into_iter().collect::<Object>().into()
}

/// Checks that members are found by name, also after some were removed.
fn find_by_name(value: &Value) {
    match value {
        Value::Array(items) => items.iter().for_each(find_by_name),
        Value::Object(object) => {
            for (name, value) in object.iter() {
                assert_eq!(object.get(name), Some(value));
                find_by_name(value);
            }
        }
        _ => {}
    }
}

/// The `json_merge_patch` fuzz target.
pub fn json_merge_patch(data: &[u8]) {
    let (document, patch) = split(data);
    let (Ok(document), Ok(patch)) = (Value::parse(document), Value::parse(patch)) else {
        return;
    };
    let mut result = document.clone();
    json_merge_patch::apply(&mut result, patch.clone());
    assert_eq!(result, merge_patch(Some(&document), &patch));
    assert!(depth(&result) <= depth(&document).max(depth(&patch)));
    find_by_name(&result);
    let mut again = result.clone();
    json_merge_patch::apply(&mut again, patch);
    assert_eq!(again, result);
}
