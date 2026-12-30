//! `hint_store`: the Client Hints of a user agent (RFC 8942 §3.1,
//! `whitetext_core::client_hints::HintStore`).
//!
//! The input is a program for a small store: each step sets or unsets a
//! hint, processes a response's `Accept-CH` from an origin, sends a request,
//! or forgets opt-ins, for origins and hints picked from small sets. After
//! every step the store must agree with a separate model, the origins that
//! it evicts included.

use whitetext_core::client_hints::{HintStore, MAX_HINT_NAME, MAX_HINTS};
use whitetext_core::origin::Origin;
use whitetext_core::uri::Reference;
use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Method, RequestHead, Uri};

use crate::input::Input;

/// A URI and the origin that its opt-ins are for; none if it cannot opt in.
const URIS: [(&str, Option<&str>); 13] = [
    ("https://site.example/", Some("https://site.example")),
    ("https://SITE.example:443/a?b", Some("https://site.example")),
    ("https://s%69te.example/", Some("https://site.example")),
    (
        "https://site.example:8443/",
        Some("https://site.example:8443"),
    ),
    (
        "https://www.site.example/",
        Some("https://www.site.example"),
    ),
    ("https://site.example./", Some("https://site.example.")),
    ("https://192.0.2.1/", Some("https://192.0.2.1")),
    ("https://[2001:db8::1]/", Some("https://[2001:db8::1]")),
    ("https://[2001:DB8:0::1]/", Some("https://[2001:db8::1]")),
    ("http://site.example/", None),
    ("http://site.example:443/", None),
    ("http://localhost/", None),
    ("wss://site.example/", None),
];

/// Members of `Accept-CH` and the hints that they name; none if they name
/// none that the store keeps.
const HINTS: [(&str, Option<&str>); 8] = [
    ("Sec-CH-UA-Model", Some("sec-ch-ua-model")),
    ("sec-ch-ua-model;p=1", Some("sec-ch-ua-model")),
    ("Sec-CH-UA-Platform", Some("sec-ch-ua-platform")),
    ("DPR", Some("dpr")),
    ("accept", Some("accept")),
    ("*h", Some("*h")),
    // A Token, but no field name.
    ("a/b", None),
    // One octet too long.
    (
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        None,
    ),
];

const MAX_ORIGINS: usize = 4;

/// What the store should hold.
#[derive(Default)]
struct Model {
    /// The origins with their hints, the one used last at the end.
    origins: Vec<(String, Vec<String>)>,
    values: Vec<(&'static str, u8)>,
}

impl Model {
    /// Takes the opt-in of `origin` out.
    fn take(&mut self, origin: &str) -> Option<Vec<String>> {
        let at = self.origins.iter().position(|(o, _)| o == origin)?;
        Some(self.origins.remove(at).1)
    }

    fn opt_in(&mut self, origin: &str, hints: Vec<String>) {
        self.take(origin);
        if hints.is_empty() {
            return;
        }
        if self.origins.len() == MAX_ORIGINS {
            self.origins.remove(0);
        }
        self.origins.push((origin.into(), hints));
    }

    fn check(&self, store: &HintStore) {
        let mut expected: Vec<_> = self.origins.iter().collect();
        expected.sort();
        assert_eq!(store.len(), expected.len());
        assert_eq!(store.is_empty(), expected.is_empty());
        for ((origin, names), (model_origin, model_names)) in store.iter().zip(expected) {
            assert_eq!(origin, model_origin);
            let names: Vec<_> = names.iter().map(HeaderName::as_str).collect();
            assert_eq!(names, *model_names);
        }
    }
}

fn origin_of(uri: &str) -> Origin {
    Origin::of(&Reference::parse(uri.as_bytes()).unwrap())
}

/// The field lines of a response and the hints that the store should keep.
fn field(input: &mut Input<'_>, op: u8) -> (HeaderMap, Vec<String>) {
    let mut names: Vec<String> = Vec::new();
    let mut members: Vec<String> = Vec::new();
    // Enough hints to reach the limit, but for a few.
    if op & 0x80 != 0 {
        names.extend((0..MAX_HINTS - 2).map(|i| format!("h{i}")));
        members.clone_from(&names);
    }
    for _ in 0..input.byte() % 8 {
        let (member, name) = *input.pick(&HINTS);
        members.push(member.into());
        if let Some(name) = name.filter(|name| !names.iter().any(|n| n == name)) {
            names.push(name.into());
        }
    }
    names.truncate(MAX_HINTS);
    let mut headers = HeaderMap::new();
    let (first, second) = members.split_at(members.len() / 2);
    let lines = if op & 0x40 != 0 && !first.is_empty() {
        vec![first.join(","), second.join(" , ")]
    } else {
        vec![members.join(", ")]
    };
    for line in lines {
        let value = HeaderValue::from_vec(line.into_bytes()).unwrap();
        headers.append(HeaderName::ACCEPT_CH, value);
    }
    (headers, names)
}

/// Sends a request for `uri`, which may have a field of its own.
fn send(
    store: &mut HintStore,
    model: &mut Model,
    uri: &str,
    origin: Option<&str>,
    own: Option<&str>,
) {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    let mut expected = Vec::new();
    if let Some(own) = own {
        let name = HeaderName::from_bytes(own.as_bytes()).unwrap();
        head.headers.append(name, HeaderValue::from_static("own"));
        expected.push((own.to_owned(), b"own".to_vec()));
    }
    let hints = origin.and_then(|origin| Some((origin, model.take(origin)?)));
    if let Some((origin, hints)) = hints {
        for hint in &hints {
            let value = model.values.iter().find(|(name, _)| name == hint);
            if let Some((_, value)) = value.filter(|_| own != Some(hint)) {
                expected.push((hint.clone(), vec![*value]));
            }
        }
        model.origins.push((origin.into(), hints));
    }
    let before = head.headers.iter().count();
    let added = store.add_hints(&mut head);
    let sent: Vec<_> = head
        .headers
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect();
    assert_eq!(sent.len(), before + added);
    assert_eq!(sent, expected);
}

/// The `hint_store` fuzz target.
pub fn hint_store(data: &[u8]) {
    let mut input = Input::new(data);
    let mut store = HintStore::new().with_max_origins(MAX_ORIGINS);
    let mut model = Model::default();
    for _ in 0..64 {
        if input.is_empty() {
            break;
        }
        let op = input.byte();
        let (uri, origin) = *input.pick(&URIS);
        match op % 8 {
            0 | 1 => {
                let (headers, names) = field(&mut input, op);
                let accepted = store.store_response(&origin_of(uri), &headers);
                assert_eq!(accepted.is_some(), origin.is_some());
                if let Some(origin) = origin {
                    model.opt_in(origin, names);
                }
            }
            2 | 3 => {
                let own = HINTS[usize::from(op >> 4) % HINTS.len()].1;
                send(&mut store, &mut model, uri, origin, own);
            }
            4 => {
                let (member, name) = *input.pick(&HINTS);
                let value = b'a' + input.byte() % 26;
                let result = HeaderName::from_bytes(member.as_bytes())
                    .map(|name| store.set(name, HeaderValue::from_vec(vec![value]).unwrap()));
                assert_eq!(
                    matches!(result, Ok(Ok(()))),
                    name == Some(member.to_lowercase().as_str())
                );
                if let (Ok(Ok(())), Some(name)) = (result, name) {
                    model.values.retain(|(n, _)| *n != name);
                    model.values.push((name, value));
                }
            }
            5 => {
                if let Some(name) = input.pick(&HINTS).1 {
                    let value = store.unset(&HeaderName::from_bytes(name.as_bytes()).unwrap());
                    let at = model.values.iter().position(|(n, _)| *n == name);
                    let expected = at.map(|at| vec![model.values.remove(at).1]);
                    assert_eq!(value.map(|v| v.as_bytes().to_vec()), expected);
                }
            }
            6 => {
                let known = origin.is_some_and(|origin| model.take(origin).is_some());
                assert_eq!(store.remove(&origin_of(uri)), known);
                if op & 0x80 != 0 {
                    store.clear();
                    model.origins.clear();
                }
            }
            _ => raw(&mut store, &mut model, uri, origin, input.short_field()),
        }
        model.check(&store);
    }
}

/// Any field value: an invalid one changes nothing, and what the store
/// keeps of a valid one is within its limits and what the field names.
fn raw(store: &mut HintStore, model: &mut Model, uri: &str, origin: Option<&str>, value: &[u8]) {
    let Ok(value) = HeaderValue::from_bytes(value) else {
        return;
    };
    let mut headers = HeaderMap::new();
    headers.insert(HeaderName::ACCEPT_CH, value);
    let from = origin_of(uri);
    let Some(accepted) = store.store_response(&from, &headers) else {
        return;
    };
    let origin = origin.expect("only an https origin opts in");
    let kept = store.accepted(&from);
    assert!(kept.len() <= MAX_HINTS);
    assert!(kept.iter().all(|name| name.as_str().len() <= MAX_HINT_NAME));
    let short = accepted.hints().iter();
    let short = short.filter(|name| name.as_str().len() <= MAX_HINT_NAME);
    assert!(kept.iter().eq(short.take(MAX_HINTS)));
    let kept = kept.iter().map(|name| name.as_str().to_owned()).collect();
    model.opt_in(origin, kept);
}
