//! `compression_dictionary`: the fields, URL Patterns and dictionary store of
//! Compression Dictionary Transport (RFC 9842).
//!
//! The input is a mode, then `Use-As-Dictionary` lines; the fields of an
//! offer; a pattern, a base path and a request path; a pattern made of
//! literals and `*` with a path; or a program of a store.

use whitetext_compression::dictionary::{
    AVAILABLE_DICTIONARY, DICTIONARY_ID, Dictionary, DictionaryCoding, DictionaryHash, MAX_ID_LEN,
    MIN_DICTIONARY_LEN, MatchPattern, Offer, Store, USE_AS_DICTIONARY, UseAsDictionary,
    encoded_with, offer,
};
use whitetext_core::cache::{CacheOptions, CachePolicy};
use whitetext_core::date::HttpDate;
use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, RequestHead, ResponseHead, StatusCode, Uri,
};

use crate::input::Input;

/// The `compression_dictionary` fuzz target.
pub fn compression_dictionary(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 5 {
        0 => use_as_dictionary(&mut input),
        1 => offers(&mut input),
        2 => pattern(&mut input),
        3 => wildcards(&mut input),
        _ => store(&mut input),
    }
}

fn append(headers: &mut HeaderMap, name: HeaderName, value: &[u8]) {
    if let Ok(value) = HeaderValue::from_bytes(value) {
        headers.append(name, value);
    }
}

fn uri(origin: &str, path: &str) -> Option<Uri> {
    Uri::from_bytes(format!("{origin}/{path}").as_bytes()).ok()
}

/// A field that parses writes one that parses equal.
fn use_as_dictionary(input: &mut Input<'_>) {
    let mut headers = HeaderMap::new();
    append(&mut headers, USE_AS_DICTIONARY, input.field());
    append(&mut headers, USE_AS_DICTIONARY, input.rest());
    let Some(Ok(field)) = UseAsDictionary::from_headers(&headers) else {
        return;
    };
    assert!(field.dictionary_id().len() <= MAX_ID_LEN);
    let written = field.to_header_value();
    assert_eq!(written.is_ok(), field.is_raw());
    if let Ok(value) = written {
        headers.insert(USE_AS_DICTIONARY, value);
        assert_eq!(UseAsDictionary::from_headers(&headers), Some(Ok(field)));
    }
}

/// An offer that a request makes is the one that a server reads.
fn offers(input: &mut Input<'_>) {
    let hash = DictionaryHash::from_bytes(input.array());
    let mut headers = HeaderMap::new();
    append(
        &mut headers,
        HeaderName::ACCEPT_ENCODING,
        input.short_field(),
    );
    append(&mut headers, AVAILABLE_DICTIONARY, input.short_field());
    append(&mut headers, DICTIONARY_ID, input.short_field());
    if let Some(offer) = Offer::from_headers(&headers) {
        assert!(matches!(offer.codings.len(), 1 | 2));
    }

    headers.remove(HeaderName::ACCEPT_ENCODING);
    let gzip = HeaderValue::from_static("gzip");
    headers.insert(HeaderName::ACCEPT_ENCODING, gzip);
    let id: String = input
        .rest()
        .iter()
        .map(|&b| char::from(b' ' + b % 95))
        .collect();
    let id = &id[..id.len().min(MAX_ID_LEN)];
    offer(&mut headers, hash, id);
    let read = Offer::from_headers(&headers).unwrap();
    assert_eq!((read.hash, read.id.as_str()), (hash, id));
    assert_eq!(read.codings, DictionaryCoding::ALL);
    for coding in read.codings {
        let mut response = HeaderMap::new();
        encoded_with(&mut response, coding);
        let value = response.get(HeaderName::CONTENT_ENCODING).unwrap();
        assert_eq!(*value, coding.name());
    }
}

/// No pattern matches another origin, and one that is valid for a URL is
/// valid for every one of the same directory with the same result.
fn pattern(input: &mut Input<'_>) {
    let source = String::from_utf8_lossy(input.field()).into_owned();
    let origins = ["https://example.com", "http://a.example:8080"];
    let origin = *input.pick(&origins);
    let base = String::from_utf8_lossy(input.short_field()).into_owned();
    let path = String::from_utf8_lossy(input.rest()).into_owned();
    let (Some(base), Some(request)) = (uri(origin, &base), uri(origin, &path)) else {
        return;
    };
    let Ok(pattern) = MatchPattern::new(&source, &base) else {
        return;
    };
    assert_eq!(pattern.as_str(), source);
    let other = uri("https://other.example", &path).unwrap();
    assert!(!pattern.matches(&other));
    let sibling = Uri::from_bytes(base.to_string().split('?').next().unwrap().as_bytes()).unwrap();
    let sibling = MatchPattern::new(&source, &sibling).unwrap();
    if source.starts_with('/') {
        assert_eq!(pattern.matches(&request), sibling.matches(&request));
    }
}

/// A pattern of literals and `*` matches what a simple matcher says.
fn wildcards(input: &mut Input<'_>) {
    let text = |bytes: &[u8], alphabet: &[u8]| -> String {
        let pick = |&b: &u8| char::from(alphabet[usize::from(b) % alphabet.len()]);
        bytes.iter().map(pick).collect()
    };
    let bytes = input.short_field();
    let source = format!("/{}", text(&bytes[..bytes.len().min(48)], b"ab/*-c."));
    let path = text(input.short_field(), b"ab/-c.");
    let origin = "https://example.com";
    // `//` starts a pathname pattern as it does any other.
    let request = uri(origin, &path).unwrap();
    // Dots would be segments of their own in the URL Standard, and in `**`
    // the second is a modifier.
    if source.split('/').any(|s| s == "." || s == "..") || source.contains("**") {
        return;
    }
    match MatchPattern::new(&source, &uri(origin, "").unwrap()) {
        Ok(pattern) => {
            let expected = glob(
                source.as_bytes(),
                request.path_and_query().path().as_bytes(),
            );
            assert_eq!(pattern.matches(&request), expected, "{source} {path}");
        }
        Err(_) => assert!(source.matches('*').count() > 32),
    }
}

/// Whether `text` matches `pattern`, where `*` is any text.
fn glob(pattern: &[u8], text: &[u8]) -> bool {
    let mut reached = vec![false; text.len() + 1];
    reached[0] = true;
    for &symbol in pattern {
        let mut next = vec![false; text.len() + 1];
        for at in 0..=text.len() {
            next[at] = match symbol {
                b'*' => reached[at] || (at > 0 && next[at - 1]),
                _ => at > 0 && reached[at - 1] && text[at - 1] == symbol,
            };
        }
        reached = next;
    }
    reached[text.len()]
}

/// A dictionary that the model of the store has.
struct Kept {
    origin: usize,
    url: usize,
    source: &'static str,
    destinations: &'static [&'static str],
    data: Vec<u8>,
    size: usize,
    expires: i64,
}

/// A store returns the same dictionaries as a list of them that is searched
/// from the start.
fn store(input: &mut Input<'_>) {
    const ORIGINS: &[&str] = &["https://example.com", "https://example.net:444"];
    const PATTERNS: &[&str] = &["/*", "/a/*", "/a/b*", "/a/*c", "*", "/a/b/*?*"];
    const PATHS: &[&str] = &["a/b/c", "a/x", "x", "a/b/c?q", ""];
    const DESTINATIONS: &[&[&str]] = &[&[], &["script"], &["style", "script"]];
    const MAX: usize = 3000;
    let start = 1_800_000_000;
    let date = |time: i64| HttpDate::from_unix_secs(start + time).unwrap();
    let mut store = Store::new(MAX);
    let mut model: Vec<Kept> = Vec::new();
    let mut now = 0;
    for _ in 0..64 {
        if input.is_empty() {
            break;
        }
        let operation = input.byte();
        let origin = input.choose(ORIGINS.len());
        match operation % 8 {
            0..=3 => {
                let url = input.choose(8);
                let source = *input.pick(PATTERNS);
                let destinations = *input.pick(DESTINATIONS);
                let lifetime = i64::from(input.byte());
                let data = input.short_field().to_vec();
                let at = uri(ORIGINS[origin], &format!("d/{url}")).unwrap();
                let request = RequestHead::from_uri(Method::GET, at.clone());
                let mut response = ResponseHead::new(StatusCode::OK);
                let control = HeaderValue::from_vec(format!("max-age={lifetime}").into());
                response
                    .headers
                    .insert(HeaderName::CACHE_CONTROL, control.unwrap());
                let options = CacheOptions::private();
                let policy = CachePolicy::new(&options, &request, &response, date(now), date(now));
                let field = UseAsDictionary::new(source).destinations(destinations.iter().copied());
                let Ok(dictionary) = Dictionary::new(&data) else {
                    assert!(data.len() < MIN_DICTIONARY_LEN);
                    continue;
                };
                let kept = store.insert(&at, &field, dictionary.clone(), &policy, date(now));
                assert_eq!(kept, lifetime > 0);
                if !kept {
                    continue;
                }
                let mut alone = Store::new(usize::MAX);
                assert!(alone.insert(&at, &field, dictionary, &policy, date(now)));
                let size = alone.size();
                model.retain(|entry| {
                    let same = entry.source == source
                        && entry.destinations == destinations
                        && source.starts_with('/');
                    entry.expires > now && !(entry.origin == origin && (entry.url == url || same))
                });
                model.push(Kept {
                    origin,
                    url,
                    source,
                    destinations,
                    data,
                    size,
                    expires: now + lifetime,
                });
                while model.iter().map(|entry| entry.size).sum::<usize>() > MAX {
                    model.remove(0);
                }
                assert_eq!(store.len(), model.len());
                assert!(store.size() <= MAX);
            }
            4 => now += i64::from(input.byte()),
            5 if operation & 0x80 != 0 => {
                store.remove_origin(&uri(ORIGINS[origin], "").unwrap());
                model.retain(|entry| entry.origin != origin);
                assert_eq!(store.len(), model.len());
            }
            _ => {
                let request = uri(ORIGINS[origin], input.pick(PATHS)).unwrap();
                let destination = [None, Some("script"), Some("image")][input.choose(3)];
                let found = store.select(&request, destination, date(now));
                let mut best: Option<(&Kept, (bool, usize))> = None;
                for entry in &model {
                    let named = destination.is_some_and(|d| entry.destinations.contains(&d));
                    let usable = destination.is_none() || entry.destinations.is_empty() || named;
                    let base = uri(ORIGINS[entry.origin], &format!("d/{}", entry.url)).unwrap();
                    let matches = MatchPattern::new(entry.source, &base).unwrap();
                    let rank = (named, entry.source.len());
                    if usable
                        && entry.origin == origin
                        && entry.expires > now
                        && matches.matches(&request)
                        && best.is_none_or(|(_, other)| rank >= other)
                    {
                        best = Some((entry, rank));
                    }
                }
                let found = found.map(|(dictionary, _)| dictionary.data());
                assert_eq!(found, best.map(|(entry, _)| &entry.data[..]));
            }
        }
    }
}
