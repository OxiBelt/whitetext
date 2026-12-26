use alloc::format;

use whitetext_core::cache::CacheOptions;
use whitetext_core::{HeaderName, HeaderValue, Method, RequestHead, ResponseHead, StatusCode};

use super::*;

fn uri(path: &str) -> Uri {
    Uri::from_bytes(format!("https://example.com{path}").as_bytes()).unwrap()
}

fn at(seconds: i64) -> HttpDate {
    HttpDate::from_unix_secs(1_800_000_000 + seconds).unwrap()
}

/// The policy of a response at time 0.
fn policy(control: &'static str) -> CachePolicy {
    let request = RequestHead::from_uri(Method::GET, uri("/"));
    let mut response = ResponseHead::new(StatusCode::OK);
    let value = HeaderValue::from_static(control);
    response.headers.insert(HeaderName::CACHE_CONTROL, value);
    CachePolicy::new(&CacheOptions::private(), &request, &response, at(0), at(0))
}

fn insert(store: &mut Store, path: &str, field: &UseAsDictionary, data: &[u8]) -> bool {
    let dictionary = Dictionary::new(data);
    store.insert(&uri(path), field, dictionary, policy("max-age=60"), at(0))
}

fn select<'a>(store: &'a Store, path: &str, destination: Option<&str>) -> Option<&'a [u8]> {
    let found = store.select(&uri(path), destination, at(1));
    found.map(|(dictionary, _)| dictionary.data())
}

#[test]
fn the_best_dictionary() {
    let mut store = Store::new(1000);
    for (path, field, data) in [
        ("/1", UseAsDictionary::new("/app/*"), &b"short"[..]),
        ("/2", UseAsDictionary::new("/app/*.js").id("two"), b"long"),
        (
            "/3",
            UseAsDictionary::new("/*").destinations(["style"]),
            b"style",
        ),
        ("/4", UseAsDictionary::new("/app/m*js"), b"recent"),
    ] {
        assert!(insert(&mut store, path, &field, data));
    }
    // Without destinations, `match-dest` has no meaning.
    assert_eq!(select(&store, "/x", None), Some(&b"style"[..]));
    assert_eq!(select(&store, "/x", Some("script")), None);
    assert_eq!(
        select(&store, "/app/x", Some("script")),
        Some(&b"short"[..])
    );
    assert_eq!(
        select(&store, "/app/x.js", Some("script")),
        Some(&b"long"[..])
    );
    assert_eq!(select(&store, "/app/main.js", None), Some(&b"recent"[..]));
    assert_eq!(
        select(&store, "/app/x.js", Some("style")),
        Some(&b"style"[..])
    );
    let (_, id) = store.select(&uri("/app/x.js"), None, at(1)).unwrap();
    assert_eq!(id, "two");
    let other = Uri::from_bytes(b"http://example.com/app/x.js").unwrap();
    assert!(store.select(&other, None, at(1)).is_none());

    store.remove_origin(&other);
    assert_eq!(store.len(), 4);
    store.remove_origin(&uri("/"));
    assert!(store.is_empty());
}

#[test]
fn only_fresh_responses() {
    let mut store = Store::new(1000);
    let field = UseAsDictionary::new("/*");
    let mut add = |control, now| {
        let dictionary = Dictionary::new(*b"data");
        store.insert(&uri("/d"), &field, dictionary, policy(control), at(now))
    };
    assert!(!add("no-store", 0));
    assert!(!add("max-age=0", 0));
    assert!(!add("max-age=60", 60));
    assert!(add("max-age=60", 59));
    assert!(store.select(&uri("/a"), None, at(59)).is_some());
    assert!(store.select(&uri("/a"), None, at(60)).is_none());
}

#[test]
fn unusable_fields() {
    let mut store = Store::new(1000);
    assert!(!insert(
        &mut store,
        "/d",
        &UseAsDictionary::new("/(a|b)"),
        b"data"
    ));
    let mut headers = whitetext_core::HeaderMap::new();
    let value = HeaderValue::from_static("match=\"/*\", type=other");
    headers.insert(super::super::USE_AS_DICTIONARY, value);
    let field = UseAsDictionary::from_headers(&headers).unwrap().unwrap();
    assert!(!insert(&mut store, "/d", &field, b"data"));
}

#[test]
fn replacement_and_limits() {
    let mut store = Store::new(10);
    let field = |pattern: &str| UseAsDictionary::new(pattern);
    assert!(insert(&mut store, "/1", &field("/a/*"), b"0123"));
    // The next version, from another URL, and one from the same URL.
    assert!(insert(&mut store, "/2", &field("/a/*"), b"4567"));
    assert_eq!(store.len(), 1);
    assert!(insert(&mut store, "/2", &field("/b/*"), b"89"));
    assert_eq!(store.len(), 1);
    assert_eq!(select(&store, "/a/x", None), None);
    // The oldest gives way.
    assert!(insert(&mut store, "/3", &field("/c/*"), b"01234567"));
    assert!(insert(&mut store, "/4", &field("/d/*"), b"012"));
    assert_eq!(store.len(), 1);
    assert_eq!(store.bytes, 3);
    assert!(!insert(&mut store, "/5", &field("/e/*"), b"0123456789a"));
    assert!(insert(&mut store, "/5", &field("/e/*"), b"0123456789"));
    assert_eq!(store.len(), 1);
    store.clear();
    assert_eq!((store.len(), store.bytes), (0, 0));

    let mut store = Store::new(1000);
    for i in 0..40 {
        assert!(insert(
            &mut store,
            &format!("/{i}"),
            &field(&format!("/{i}/*")),
            b"a"
        ));
    }
    assert_eq!(store.len(), MAX_PER_ORIGIN);
    assert!(select(&store, "/7/", None).is_none());
    assert!(select(&store, "/8/", None).is_some());
}
