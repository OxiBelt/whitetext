//! The cache of key directories.

use whitetext_core::{ResponseHead, StatusCode};

use super::*;

const URL: &str = "https://bot.example/keys";

fn cache() -> DirectoryCache {
    DirectoryCache::new(DirectoryCacheOptions::new())
}

fn directory(seeds: &[u8]) -> KeyDirectory {
    let keys = seeds.iter().map(|seed| jwk(&*key(*seed)));
    KeyDirectory::new(provider(), keys).unwrap()
}

fn keyid(seed: u8) -> alloc::string::String {
    thumbprint(&*key(seed))
}

fn response(status: StatusCode, fields: &[(&str, &str)]) -> ResponseHead {
    let mut head = ResponseHead::new(status);
    for (name, text) in fields {
        let name = HeaderName::from_bytes(name.as_bytes()).unwrap();
        head.headers.append(name, value(text));
    }
    head
}

/// Fetches the directory of `url`, which has the keys of `seeds`.
fn fetch(cache: &mut DirectoryCache, url: &str, seeds: &[u8], fields: &[(&str, &str)], now: i64) {
    let fetch = cache.begin(&agent(url), now).unwrap();
    let body = directory(seeds).to_json();
    let head = response(StatusCode::OK, fields);
    cache
        .finish(&fetch, &head, body.as_bytes(), provider(), now)
        .unwrap();
}

/// Fails to fetch it with `status`, or without a response.
fn fail(
    cache: &mut DirectoryCache,
    url: &str,
    status: Option<StatusCode>,
    fields: &[(&str, &str)],
    now: i64,
) {
    let fetch = cache.begin(&agent(url), now).unwrap();
    match status {
        Some(status) => {
            let head = response(status, fields);
            let result = cache.finish(&fetch, &head, b"", provider(), now);
            assert_eq!(result, Err(DirectoryError::Status(status)));
        }
        None => cache.fail(&fetch, provider(), now),
    }
}

fn look(cache: &mut DirectoryCache, url: &str, seed: u8, now: i64) -> &'static str {
    match cache.lookup(&agent(url), &keyid(seed), now) {
        Lookup::Key(found) => {
            assert_eq!(found.thumbprint(provider()).unwrap(), keyid(seed));
            "key"
        }
        Lookup::Fetch => "fetch",
        Lookup::NoKey => "no key",
        Lookup::Failed => "failed",
    }
}

#[test]
fn keeps_what_is_fresh() {
    let mut cache = cache();
    assert_eq!(look(&mut cache, URL, 1, NOW), "fetch");
    fetch(
        &mut cache,
        URL,
        &[1],
        &[("cache-control", "max-age=600")],
        NOW,
    );
    assert_eq!(look(&mut cache, URL, 1, NOW + 599), "key");
    assert_eq!(look(&mut cache, URL, 1, NOW + 600), "fetch");
    // The key may be new, but not every time that it is named.
    assert_eq!(look(&mut cache, URL, 2, NOW + 59), "no key");
    assert_eq!(look(&mut cache, URL, 2, NOW + 60), "fetch");
    // One that was removed is gone.
    fetch(&mut cache, URL, &[2], &[], NOW + 60);
    assert_eq!(look(&mut cache, URL, 1, NOW + 61), "no key");
    assert_eq!(look(&mut cache, URL, 2, NOW + 60 + 3599), "key");
    assert_eq!(look(&mut cache, URL, 2, NOW + 60 + 3600), "fetch");
    assert!(cache.get(&agent(URL), &keyid(1), NOW + 61).is_none());
    cache.remove(&agent(URL));
    assert!(cache.is_empty());
}

#[test]
fn bounds_the_freshness() {
    for (field, text, fresh) in [
        ("cache-control", "no-store", 60),
        ("cache-control", "max-age=1", 60),
        ("cache-control", "max-age=31536000", 86400),
        ("expires", "0", 60),
        ("cache-control", "max-age=x", 60),
    ] {
        let mut cache = cache();
        fetch(&mut cache, URL, &[1], &[(field, text)], NOW);
        assert_eq!(look(&mut cache, URL, 1, NOW + fresh - 1), "key", "{text}");
        assert_eq!(look(&mut cache, URL, 1, NOW + fresh), "fetch", "{text}");
    }
    let mut cache = cache();
    let aged = [("cache-control", "max-age=600"), ("age", "500")];
    fetch(&mut cache, URL, &[1], &aged, NOW);
    assert_eq!(look(&mut cache, URL, 1, NOW + 100), "fetch");
}

#[test]
fn failures_change_no_keys() {
    let mut cache = cache();
    fetch(
        &mut cache,
        URL,
        &[1],
        &[("cache-control", "max-age=60")],
        NOW,
    );
    let (bot, first) = (agent(URL), keyid(1));
    let mut now = NOW + 60;
    let mut waits = Vec::new();
    for status in [Some(StatusCode::NOT_FOUND), None]
        .into_iter()
        .cycle()
        .take(12)
    {
        assert_eq!(look(&mut cache, URL, 1, now), "fetch");
        fail(&mut cache, URL, status, &[], now);
        assert_eq!(look(&mut cache, URL, 1, now), "key");
        // It may be there by now.
        assert_eq!(look(&mut cache, URL, 2, now), "failed");
        let wait = (0..).find(|wait| cache.lookup(&bot, &first, now + wait) == Lookup::Fetch);
        waits.push(wait.unwrap());
        now += wait.unwrap();
        assert!(cache.get(&agent(URL), &keyid(1), now).is_some());
    }
    // Longer each time, up to a bound, and not always the same.
    assert!((2..=5).contains(&waits[0]), "{waits:?}");
    assert!((5..=10).contains(&waits[1]), "{waits:?}");
    assert!(waits[7..].iter().all(|wait| (150..=300).contains(wait)));
    fetch(&mut cache, URL, &[1], &[], now);
    fail(&mut cache, URL, None, &[], now + 3600);
    assert_eq!(look(&mut cache, URL, 1, now + 3606), "fetch");
}

#[test]
fn failures_are_remembered() {
    let mut cache = cache();
    fail(&mut cache, URL, None, &[], NOW);
    assert_eq!(look(&mut cache, URL, 1, NOW + 1), "failed");
    // Another query is another request.
    let other = "https://bot.example/keys?v=2";
    assert_eq!(look(&mut cache, other, 1, NOW + 1), "fetch");
    let later = "Fri, 15 Jan 2027 08:10:00 GMT"; // NOW + 600
    for wait in ["600", later] {
        let mut cache = self::cache();
        let unavailable = Some(StatusCode::SERVICE_UNAVAILABLE);
        fail(&mut cache, URL, unavailable, &[("retry-after", wait)], NOW);
        assert_eq!(look(&mut cache, URL, 1, NOW + 599), "failed", "{wait}");
        assert_eq!(look(&mut cache, URL, 1, NOW + 600), "fetch", "{wait}");
    }
}

#[test]
fn malformed_directories_are_failures() {
    let mut cache = cache();
    fetch(&mut cache, URL, &[1], &[], NOW);
    let fetch = cache.begin(&agent(URL), NOW).unwrap();
    let head = response(StatusCode::OK, &[]);
    assert!(
        cache
            .finish(&fetch, &head, b"<html>", provider(), NOW)
            .is_err()
    );
    assert_eq!(look(&mut cache, URL, 1, NOW), "key");
}

#[test]
fn revalidates() {
    let mut cache = cache();
    let etag = ("etag", "\"1\"");
    fetch(
        &mut cache,
        URL,
        &[1],
        &[etag, ("cache-control", "max-age=60")],
        NOW,
    );
    let now = NOW + 60;
    let fetch = cache.begin(&agent(URL), now).unwrap();
    let condition = fetch.request().headers.get(HeaderName::IF_NONE_MATCH);
    assert_eq!(condition.unwrap(), "\"1\"");
    let head = response(
        StatusCode::NOT_MODIFIED,
        &[etag, ("cache-control", "max-age=90")],
    );
    cache.finish(&fetch, &head, b"", provider(), now).unwrap();
    assert_eq!(look(&mut cache, URL, 1, now + 89), "key");
    assert_eq!(look(&mut cache, URL, 1, now + 90), "fetch");
    // Of another state than the one that is there.
    let head = response(StatusCode::NOT_MODIFIED, &[("etag", "\"2\"")]);
    let failed = cache.finish(&fetch, &head, b"", provider(), now + 90);
    assert_eq!(
        failed,
        Err(DirectoryError::Status(StatusCode::NOT_MODIFIED))
    );
    // Without having been asked.
    let mut cache = self::cache();
    let fetch = cache.begin(&agent(URL), NOW).unwrap();
    let head = response(StatusCode::NOT_MODIFIED, &[]);
    assert!(cache.finish(&fetch, &head, b"", provider(), NOW).is_err());
}

#[test]
fn the_newest_directory_of_an_agent_counts() {
    let mut cache = cache();
    let other = "https://bot.example/keys?v=2";
    fetch(&mut cache, URL, &[1, 3], &[], NOW);
    fetch(&mut cache, other, &[2, 3], &[], NOW + 1);
    // What both have stays, and the rest may be there again.
    assert!(cache.get(&agent(URL), &keyid(1), NOW + 1).is_none());
    assert!(cache.get(&agent(URL), &keyid(3), NOW + 1).is_some());
    assert_eq!(look(&mut cache, URL, 1, NOW + 1), "fetch");
    assert_eq!(look(&mut cache, other, 2, NOW + 1), "key");
    // One that was sent for before.
    cache.insert(&agent(URL), directory(&[1]), NOW, i64::MAX);
    assert_eq!(look(&mut cache, URL, 1, NOW + 1), "fetch");
    cache.insert(&agent(URL), directory(&[1]), NOW + 2, i64::MAX);
    assert_eq!(look(&mut cache, URL, 1, i64::MAX - 1), "key");
}

#[test]
fn takes_redistributed_directories() {
    let mut cache = cache();
    let url = alloc::format!("https://bot.example{WELL_KNOWN_PATH}");
    let agent = agent(&url);
    let signed = |seeds: &[u8], created: i64| {
        let body = directory(seeds).to_json();
        let keys: Vec<_> = seeds.iter().map(|seed| key(*seed)).collect();
        let proof = sign_directory(
            agent.domain().unwrap(),
            body.as_bytes(),
            keys.iter().map(|key| &**key),
            created,
            created + 1000,
            provider(),
        )
        .unwrap();
        let mut head = response(StatusCode::OK, &[("content-type", DIRECTORY_MEDIA_TYPE)]);
        let name = HeaderName::from_static("content-digest");
        head.headers.insert(name, proof.content_digest);
        head.headers.insert(SIGNATURE_INPUT, proof.signature_input);
        head.headers.insert(SIGNATURE, proof.signature);
        let options = DirectoryOptions::new();
        let body = body.as_bytes();
        KeyDirectory::from_redistributed(&head, body, &agent, provider(), &options, NOW).unwrap()
    };
    // Without a proof.
    assert!(!cache.insert_redistributed(&agent, &directory(&[1]), NOW));
    // For another host.
    let passed = signed(&[1], NOW - 100);
    let other =
        AgentUrl::parse("https://bad.example/.well-known/http-message-signatures-directory");
    assert!(!cache.insert_redistributed(&other.unwrap(), &passed, NOW));
    assert!(cache.insert_redistributed(&agent, &passed, NOW));
    assert_eq!(look(&mut cache, &url, 1, NOW + 899), "key");
    assert_eq!(look(&mut cache, &url, 1, NOW + 901), "fetch");
    assert!(cache.get(&agent, &keyid(1), NOW + 901).is_none());
    // Older and newer than a fetch.
    fetch(
        &mut cache,
        &url,
        &[2],
        &[("content-type", DIRECTORY_MEDIA_TYPE)],
        NOW - 50,
    );
    assert!(!cache.insert_redistributed(&agent, &signed(&[1], NOW - 100), NOW));
    assert_eq!(look(&mut cache, &url, 2, NOW), "key");
    assert!(cache.insert_redistributed(&agent, &signed(&[1], NOW), NOW));
    assert!(cache.get(&agent, &keyid(2), NOW).is_none());
    // Fetched again before the signature expires, and good until then.
    let options = DirectoryCacheOptions::new().with_freshness(60, 300);
    let mut cache = DirectoryCache::new(options);
    assert!(cache.insert_redistributed(&agent, &signed(&[1], NOW), NOW));
    assert_eq!(look(&mut cache, &url, 1, NOW + 299), "key");
    assert_eq!(look(&mut cache, &url, 1, NOW + 300), "fetch");
    assert!(cache.get(&agent, &keyid(1), NOW + 1000).is_some());
    assert!(cache.get(&agent, &keyid(1), NOW + 1001).is_none());
}

#[test]
fn is_bounded() {
    let options = DirectoryCacheOptions::new()
        .with_capacity(3, 4)
        .with_fetches_per_host(2);
    let mut cache = DirectoryCache::new(options);
    let url = |n: usize| alloc::format!("https://{n}.example/");
    fetch(&mut cache, &url(0), &[1], &[], NOW);
    fetch(&mut cache, &url(1), &[1], &[], NOW);
    fail(&mut cache, &url(2), None, &[], NOW);
    // The one without keys goes first, then the one that was not used.
    fetch(&mut cache, &url(3), &[1], &[], NOW + 60);
    assert_eq!(cache.len(), 3);
    assert_eq!(look(&mut cache, &url(2), 1, NOW), "fetch");
    assert_eq!(look(&mut cache, &url(0), 1, NOW), "key");
    fetch(&mut cache, &url(4), &[1], &[], NOW + 60);
    assert_eq!(look(&mut cache, &url(1), 1, NOW), "fetch");
    assert_eq!(look(&mut cache, &url(0), 1, NOW), "key");
    // Too many keys, but the last one stays.
    fetch(&mut cache, &url(5), &[1, 2, 3, 4, 5], &[], NOW + 120);
    assert_eq!(cache.len(), 1);
    assert_eq!(look(&mut cache, &url(5), 5, NOW + 120), "key");

    // Two fetches from a host in a minute, whatever the URLs are.
    let at = |n: usize| agent(&alloc::format!("https://host.example:{n}/{n}"));
    assert!(cache.begin(&at(1), NOW + 200).is_some());
    assert!(cache.begin(&at(2), NOW + 201).is_some());
    assert!(cache.begin(&at(3), NOW + 259).is_none());
    assert!(cache.begin(&at(3), NOW + 260).is_some());
    // The hosts that are counted have a bound too.
    assert!(cache.begin(&agent(&url(6)), NOW + 260).is_some());
    assert!(cache.begin(&agent(&url(7)), NOW + 260).is_some());
    // Others can still be fetched, but not the host that was busy.
    assert!(cache.begin(&at(4), NOW + 260).is_some());
    for n in 8..20 {
        assert!(cache.begin(&agent(&url(n)), NOW + 260).is_some());
        assert!(cache.begin(&at(5), NOW + 261).is_none());
    }
}

/// A directory with many keys costs no memory of what cannot be fetched.
#[test]
fn keys_make_room_for_keys() {
    let options = DirectoryCacheOptions::new().with_capacity(8, 4);
    let mut cache = DirectoryCache::new(options);
    fail(&mut cache, "https://bad.example/", None, &[], NOW);
    fetch(&mut cache, URL, &[1, 2, 3], &[], NOW);
    let other = "https://other.example/";
    fetch(&mut cache, other, &[1, 2, 3], &[], NOW);
    assert_eq!(look(&mut cache, "https://bad.example/", 1, NOW), "failed");
    assert_eq!(look(&mut cache, URL, 1, NOW), "fetch");
    assert_eq!(look(&mut cache, other, 1, NOW), "key");
}
