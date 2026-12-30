#![allow(clippy::unwrap_used)]

use super::*;

/// A wrapper with these limits.
fn wrapper(max_bytes: usize, max_per_uri: usize) -> DeltaEncode<()> {
    DeltaEncode::new(())
        .max_stored(max_bytes)
        .max_versions(max_per_uri)
}

fn instance(content: &[u8]) -> Instance {
    Instance {
        codings: Vec::new(),
        content: Arc::new(content.to_vec()),
    }
}

fn keep(wrapper: &DeltaEncode<()>, uri: &str, tag: &str, content: &[u8]) {
    wrapper.keep(uri.as_bytes(), tag.as_bytes(), &instance(content));
    let versions = wrapper.versions();
    let sizes = versions.by_uri.values().flatten().map(|v| v.size);
    assert_eq!(versions.bytes, sizes.sum());
    assert!(versions.bytes <= versions.max_bytes);
    let count: usize = versions.by_uri.values().map(Vec::len).sum();
    assert_eq!(versions.uses.len(), count);
}

fn tags(tags: &[&str]) -> Vec<Vec<u8>> {
    tags.iter().map(|tag| tag.as_bytes().to_vec()).collect()
}

/// The content that is kept for one of `names`.
fn found(wrapper: &DeltaEncode<()>, uri: &str, names: &[&str]) -> Option<Vec<u8>> {
    let base = wrapper.versions().find(uri.as_bytes(), &tags(names), b"");
    base.map(|(_, content)| content.to_vec())
}

#[test]
fn the_version_used_last_is_the_base() {
    let kept = DeltaEncode::new(());
    keep(&kept, "/", "1", b"one");
    keep(&kept, "/", "2", b"two");
    assert_eq!(found(&kept, "/", &["1", "2", "3"]).unwrap(), b"two");
    assert_eq!(found(&kept, "/", &["1"]).unwrap(), b"one");
    assert_eq!(found(&kept, "/", &["1", "2"]).unwrap(), b"one");
    assert_eq!(found(&kept, "/", &["3"]), None);
    assert_eq!(found(&kept, "/other", &["1"]), None);
}

#[test]
fn a_resource_keeps_its_last_versions() {
    let kept = wrapper(DEFAULT_MAX_STORED, 2);
    for tag in ["1", "2", "1", "3"] {
        keep(&kept, "/", tag, tag.as_bytes());
    }
    assert_eq!(found(&kept, "/", &["2"]), None);
    assert!(found(&kept, "/", &["1"]).is_some());
    assert!(found(&kept, "/", &["3"]).is_some());

    let none = wrapper(DEFAULT_MAX_STORED, 0);
    keep(&none, "/", "1", b"one");
    assert!(none.versions().by_uri.is_empty());
}

#[test]
fn the_total_size_is_limited() {
    let kept = wrapper(3 * (1000 + KEPT_OVERHEAD + 3), DEFAULT_MAX_VERSIONS);
    for uri in ["/a", "/b", "/c"] {
        keep(&kept, uri, "1", &[0; 1000]);
    }
    assert!(found(&kept, "/a", &["1"]).is_some());
    keep(&kept, "/d", "1", &[0; 1000]);
    // The least recently used one is gone, with its URI.
    assert_eq!(found(&kept, "/b", &["1"]), None);
    assert!(!kept.versions().by_uri.contains_key(&b"/b"[..]));
    for uri in ["/a", "/c", "/d"] {
        assert!(found(&kept, uri, &["1"]).is_some(), "{uri}");
    }
    // One that is too long by itself drops no other.
    keep(&kept, "/e", "1", &[0; 5000]);
    assert_eq!(kept.versions().uses.len(), 3);
    keep(&kept, "/f", "1", &[0; 4000]);
    assert_eq!(kept.versions().uses.len(), 1);
}

#[test]
fn unused_capacity_is_not_kept() {
    let kept = DeltaEncode::new(());
    let mut content = Vec::with_capacity(8192);
    content.extend_from_slice(b"short");
    let long = Instance {
        codings: Vec::new(),
        content: Arc::new(content),
    };
    kept.keep(b"/", b"1", &long);
    assert!(kept.versions().bytes < KEPT_OVERHEAD + 32);
    let (_, content) = kept.versions().find(b"/", &tags(&["1"]), b"").unwrap();
    assert!(content.capacity() < 16 && *content == b"short");
}

#[test]
fn lower_limits_apply_at_once() {
    let mut kept = DeltaEncode::new(());
    for uri in ["/a", "/b"] {
        for tag in ["1", "2", "3"] {
            keep(&kept, uri, tag, &[0; 100]);
        }
    }
    kept = kept.max_versions(1);
    assert_eq!(kept.versions().uses.len(), 2);
    assert!(found(&kept, "/a", &["3"]).is_some());
    kept = kept.max_stored(1000);
    assert_eq!(kept.versions().uses.len(), 1);
    kept = kept.max_stored(0);
    assert!(kept.versions().by_uri.is_empty() && kept.versions().bytes == 0);
}

#[test]
fn a_tag_of_two_contents_is_no_base() {
    let kept = DeltaEncode::new(());
    keep(&kept, "/", "1", b"one");
    keep(&kept, "/", "1", b"one");
    assert!(found(&kept, "/", &["1"]).is_some());
    keep(&kept, "/", "1", b"another");
    assert_eq!(found(&kept, "/", &["1"]), None);
    // Not even if the first content comes back.
    keep(&kept, "/", "1", b"one");
    assert_eq!(found(&kept, "/", &["1"]), None);

    let coded = Instance {
        codings: b"br,".to_vec(),
        content: Arc::new(b"one".to_vec()),
    };
    kept.keep(b"/coded", b"1", &coded);
    assert_eq!(found(&kept, "/coded", &["1"]), None);
    let base = kept.versions().find(b"/coded", &tags(&["1"]), b"br,");
    assert_eq!(*base.unwrap().1, b"one");
}

/// Long content is compared on other threads, but only if one is free.
#[tokio::test]
async fn busy_workers_mean_no_delta() {
    use whitetext_core::RequestHead;
    use whitetext_core::uri::PathAndQuery;

    let service = |request: Request<Body>| async move {
        let version = request.headers().get("version").unwrap().clone();
        let mut content = vec![b'a'; AT_ONCE];
        content.extend_from_slice(version.as_bytes());
        let mut head = ResponseHead::new(StatusCode::OK);
        head.headers.insert(HeaderName::ETAG, version);
        Response::new(head, Body::from(content))
    };
    let wrapper = DeltaEncode::new(service);
    let get = async |version: &'static str| {
        let path = PathAndQuery::from_bytes(b"/").unwrap();
        let mut head = RequestHead::new(Method::GET, path);
        for (name, value) in [
            ("version", version),
            ("a-im", "vcdiff"),
            ("if-none-match", "\"1\""),
        ] {
            let value = HeaderValue::from_static(value);
            head.headers.insert(HeaderName::from_static(name), value);
        }
        let response = wrapper.call(Request::new(head, Body::empty())).await;
        response.status()
    };
    assert_eq!(get("\"1\"").await, StatusCode::OK);
    assert_eq!(get("\"2\"").await, StatusCode::IM_USED);
    let all = u32::try_from(wrapper.workers.available_permits()).unwrap();
    let busy = wrapper.workers.acquire_many(all).await.unwrap();
    assert_eq!(get("\"3\"").await, StatusCode::OK);
    drop(busy);
    assert_eq!(get("\"3\"").await, StatusCode::IM_USED);
}
