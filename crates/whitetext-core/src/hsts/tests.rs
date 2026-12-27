use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::*;
use crate::date::HttpDate;
use crate::{Method, PathAndQuery, RequestHead, Uri};

const DAY: u64 = 86_400;

fn at(secs: i64) -> HttpDate {
    HttpDate::from_unix_secs(secs).unwrap()
}

fn head(uri: &str) -> RequestHead {
    RequestHead::from_uri(Method::GET, Uri::from_bytes(uri.as_bytes()).unwrap())
}

fn upgraded(hosts: &KnownHosts, uri: &str) -> Option<String> {
    hosts
        .upgrade_uri(&Uri::from_bytes(uri.as_bytes()).unwrap(), at(0))
        .map(|uri| uri.to_string())
}

#[test]
fn parses_the_examples_of_section_6_2() {
    let parse = |value: &str| Policy::parse(value.as_bytes()).unwrap();
    assert_eq!(parse("max-age=31536000"), Policy::new(31_536_000));
    assert_eq!(
        parse("max-age=15768000 ; includeSubDomains"),
        Policy::new(15_768_000).with_subdomains(true)
    );
    assert_eq!(parse("max-age=\"31536000\""), Policy::new(31_536_000));
    assert_eq!(parse("max-age=0"), Policy::new(0));
    assert_eq!(
        parse("max-age=0; includeSubDomains"),
        Policy::new(0).with_subdomains(true)
    );
}

#[test]
fn parses_what_the_grammar_allows() {
    for value in [
        "includesubdomains;MAX-AGE=5",
        "; ;max-age=5;;includeSubDomains;",
        "max-age = 5 ; includeSubDomains ",
        "\tmax-age=5; includeSubDomains",
        "max-age=\"\\5\"; includeSubDomains",
        "max-age=005; includeSubDomains",
        "preload; max-age=5; includeSubDomains; x=\"a;b, \\\" max-age=1\"; y=z",
    ] {
        assert_eq!(
            Policy::parse(value.as_bytes()),
            Ok(Policy::new(5).with_subdomains(true)),
            "{value}"
        );
    }
    assert_eq!(
        Policy::parse(b"max-age=99999999999999999999999"),
        Ok(Policy::new(u64::MAX))
    );
}

#[test]
fn refuses_what_it_does_not() {
    for value in [
        "",
        ";",
        "includeSubDomains",
        "max-age",
        "max-age=",
        "max-age=\"\"",
        "max-age=-1",
        "max-age=+1",
        "max-age=1.5",
        "max-age=5 5",
        "max-age=\"5",
        "max-age=\" 5\"",
        "max-age=5; max-age=5",
        "max-age=5; Max-Age=6",
        "max-age=5; includeSubDomains; includesubdomains",
        "max-age=5; includeSubDomains=true",
        "max-age=5; includeSubDomains=\"\"",
        "max-age=5; x; x",
        "max-age=5, max-age=6",
        "max-age=5; =x",
        "max-age=5; a b",
        "max-age=5; x=",
        "max-age=5; x=\"\u{1}\"",
        "max-age=5; (x)",
    ] {
        assert_eq!(
            Policy::parse(value.as_bytes()),
            Err(InvalidField),
            "{value}"
        );
    }
}

#[test]
fn writes_a_policy() {
    let policy = Policy::new(300);
    assert_eq!(policy.to_header_value(), "max-age=300");
    let policy = policy.with_subdomains(true);
    assert_eq!(policy.to_header_value(), "max-age=300; includeSubDomains");
    assert_eq!(
        Policy::parse(policy.to_header_value().as_bytes()),
        Ok(policy)
    );
}

#[test]
fn only_the_first_field_counts() {
    let mut headers = HeaderMap::new();
    assert_eq!(Policy::from_headers(&headers), None);
    let mut add = |value| {
        headers.append(
            HeaderName::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(value),
        );
        Policy::from_headers(&headers)
    };
    assert_eq!(add("max-age=1"), Some(Policy::new(1)));
    assert_eq!(add("max-age=2"), Some(Policy::new(1)));

    let mut headers = HeaderMap::new();
    for value in ["max-age", "max-age=2"] {
        headers.append(
            HeaderName::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(value),
        );
    }
    assert_eq!(Policy::from_headers(&headers), None);
}

#[test]
fn matches_congruent_and_superdomains() {
    let mut hosts = KnownHosts::new();
    assert!(hosts.note("Foo.Example.com", Policy::new(DAY), at(0)));
    assert!(hosts.note(
        "sub.example.org",
        Policy::new(DAY).with_subdomains(true),
        at(0)
    ));
    for host in [
        "foo.example.com",
        "FOO.example.COM",
        "foo.example.com.",
        "f%6Fo.example.com",
        "sub.example.org",
        "a.sub.example.org",
        "b.a.SUB.example.org.",
    ] {
        assert!(hosts.applies_to(host, at(0)), "{host}");
    }
    for host in [
        "example.com",
        "a.foo.example.com",
        "foo.example.com.evil",
        "xfoo.example.com",
        "example.org",
        "xsub.example.org",
        "foo.example.com..",
        ".foo.example.com",
        "",
        ".",
    ] {
        assert!(!hosts.applies_to(host, at(0)), "{host}");
    }
}

#[test]
fn a_subdomain_policy_does_not_end_that_of_the_superdomain() {
    let mut hosts = KnownHosts::new();
    hosts.note("example.com", Policy::new(DAY).with_subdomains(true), at(0));
    hosts.note("a.example.com", Policy::new(10), at(0));
    // The subdomain's own policy ends; the superdomain's covers it.
    assert!(!hosts.note("a.example.com", Policy::new(0), at(1)));
    assert!(hosts.applies_to("a.example.com", at(1)));
    // §8.1.1: nor does it change it.
    let entries: Vec<_> = hosts.iter().collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "example.com");
    assert_eq!(entries[0].expires, Some(at(DAY as i64)));
    assert!(entries[0].include_subdomains);
}

#[test]
fn ip_addresses_are_never_known() {
    let mut hosts = KnownHosts::new();
    for host in [
        "192.0.2.1",
        "192.0.2.1.",
        "[2001:db8::1]",
        "[v1.x]",
        "19%32.0.2.1",
    ] {
        assert!(!hosts.note(host, Policy::new(DAY), at(0)), "{host}");
        assert!(!hosts.preload(host, true), "{host}");
        assert!(!hosts.applies_to(host, at(0)), "{host}");
    }
    assert!(hosts.is_empty());
    // A name that ends in an address is not covered by accident.
    hosts.preload("2.1", true);
    assert!(!hosts.applies_to("192.0.2.1", at(0)));
}

#[test]
fn policies_update_and_expire() {
    let mut hosts = KnownHosts::new();
    hosts.note("a.example", Policy::new(10).with_subdomains(true), at(100));
    assert!(hosts.applies_to("a.example", at(110)));
    assert!(!hosts.applies_to("a.example", at(111)));
    // A later response replaces both parts of the policy.
    hosts.note("a.example", Policy::new(50), at(105));
    assert!(hosts.applies_to("a.example", at(155)));
    assert!(!hosts.applies_to("b.a.example", at(105)));
    // Expired hosts are evicted by the next change or request (§8.1.1).
    hosts.note("b.example", Policy::new(1000), at(200));
    assert_eq!(hosts.len(), 1);
    assert!(!hosts.upgrade(&mut head("http://x/"), at(2000)));
    assert!(hosts.is_empty());
}

#[test]
fn huge_lifetimes_do_not_overflow() {
    let mut hosts = KnownHosts::new();
    for (host, max_age) in [("a.example", u64::MAX), ("b.example", i64::MAX as u64)] {
        assert!(hosts.note(host, Policy::new(max_age), at(1_800_000_000)));
        assert!(hosts.applies_to(host, at(253_402_300_799)));
    }
}

#[test]
fn responses_are_stored() {
    let mut hosts = KnownHosts::new();
    let mut headers = HeaderMap::new();
    assert_eq!(hosts.store_response("a.example", &headers, at(0)), None);
    headers.append(
        HeaderName::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=5"),
    );
    let policy = hosts.store_response("a.example", &headers, at(0));
    assert_eq!(policy, Some(Policy::new(5)));
    // §8.6: a response without the field, or with a bad one, changes nothing.
    hosts.store_response("a.example", &HeaderMap::new(), at(1));
    headers.insert(
        HeaderName::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=x"),
    );
    assert_eq!(hosts.store_response("a.example", &headers, at(1)), None);
    assert!(hosts.applies_to("a.example", at(5)));
    headers.insert(
        HeaderName::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=0"),
    );
    hosts.store_response("a.example", &headers, at(1));
    assert!(hosts.is_empty());
}

#[test]
fn declared_hosts_do_not_end() {
    let mut hosts = KnownHosts::new();
    assert!(hosts.preload("example.com", true));
    hosts.note("example.com", Policy::new(5), at(0));
    hosts.note("example.com", Policy::new(0), at(0));
    assert!(hosts.applies_to("a.example.com", at(253_402_300_799)));
    hosts.clear();
    assert!(hosts.applies_to("example.com", at(0)));
    assert!(hosts.remove("EXAMPLE.com."));
    assert!(!hosts.remove("example.com"));
    assert!(!hosts.applies_to("example.com", at(0)));
}

#[test]
fn uris_map_as_section_8_3_says() {
    let mut hosts = KnownHosts::new();
    hosts.preload("example.com", true);
    for (uri, expected) in [
        ("http://example.com/a?b", "https://example.com/a?b"),
        ("http://example.com:80/", "https://example.com:443/"),
        ("http://a.example.com:8080/", "https://a.example.com:8080/"),
        ("http://example.com:443/", "https://example.com:443/"),
        ("http://example.com:/", "https://example.com:/"),
        ("ws://example.com:80/chat", "wss://example.com:443/chat"),
    ] {
        assert_eq!(upgraded(&hosts, uri).as_deref(), Some(expected), "{uri}");
    }
    for uri in [
        "https://example.com:80/",
        "wss://example.com/",
        "ftp://example.com/",
        "http://example.org/",
        "/a",
    ] {
        assert_eq!(upgraded(&hosts, uri), None, "{uri}");
    }
}

#[test]
fn request_heads_are_upgraded() {
    let mut hosts = KnownHosts::new();
    hosts.preload("example.com", false);
    let mut request = head("http://example.com:80/a");
    request
        .headers
        .insert(HeaderName::HOST, HeaderValue::from_static("example.com:80"));
    assert!(hosts.upgrade(&mut request, at(0)));
    assert_eq!(request.scheme, Some(crate::Scheme::HTTPS));
    assert_eq!(
        request.authority.as_ref().unwrap().as_str(),
        "example.com:443"
    );
    assert_eq!(
        request.headers.get(HeaderName::HOST).unwrap(),
        "example.com:443"
    );
    // Once is enough.
    let before = request.clone();
    assert!(!hosts.upgrade(&mut request, at(0)));
    assert_eq!(request, before);

    // A `Host` that the caller chose otherwise stays.
    let mut request = head("http://example.com:80/a");
    request
        .headers
        .insert(HeaderName::HOST, HeaderValue::from_static("other"));
    assert!(hosts.upgrade(&mut request, at(0)));
    assert_eq!(request.headers.get(HeaderName::HOST).unwrap(), "other");

    let mut relative = RequestHead::new(Method::GET, PathAndQuery::ROOT);
    assert!(!hosts.upgrade(&mut relative, at(0)));
}

#[test]
fn a_flood_of_subdomains_pushes_out_its_own() {
    let mut hosts = KnownHosts::new().with_max_hosts(10);
    let short = Policy::new(10);
    hosts.note("victim.example", short, at(0));
    hosts.note("www.victim.example", short, at(0));
    for i in 0..100 {
        let host = format!("h{i}.evil.example");
        assert!(hosts.note(&host, Policy::new(DAY), at(0)));
        assert!(hosts.applies_to(&host, at(0)));
        assert!(hosts.len() <= 10);
    }
    assert!(hosts.applies_to("victim.example", at(0)));
    assert!(hosts.applies_to("www.victim.example", at(0)));
    // Updating a known host needs no room.
    assert!(hosts.note("victim.example", Policy::new(DAY), at(0)));
    assert_eq!(hosts.len(), 10);
}

#[test]
fn a_new_site_replaces_the_policy_that_ends_first() {
    let mut hosts = KnownHosts::new().with_max_hosts(3);
    hosts.note("a.example", Policy::new(30), at(0));
    hosts.note("b.example", Policy::new(10), at(0));
    hosts.note("c.example", Policy::new(20), at(0));
    assert!(hosts.note("d.example", Policy::new(5), at(0)));
    assert!(hosts.applies_to("d.example", at(0)));
    assert!(!hosts.applies_to("b.example", at(0)));
    assert_eq!(hosts.len(), 3);
    let hosts = hosts.with_max_hosts(1);
    assert_eq!(hosts.len(), 1);
    assert!(hosts.applies_to("a.example", at(0)));

    let mut none = KnownHosts::new().with_max_hosts(0);
    assert!(!none.note("a.example", Policy::new(DAY), at(0)));
    assert!(none.is_empty());
}

#[test]
fn many_hosts_beyond_the_limit_give_way_at_once() {
    let mut flood = KnownHosts::new().with_max_hosts(100_000);
    flood.note("victim.example", Policy::new(10), at(0));
    for i in 0..30_000 {
        let policy = Policy::new(DAY + i);
        flood.note(&format!("h{i}.evil.example"), policy, at(0));
    }
    let text = flood.to_text(at(0));

    // Of the flood, the policies that end last stay.
    let check = |hosts: &KnownHosts| {
        assert_eq!(hosts.len(), 1000);
        assert!(hosts.applies_to("victim.example", at(0)));
        assert!(hosts.applies_to("h29001.evil.example", at(0)));
        assert!(!hosts.applies_to("h29000.evil.example", at(0)));
    };
    check(&flood.with_max_hosts(1000));
    let mut read = KnownHosts::new().with_max_hosts(1000);
    assert_eq!(read.merge_text(&text, at(0)), Ok(1000));
    check(&read);

    // A host that is named twice has the first of its policies.
    let mut twice = KnownHosts::new();
    let text = "a.example 50\na.example 90\n";
    assert_eq!(twice.merge_text(text, at(0)), Ok(1));
    assert!(!twice.applies_to("a.example", at(60)));

    let mut none = KnownHosts::new().with_max_hosts(0);
    assert_eq!(none.merge_text(text, at(0)), Ok(0));
    assert!(none.is_empty());
}

#[test]
fn text_round_trips() {
    let mut hosts = KnownHosts::new();
    hosts.note("b.example", Policy::new(100).with_subdomains(true), at(0));
    hosts.note("a.example", Policy::new(50), at(0));
    hosts.note("old.example", Policy::new(5), at(0));
    hosts.preload("declared.example", true);
    let text = hosts.to_text(at(10));
    let lines: Vec<_> = text.lines().skip(1).collect();
    assert_eq!(lines, ["a.example 50", "b.example 100 includeSubDomains"]);

    let mut read = KnownHosts::new();
    // What a response said since is newer.
    read.note("a.example", Policy::new(500), at(10));
    assert_eq!(read.merge_text(&text, at(10)), Ok(1));
    assert!(read.applies_to("a.example", at(400)));
    assert!(read.applies_to("x.b.example", at(100)));
    // Policies that ended meanwhile are not read.
    let mut late = KnownHosts::new();
    assert_eq!(late.merge_text(&text, at(60)), Ok(1));
    assert_eq!(late.len(), 1);
}

#[test]
fn invalid_text_changes_nothing() {
    for bad in [
        "a.example",
        "a.example x",
        "a.example 5 includesubdomains",
        "a.example 5 includeSubDomains x",
        "192.0.2.1 5",
        "a..example 5",
        "a.example 99999999999999",
        "a.example 5 # comment",
    ] {
        let mut hosts = KnownHosts::new();
        let text = format!("# comment\n\nok.example 100\r\n{bad}\n");
        let error = hosts.merge_text(&text, at(0)).unwrap_err();
        assert_eq!(error.line(), 4, "{bad}");
        assert!(hosts.is_empty(), "{bad}");
    }
}

#[test]
fn redirects_to_https() {
    let location = |uri, port| https_location(&head(uri), port);
    assert_eq!(
        location("http://example.org:8080/a?b", 443).as_deref(),
        Some("https://example.org/a?b")
    );
    assert_eq!(
        location("http://[2001:db8::1]:80/", 8443).as_deref(),
        Some("https://[2001:db8::1]:8443/")
    );
    // §9.2.1 example 2.
    let mut options = head("http://www.example.org:8001/");
    options.method = Method::OPTIONS;
    options.path = Some(PathAndQuery::ASTERISK);
    assert_eq!(
        https_location(&options, 443).as_deref(),
        Some("https://www.example.org")
    );
    let no_host = RequestHead::new(Method::GET, PathAndQuery::ROOT);
    assert_eq!(https_location(&no_host, 443), None);
    let mut connect = head("http://example.org:443/");
    connect.path = None;
    assert_eq!(https_location(&connect, 443), None);
}
