use super::*;

fn uri(text: &str) -> Uri {
    Uri::from_bytes(text.as_bytes()).unwrap()
}

fn pattern(source: &str) -> Result<MatchPattern, InvalidPattern> {
    MatchPattern::new(source, &uri("https://example.com/app/v1/main.js?a=1"))
}

/// Checks URLs of `https://example.com` against a pattern.
fn check(source: &str, matching: &[&str], others: &[&str]) {
    let pattern = pattern(source).unwrap();
    for (paths, expected) in [(matching, true), (others, false)] {
        for path in paths {
            let uri = uri(&alloc::format!("https://example.com{path}"));
            assert_eq!(pattern.matches(&uri), expected, "{source} {path}");
        }
    }
}

#[test]
fn examples_of_the_rfc() {
    check(
        "/product/*",
        &["/product/", "/product/a/b?c"],
        &["/product", "/", "/a/product/"],
    );
    check(
        "/app/*/main.js",
        &["/app/v2/main.js", "/app//main.js", "/app/a/b/main.js"],
        &["/app/main.js", "/app/v2/main.jsx", "/app/v2/Main.js"],
    );
    check("/*html", &["/page2.html", "/a/b.html?x=1"], &["/page.htm"]);
    check("/d%C3%BCsseldorf", &["/d%C3%BCsseldorf"], &["/dusseldorf"]);
}

#[test]
fn wildcards_and_groups() {
    check("/*", &["/", "/a/b?c"], &[]);
    check("*", &["/app/v1/a/b?c"], &["/app/"]);
    check("/:a/x", &["/1/x"], &["/x", "//x", "/1/2/x"]);
    check("/a/:b?", &["/a", "/a/1"], &["/a/", "/a/1/2"]);
    check("/a/:b+", &["/a/1", "/a/1/2/3"], &["/a", "/a/", "/a/1/"]);
    check("/a/:b*", &["/a", "/a/1", "/a/1/2"], &["/a/", "/a/1//2"]);
    check("/a{b}?c", &["/ac", "/abc"], &["/abbc"]);
    check("/a{b}*c", &["/ac", "/abc", "/abbbc"], &["/adc"]);
    check("/a{b}+c", &["/abc", "/abbc"], &["/ac"]);
    check("/a{b}c", &["/abc"], &["/ac"]);
    check("/{}a{}?", &["/a"], &["/"]);
    check(
        "/{x:n.js}",
        &["/xmain.js", "/x..js"],
        &["/x.js", "/main.js"],
    );
    check("/{:n.}+js", &["/a.js", "/a.b.js"], &["/js", "/.js"]);
    check("/a/*?", &["/a", "/a/b/c", "/a/"], &["/b"]);
    check("/a/**", &["/a", "/a/b/c"], &["/ab"]);
    check("/{a*}?", &["/", "/a", "/abc"], &["/b"]);
}

#[test]
fn escapes_and_encoding() {
    check("/a\\*b", &["/a*b"], &["/axb", "/a%2Ab"]);
    // Outside of a group, a `:` ends the scheme, escaped or not.
    check("/a{\\:}b", &["/a:b"], &["/ab"]);
    check("/a b", &["/a%20b"], &[]);
}

#[test]
fn queries() {
    check("/a?b=*", &["/a?b=", "/a?b=1&c"], &["/a", "/a?c"]);
    check("/a", &["/a", "/a?b"], &["/a/"]);
    check("/a\\?b", &["/a?b"], &["/a", "/ab"]);
    check("/a?", &["/a"], &["/a?b"]);
    check("/*\\?b", &["/a?b", "/?b"], &["/a"]);
    // The path of the dictionary, with another query.
    check(
        "?a=*",
        &["/app/v1/main.js?a=2"],
        &["/app/v1/main.js", "/?a=2"],
    );
}

#[test]
fn relative_paths_and_fragments() {
    check(
        "other.js",
        &["/app/v1/other.js?x"],
        &["/other.js", "/app/v1/main.js"],
    );
    check("*.js", &["/app/v1/x.js", "/app/v1/x/y.js"], &["/x.js"]);
    check("", &["/app/v1/"], &["/app/v1/main.js?a=1", "/"]);
    // Requests have no fragment.
    check("/a#b", &[], &["/a"]);
    check("/a#", &["/a"], &["/a?b"]);
    check("/a#*", &["/a"], &["/a?b"]);
    check("#", &["/app/v1/main.js?a=1"], &["/app/v1/main.js"]);
}

#[test]
fn origins() {
    let get = |source: &str, base: &str, target: &str| {
        MatchPattern::new(source, &uri(base))
            .unwrap()
            .matches(&uri(target))
    };
    let base = "https://example.com/dict";
    assert!(get(
        "https://example.com/a/*",
        base,
        "https://example.com/a/b"
    ));
    assert!(get(
        "https://EXAMPLE.com:443/a",
        base,
        "https://example.com:443/a"
    ));
    assert!(get("https://example.com", base, "https://example.com/a?b"));
    assert!(get("https://*.com/*", base, "https://EXAMPLE.com/a"));
    assert!(get("https://:sub.com/*", base, "https://example.com/a"));
    assert!(get("http{s}?://*/a", base, "https://example.com/a"));
    assert!(get("https://example.com?q", base, "https://example.com/?q"));
    assert!(!get(
        "https://example.com:8443/a",
        base,
        "https://example.com/a"
    ));
    assert!(!get("http://example.com/a", base, "https://example.com/a"));
    // A pattern for another origin is of no use.
    assert!(!get("https://example.net/*", base, "https://example.net/a"));
    assert!(!get("https://*/*", base, "https://example.net/a"));
    for target in [
        "http://example.com/a",
        "https://example.com:8443/a",
        "https://www.example.com/a",
    ] {
        assert!(!get("/*", base, target), "{target}");
    }
    let base = "http://[::1]:8080/dict";
    assert!(get("/*", base, "http://[::1]:8080/a"));
    assert!(get("http://[\\:\\:1]:8080/*", base, "http://[::1]:8080/a"));
    assert!(!get("/*", base, "http://[::1]/a"));
}

#[test]
fn invalid_patterns() {
    for (source, error) in [
        ("/([0-9]+)", InvalidPattern::RegularExpression),
        ("/:id(\\d+)", InvalidPattern::RegularExpression),
        ("/a(", InvalidPattern::RegularExpression),
        ("/{a(b)}", InvalidPattern::RegularExpression),
        ("/{a", InvalidPattern::Syntax),
        ("/a}", InvalidPattern::Syntax),
        ("/{a{b}}", InvalidPattern::Syntax),
        ("/a+", InvalidPattern::Syntax),
        ("/a\\", InvalidPattern::Syntax),
        ("/:", InvalidPattern::Syntax),
        ("/a:1", InvalidPattern::Syntax),
        ("/a\\:b", InvalidPattern::Syntax),
        ("/:a/:a", InvalidPattern::Syntax),
        ("https://user@example.com/", InvalidPattern::UserInformation),
        (&"/*".repeat(33), InvalidPattern::TooLong),
        (&"/a".repeat(513), InvalidPattern::TooLong),
    ] {
        assert_eq!(pattern(source).unwrap_err(), error, "{source}");
    }
    let base = uri("/dict");
    let error = MatchPattern::new("/*", &base).unwrap_err();
    assert_eq!(error, InvalidPattern::BaseUri);
}

/// A pattern that a backtracking matcher would need ages for.
#[test]
fn long_patterns_and_urls() {
    let base = |len| uri(&("https://example.com/".to_string() + &"a".repeat(len) + "/d"));
    assert!(MatchPattern::new("b", &base(4000)).is_ok());
    let error = MatchPattern::new("b", &base(4096)).unwrap_err();
    assert_eq!(error, InvalidPattern::TooLong);
    // It has nothing from the path of the base.
    assert!(MatchPattern::new("/b", &base(60_000)).is_ok());
}

/// The work has a limit, over which nothing matches.
#[test]
fn matching_has_a_budget() {
    let long = "/".to_string() + &"a".repeat(8000);
    let target = uri(&("https://example.com".to_string() + &long));
    let usual = pattern("/*").unwrap();
    let mut budget = Budget::new();
    assert!(usual.matches_within(&target, &mut budget));
    assert!(budget.0 > MAX_WORK - 50_000, "{budget:?}");
    let slow = pattern(&("/*".to_string() + &"a".repeat(1000))).unwrap();
    let short = uri(&("https://example.com/".to_string() + &"a".repeat(400)));
    assert!(!slow.matches(&short));
    let enough = uri(&("https://example.com/".to_string() + &"a".repeat(1000)));
    assert!(slow.matches(&enough));
    let mut budget = Budget::new();
    assert!(!slow.matches_within(&target, &mut budget));
    assert_eq!(budget.0, 0);
    assert!(!usual.matches_within(&target, &mut budget));
}

#[test]
fn matching_does_not_backtrack() {
    let source = "/".to_string() + &"*a".repeat(32) + "b";
    let path = "/".to_string() + &"a".repeat(2000);
    check(&source, &[&(path.clone() + "b")], &[&path]);
    let source = "/{{a}*}*b";
    assert!(pattern(source).is_err());
    check("/{a:b}*c", &[], &[&path]);
}
