//! The URL of an agent and `Signature-Agent`.

use super::*;

#[test]
fn urls_have_one_identity() {
    for (text, identity) in [
        ("https://bot.example", "https://bot.example/"),
        ("https://bot.example/", "https://bot.example/"),
        ("HTTPS://BOT.example:443/", "https://bot.example/"),
        ("https://bot.example/?a", "https://bot.example/"),
        (
            "https://bot.example/a/./b/../%7ec",
            "https://bot.example/a/~c",
        ),
        ("https://bot.example/%2f", "https://bot.example/%2F"),
        ("https://bot.example:8443/A", "https://bot.example:8443/A"),
        ("https://[2001:DB8::1]/", "https://[2001:db8::1]/"),
    ] {
        let url = agent(text);
        assert_eq!(url.identity(), identity, "{text}");
        assert_eq!(url.as_str(), text);
        assert_eq!(url.to_string(), text);
    }
    for (text, host) in [
        ("https://Bot.example:8443/A", "bot.example"),
        ("https://bot.example./", "bot.example"),
        ("https://[2001:DB8::1]:1/", "[2001:db8::1]"),
    ] {
        assert_eq!(agent(text).host(), host);
    }
    let url = agent("https://bot.example/x/../y?b=%41");
    assert_eq!(url.uri().path_and_query().as_str(), "/y?b=A");
    assert_eq!(url.domain(), None);
}

#[test]
fn urls_that_name_no_agent() {
    for text in [
        "",
        "bot.example",
        "/keys",
        "//bot.example/",
        "http://bot.example/",
        "data:application/json,{}",
        "https:",
        "https:///keys",
        "https://user@bot.example/",
        "https://bot.example/#a",
        "https://bot.example/a b",
        "https://bot.example:99999/",
        " https://bot.example/",
    ] {
        assert!(AgentUrl::parse(text).is_err(), "{text}");
    }
    let long = alloc::format!("https://bot.example/{}", "a".repeat(2048));
    assert!(AgentUrl::parse(&long).is_err());
}

#[test]
fn well_known_urls_name_a_domain() {
    let uri = Uri::from_bytes(b"https://bot.example/").unwrap();
    let url = AgentUrl::well_known(uri.authority().unwrap()).unwrap();
    assert!(url.is_well_known());
    assert_eq!(url.domain().unwrap().as_str(), "bot.example");
    let same = agent(&alloc::format!("https://bot.example{WELL_KNOWN_PATH}?v=1"));
    assert_eq!(same.identity(), url.identity());
    assert!(same.is_well_known());
    assert!(!agent("https://bot.example/keys").is_well_known());
}

#[test]
fn reads_and_writes_the_field() {
    let parse = |lines: &[&str]| SignatureAgentField::parse_lines(lines.iter().copied(), 4);
    let field = parse(&[
        "a=\"https://a.example/\", b=1",
        "c=\"https://c.example/\";p, d=(\"x\"), e=\"https://e.example/\"",
    ]);
    // Five members are more than four.
    assert_eq!(
        field.unwrap_err(),
        Error::Signature(signatures::Error::TooManyLabels)
    );
    let mut field = parse(&["a=\"https://a.example/\", b=1", "c=\"x\";p, d=\"y\""]).unwrap();
    assert_eq!(field.get("a"), Some("https://a.example/"));
    assert_eq!(field.get("b"), None);
    assert_eq!(field.get("c"), None);
    assert_eq!(field.iter().len(), 2);
    field.insert(label("d"), &agent("https://d.example/"));
    field.insert(label("e"), &agent("https://e.example/"));
    assert_eq!(
        field.to_header_value().unwrap(),
        "a=\"https://a.example/\", d=\"https://d.example/\", e=\"https://e.example/\""
    );
    let legacy = parse(&["\"https://a.example/\""]).unwrap();
    assert_eq!(legacy.legacy(), Some("https://a.example/"));
    assert_eq!(legacy.iter().len(), 0);
    assert!(
        parse(&["\"https://a.example/\";p"])
            .unwrap()
            .legacy()
            .is_none()
    );
    for malformed in ["\"", "a=", "?1"] {
        assert!(parse(&[malformed]).is_err(), "{malformed}");
    }
    assert!(SignatureAgentField::new().to_header_value().is_err());
}
