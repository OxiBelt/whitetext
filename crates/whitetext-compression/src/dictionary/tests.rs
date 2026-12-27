use alloc::format;
use alloc::string::ToString;

use super::*;
use crate::{DecodeError, DecodeOptions, Status};

fn headers(fields: &[(&'static str, &'static str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for &(name, value) in fields {
        let name = HeaderName::from_static(name);
        headers.append(name, HeaderValue::from_static(value));
    }
    headers
}

fn use_as(value: &'static str) -> Result<UseAsDictionary, InvalidField> {
    UseAsDictionary::from_headers(&headers(&[("use-as-dictionary", value)])).unwrap()
}

#[test]
fn use_as_dictionary() {
    for (value, field) in [
        (
            r#"match="/product/*", match-dest=("document")"#,
            UseAsDictionary::new("/product/*").destinations(["document"]),
        ),
        (
            r#"match="/app/*/main.js", id="dictionary-12345""#,
            UseAsDictionary::new("/app/*/main.js").id("dictionary-12345"),
        ),
        (
            r#"match="/*", match-dest=("script" "style"), id="a\"b""#,
            UseAsDictionary::new("/*")
                .destinations(["script", "style"])
                .id("a\"b"),
        ),
    ] {
        assert_eq!(use_as(value).unwrap(), field);
        assert_eq!(field.to_header_value().unwrap(), value);
    }
    let lenient = use_as(r#"match="/*";a, match-dest=(), type=raw, new=1"#).unwrap();
    assert_eq!(lenient, UseAsDictionary::new("/*"));
    assert!(!use_as(r#"match="/*", type=other"#).unwrap().is_raw());
    for value in [
        "",
        "id=\"a\"",
        "match=/*",
        "match=a",
        "match=(\"/a\")",
        "match=\"/*\", match-dest=\"document\"",
        "match=\"/*\", match-dest=(document)",
        "match=\"/*\", id=5",
        "match=\"/*\", type=\"raw\"",
    ] {
        assert_eq!(use_as(value), Err(InvalidField), "{value}");
    }
    assert!(UseAsDictionary::from_headers(&HeaderMap::new()).is_none());

    let id = |len| {
        UseAsDictionary::new("/*")
            .id("i".repeat(len))
            .to_header_value()
    };
    let mut long = HeaderMap::new();
    long.insert(USE_AS_DICTIONARY, id(1024).unwrap());
    let field = UseAsDictionary::from_headers(&long).unwrap().unwrap();
    assert_eq!(field.dictionary_id().len(), 1024);
    assert!(id(1025).is_err());
    let value = format!("match=\"/*\", id=\"{}\"", "i".repeat(1025));
    long.insert(
        USE_AS_DICTIONARY,
        HeaderValue::from_bytes(value.as_bytes()).unwrap(),
    );
    assert!(UseAsDictionary::from_headers(&long).unwrap().is_err());
    assert!(UseAsDictionary::new("/\u{fc}").to_header_value().is_err());
}

#[test]
fn offers() {
    let hash = DictionaryHash::of(b"abc");
    let mut request = headers(&[("accept-encoding", "gzip, zstd")]);
    assert_eq!(Offer::from_headers(&request), None);
    offer(&mut request, hash, "one");
    let value = request.get(HeaderName::ACCEPT_ENCODING).unwrap();
    assert_eq!(value.as_bytes(), b"gzip, zstd, dcz");
    let value = request.get(AVAILABLE_DICTIONARY).unwrap();
    assert_eq!(value, ":ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:");
    let id = "one".to_string();
    assert_eq!(Offer::from_headers(&request), Some(Offer { hash, id }));
    offer(&mut request, hash, "");
    assert!(!request.contains(DICTIONARY_ID));

    let available = ":ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:";
    for (accept, available, expected) in [
        ("gzip, DCZ", available, true),
        ("dcz;q=0", available, false),
        ("dcb", available, false),
        ("*", available, false),
        ("dcz", ":ungWv48B:", false),
        ("dcz", "ungWv48B", false),
    ] {
        let request = headers(&[
            ("accept-encoding", accept),
            ("available-dictionary", available),
        ]);
        let offer = Offer::from_headers(&request);
        assert_eq!(offer.is_some(), expected, "{accept} {available}");
    }
}

#[test]
fn fields_of_a_response() {
    let mut response = headers(&[
        ("content-length", "5"),
        ("etag", "\"a\""),
        ("vary", "Accept-Encoding"),
        ("repr-digest", "sha-256=:AA==:"),
    ]);
    encoded_with(&mut response);
    let expected = [("etag", "W/\"a\""), ("content-encoding", "dcz")];
    for (name, value) in expected {
        assert_eq!(response.get(name).unwrap(), value);
    }
    let vary: Vec<_> = response.get_all(HeaderName::VARY).collect();
    assert_eq!(vary, ["Accept-Encoding", "available-dictionary"]);
    assert_eq!(response.len(), 4);
}

#[test]
fn readable_responses() {
    let site = ("sec-fetch-site", "cross-site");
    let cors = ("sec-fetch-mode", "cors");
    let origin = ("origin", "https://a.example");
    let allow = |origin| headers(&[("access-control-allow-origin", origin)]);
    let none = HeaderMap::new();
    for (request, response, expected) in [
        (headers(&[]), &none, true),
        (
            headers(&[("sec-fetch-site", "same-origin"), cors]),
            &none,
            true,
        ),
        (headers(&[site]), &none, true),
        (
            headers(&[site, ("sec-fetch-mode", "navigate")]),
            &none,
            true,
        ),
        (
            headers(&[site, ("sec-fetch-mode", "same-origin")]),
            &none,
            true,
        ),
        (
            headers(&[site, ("sec-fetch-mode", "no-cors")]),
            &allow("*"),
            false,
        ),
        (headers(&[site, cors, origin]), &none, false),
        (headers(&[site, cors]), &allow("*"), false),
        (headers(&[site, cors, origin]), &allow("*"), true),
        (
            headers(&[site, cors, origin]),
            &allow("https://a.example"),
            true,
        ),
        (
            headers(&[site, cors, origin]),
            &allow("https://b.example"),
            false,
        ),
    ] {
        assert_eq!(is_readable(&request, response), expected, "{request:?}");
    }
}

/// What `new` returns, compressed by the reference implementation with
/// `old` as a raw dictionary.
const DELTA: &[u8] = &[
    0x28, 0xb5, 0x2f, 0xfd, 0x60, 0x89, 0x03, 0xbd, 0x00, 0x00, 0x58, 0x6c, 0x61, 0x20, 0x6e, 0x65,
    0x77, 0x20, 0x6c, 0x69, 0x6e, 0x65, 0x02, 0x00, 0x42, 0x18, 0xc9, 0x15, 0xda, 0x08, 0xa4, 0xca,
    0x57,
];

/// The same with a window of 16 MB.
const WIDE: &[u8] = &[
    0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x70, 0xb5, 0x00, 0x00, 0x50, 0x61, 0x20, 0x6e, 0x65, 0x77, 0x20,
    0x6c, 0x69, 0x6e, 0x65, 0x02, 0x00, 0x42, 0x18, 0xc9, 0x15, 0xde, 0x08, 0xa4, 0xca, 0x40,
];

fn old() -> String {
    (0..40)
        .map(|i| format!("line {i} of the first version\n"))
        .collect()
}

fn new() -> String {
    let old = old();
    let half = old.find("line 20").unwrap();
    format!("{}a new line\n{}", &old[..half], &old[half..])
}

fn decode(
    dictionary: &Dictionary,
    names: &[&str],
    content: &[u8],
    step: usize,
) -> Result<Vec<u8>, DecodeError> {
    let options = DecodeOptions::new().max_output(Some(1161));
    let mut decoder = crate::Decoder::with_dictionary(names, &options, dictionary).unwrap();
    let mut out = Vec::new();
    let mut buffer = [0; 100];
    for mut piece in content.chunks(step) {
        loop {
            let progress = decoder.decode(piece, &mut buffer)?;
            piece = &piece[progress.consumed..];
            out.extend_from_slice(&buffer[..progress.produced]);
            if progress.status == Status::NeedsInput {
                break;
            }
        }
    }
    decoder.finish()?;
    Ok(out)
}

#[test]
fn dcz_content() {
    let dictionary = Dictionary::new(old().into_bytes());
    let mut content = dcz_header(dictionary.hash()).to_vec();
    content.extend_from_slice(DELTA);
    for step in [1, 7, 40, 1000] {
        let decoded = decode(&dictionary, &["DCZ"], &content, step);
        assert_eq!(decoded.unwrap(), new().as_bytes());
    }
    for len in [1, 39, 40, content.len() - 1] {
        let error = decode(&dictionary, &["dcz"], &content[..len], 1000);
        assert_eq!(error, Err(DecodeError::Truncated), "{len}");
    }
    content.push(0);
    assert!(decode(&dictionary, &["dcz"], &content, 1000).is_err());
}

#[test]
fn dcz_content_of_another_dictionary() {
    let dictionary = Dictionary::new(old().into_bytes());
    let mut content = dcz_header(DictionaryHash::of(b"other")).to_vec();
    content.extend_from_slice(DELTA);
    // Without the header, and for another dictionary.
    for content in [&content[..], DELTA] {
        let error = decode(&dictionary, &["dcz"], content, 3);
        assert_eq!(error, Err(DecodeError::OtherDictionary));
    }
    let names = ["dcz"];
    let error = crate::Decoder::for_codings(&names, &DecodeOptions::new()).unwrap_err();
    assert_eq!(error.name(), "dcz");
    let error = crate::Decoder::with_dictionary(&["dcb"], &DecodeOptions::new(), &dictionary);
    assert_eq!(error.unwrap_err().name(), "dcb");
}

#[test]
fn dcz_windows() {
    assert_eq!(max_window(0), 8 << 20);
    assert_eq!(max_window(8 << 20), 10 << 20);
    assert_eq!(max_window(200 << 20), 128 << 20);
    let small = Dictionary::new(old().into_bytes());
    let mut content = dcz_header(small.hash()).to_vec();
    content.extend_from_slice(WIDE);
    let error = decode(&small, &["dcz"], &content, 1000);
    assert_eq!(error, Err(DecodeError::WindowTooLarge));
}

/// Two codings on top of each other, one of them `dcz`.
#[cfg(feature = "gzip")]
#[test]
fn dcz_under_another_coding() {
    let dictionary = Dictionary::new(old().into_bytes());
    let mut content = dcz_header(dictionary.hash()).to_vec();
    content.extend_from_slice(DELTA);
    let options = crate::EncodeOptions::new();
    let mut encoder = crate::Encoder::new(crate::ContentCoding::Gzip, &options).unwrap();
    let mut encoded = Vec::new();
    encoder.encode(&content, &mut encoded);
    encoder.finish(&mut encoded);
    let decoded = decode(&dictionary, &["dcz", "gzip"], &encoded, 10).unwrap();
    assert_eq!(decoded, new().as_bytes());
}
