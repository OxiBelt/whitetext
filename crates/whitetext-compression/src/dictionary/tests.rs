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
    let codings: Vec<_> = DictionaryCoding::supported().collect();
    let expected = match codings[..] {
        [DictionaryCoding::Dcz] => "gzip, zstd, dcz",
        _ => "gzip, zstd, dcb, dcz",
    };
    assert_eq!(value, expected);
    let value = request.get(AVAILABLE_DICTIONARY).unwrap();
    assert_eq!(value, ":ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:");
    let id = "one".to_string();
    assert_eq!(
        Offer::from_headers(&request),
        Some(Offer { hash, id, codings })
    );
    offer(&mut request, hash, "");
    assert!(!request.contains(DICTIONARY_ID));

    let available = ":ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:";
    let (dcb, dcz) = (DictionaryCoding::Dcb, DictionaryCoding::Dcz);
    for (accept, available, expected) in [
        ("gzip, DCZ", available, &[dcz][..]),
        ("dcb", available, &[dcb]),
        ("dcz, dcb", available, &[dcb, dcz]),
        ("dcb;q=0.5, br, dcz;q=0.6", available, &[dcz, dcb]),
        ("dcb;q=0, dcz;q=0.1", available, &[dcz]),
        ("dcz;q=0", available, &[]),
        ("*", available, &[]),
        ("dcz", ":ungWv48B:", &[]),
        ("dcz", "ungWv48B", &[]),
    ] {
        let request = headers(&[
            ("accept-encoding", accept),
            ("available-dictionary", available),
        ]);
        let offer = Offer::from_headers(&request);
        let codings = offer.map(|offer| offer.codings).unwrap_or_default();
        assert_eq!(codings, expected, "{accept} {available}");
    }
}

#[test]
fn fields_of_a_response() {
    let fields = headers(&[
        ("content-length", "5"),
        ("etag", "\"a\""),
        ("vary", "Accept-Encoding"),
        ("repr-digest", "sha-256=:AA==:"),
    ]);
    for &coding in DictionaryCoding::ALL {
        let mut response = fields.clone();
        encoded_with(&mut response, coding);
        let expected = [("etag", "W/\"a\""), ("content-encoding", coding.name())];
        for (name, value) in expected {
            assert_eq!(response.get(name).unwrap(), value);
        }
        let vary: Vec<_> = response.get_all(HeaderName::VARY).collect();
        assert_eq!(vary, ["Accept-Encoding", "available-dictionary"]);
        assert_eq!(response.len(), 4);
    }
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

#[test]
fn dictionaries_have_a_length() {
    assert_eq!(Dictionary::new(b"0123456"), Err(InvalidDictionary));
    let dictionary = Dictionary::new(b"01234567").unwrap();
    assert_eq!(dictionary.data(), b"01234567");
    assert_eq!(dictionary.hash(), DictionaryHash::of(b"01234567"));
    assert_ne!(dictionary, Dictionary::new(b"01234568").unwrap());
    let error = Dictionary::new(alloc::vec![0; MAX_DICTIONARY_LEN + 1]).unwrap_err();
    assert_eq!(error.to_string(), "a dictionary has 8 to 134217728 bytes");
}

/// What `new` returns, compressed by the reference implementation of Shared
/// Brotli with `old` as a raw dictionary.
#[cfg(feature = "brotli")]
const BROTLI_DELTA: &[u8] = &[
    0x1b, 0x88, 0x04, 0xe0, 0xa5, 0x41, 0xc2, 0xd8, 0xee, 0x34, 0x04, 0x92, 0x10, 0xc6, 0x98, 0x1a,
    0xbd, 0x9e, 0xaf, 0x1c, 0xc4, 0xf1, 0xfe, 0xf7, 0x01,
];

/// The same by that of Zstandard.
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
    decode_at_most(1161, dictionary, names, content, step)
}

fn decode_at_most(
    limit: u64,
    dictionary: &Dictionary,
    names: &[&str],
    content: &[u8],
    step: usize,
) -> Result<Vec<u8>, DecodeError> {
    let options = DecodeOptions::new().max_output(Some(limit));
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

/// The content of `new` in each coding of the build, for the dictionary
/// `hash`.
fn contents(hash: DictionaryHash) -> Vec<(&'static str, Vec<u8>)> {
    DictionaryCoding::supported()
        .map(|coding| {
            let delta = match coding {
                #[cfg(feature = "brotli")]
                DictionaryCoding::Dcb => BROTLI_DELTA,
                _ => DELTA,
            };
            (coding.name(), [&coding.header(hash), delta].concat())
        })
        .collect()
}

#[test]
fn content_of_the_reference_implementations() {
    let dictionary = Dictionary::new(old()).unwrap();
    for (name, mut content) in contents(dictionary.hash()) {
        for step in [1, 7, 36, 40, 1000] {
            for name in [name, &name.to_uppercase()] {
                let decoded = decode(&dictionary, &[name], &content, step);
                assert_eq!(decoded.unwrap(), new().as_bytes(), "{name}");
            }
        }
        for len in [1, 35, 36, 39, 40, content.len() - 1] {
            let error = decode(&dictionary, &[name], &content[..len], 1000);
            assert_eq!(error, Err(DecodeError::Truncated), "{name} {len}");
        }
        content.push(0);
        assert!(decode(&dictionary, &[name], &content, 1000).is_err());
    }
}

#[test]
fn content_of_another_dictionary() {
    let dictionary = Dictionary::new(old()).unwrap();
    for (name, content) in contents(DictionaryHash::of(b"other")) {
        // As it is, and without the header.
        for content in [&content[..], &content[40..]] {
            let error = decode(&dictionary, &[name], content, 3);
            assert_eq!(error, Err(DecodeError::OtherDictionary), "{name}");
        }
        let error = crate::Decoder::for_codings(&[name], &DecodeOptions::new()).unwrap_err();
        assert_eq!(error.name(), name);
    }
}

/// The limit is that of the whole content, also if it is more than one
/// Zstandard frame.
#[test]
fn output_limit() {
    let dictionary = Dictionary::new(old()).unwrap();
    let mut contents: Vec<_> = contents(dictionary.hash())
        .into_iter()
        .map(|(name, content)| (name, content, new()))
        .collect();
    let frames = DictionaryCoding::Dcz.header(dictionary.hash());
    contents.push(("dcz", [&frames, DELTA, DELTA].concat(), new().repeat(2)));
    for (name, content, expected) in contents {
        let len = expected.len() as u64;
        for step in [1, 1000] {
            let decode = |limit| decode_at_most(limit, &dictionary, &[name], &content, step);
            assert_eq!(decode(len).unwrap(), expected.as_bytes(), "{name}");
            for limit in [0, 1, len / 2, len - 1] {
                let error = decode(limit);
                assert_eq!(error, Err(DecodeError::OutputLimit), "{name} {limit}");
            }
        }
    }
}

/// The header may come once only, also where a Zstandard frame could.
#[test]
fn repeated_content() {
    let dictionary = Dictionary::new(old()).unwrap();
    for (name, content) in contents(dictionary.hash()) {
        let error = decode(&dictionary, &[name], &content.repeat(2), 1000).unwrap_err();
        match (name, error) {
            ("dcb", DecodeError::TrailingData) => {}
            ("dcz", DecodeError::Malformed(malformed)) => assert_eq!(malformed.coding(), "dcz"),
            (name, error) => panic!("{name}: {error:?}"),
        }
    }
}

#[cfg(not(feature = "brotli"))]
#[test]
fn no_dcb_without_brotli() {
    let dictionary = Dictionary::new(old()).unwrap();
    let error = crate::Decoder::with_dictionary(&["dcb"], &DecodeOptions::new(), &dictionary);
    assert_eq!(error.unwrap_err().name(), "dcb");
}

#[test]
fn dcz_windows() {
    assert_eq!(max_window(0), 8 << 20);
    assert_eq!(max_window(8 << 20), 10 << 20);
    assert_eq!(max_window(200 << 20), 128 << 20);
    let small = Dictionary::new(old()).unwrap();
    let mut content = DictionaryCoding::Dcz.header(small.hash());
    content.extend_from_slice(WIDE);
    let error = decode(&small, &["dcz"], &content, 1000);
    assert_eq!(error, Err(DecodeError::WindowTooLarge));
}

/// Two codings on top of each other, one of them with a dictionary.
#[cfg(feature = "gzip")]
#[test]
fn under_another_coding() {
    let dictionary = Dictionary::new(old()).unwrap();
    for (name, content) in contents(dictionary.hash()) {
        let options = crate::EncodeOptions::new();
        let mut encoder = crate::Encoder::new(crate::ContentCoding::Gzip, &options).unwrap();
        let mut encoded = Vec::new();
        encoder.encode(&content, &mut encoded);
        encoder.finish(&mut encoded);
        let decoded = decode(&dictionary, &[name, "gzip"], &encoded, 10).unwrap();
        assert_eq!(decoded, new().as_bytes());
    }
}

fn encode(
    coding: DictionaryCoding,
    dictionary: &Dictionary,
    level: i32,
    pieces: &[&[u8]],
) -> Vec<u8> {
    let without = match coding {
        DictionaryCoding::Dcb => crate::ContentCoding::Brotli,
        DictionaryCoding::Dcz => crate::ContentCoding::Zstd,
    };
    let options = crate::EncodeOptions::new().level(without, level).unwrap();
    let prepared = dictionary.prepare();
    let mut encoder = crate::Encoder::with_dictionary(coding, &prepared, &options).unwrap();
    assert_eq!(encoder.coding(), coding.name());
    let mut encoded = Vec::new();
    for piece in pieces {
        encoder.encode(piece, &mut encoded);
    }
    assert_eq!(
        encoder.total_in(),
        pieces.iter().map(|p| p.len() as u64).sum::<u64>()
    );
    encoder.finish(&mut encoded);
    encoded
}

#[test]
fn encoded_content() {
    let dictionary = Dictionary::new(old()).unwrap();
    let new = new();
    for coding in DictionaryCoding::supported() {
        for level in [1, 3, 5, 9, 11] {
            let encoded = encode(coding, &dictionary, level, &[new.as_bytes()]);
            assert!(encoded.starts_with(&coding.header(dictionary.hash())));
            assert!(encoded.len() < 160, "{coding} {level}: {}", encoded.len());
            let decoded = decode(&dictionary, &[coding.name()], &encoded, 9);
            assert_eq!(decoded.unwrap(), new.as_bytes());
            let pieces: Vec<_> = new.as_bytes().chunks(100).collect();
            assert_eq!(encode(coding, &dictionary, level, &pieces), encoded);
        }
        // Empty content has the header too.
        let encoded = encode(coding, &dictionary, 1, &[]);
        assert!(encoded.starts_with(&coding.header(dictionary.hash())));
        let decoded = decode(&dictionary, &[coding.name()], &encoded, 9);
        assert_eq!(decoded.unwrap(), b"");
    }
}

/// The level reaches the codecs: it changes what they make of this content.
#[test]
fn levels() {
    let dictionary = Dictionary::new(old()).unwrap();
    let data: String = (0..3000_u32)
        .map(|i| format!("line {} of {}\n", i * 7919 % 1009, i * i % 977))
        .collect();
    for coding in DictionaryCoding::supported() {
        let len = |level| encode(coding, &dictionary, level, &[data.as_bytes()]).len();
        assert_ne!(len(1), len(11), "{coding}");
    }
}

#[test]
fn flushed_content() {
    let dictionary = Dictionary::new(old()).unwrap();
    let prepared = dictionary.prepare();
    assert_eq!(prepared.dictionary(), &dictionary);
    assert!(prepared.index_len() <= 8 * dictionary.data().len());
    let new = new();
    for coding in DictionaryCoding::supported() {
        let options = crate::EncodeOptions::new();
        let mut encoder = crate::Encoder::with_dictionary(coding, &prepared, &options).unwrap();
        let names = [coding.name()];
        let mut decoder =
            crate::Decoder::with_dictionary(&names, &DecodeOptions::new(), &dictionary).unwrap();
        for piece in new.as_bytes().chunks(200) {
            let mut encoded = Vec::new();
            encoder.encode(piece, &mut encoded);
            encoder.flush(&mut encoded);
            let mut buffer = [0; 300];
            let progress = decoder.decode(&encoded, &mut buffer).unwrap();
            assert_eq!(progress.consumed, encoded.len());
            assert_eq!(&buffer[..progress.produced], piece, "{coding}");
        }
    }
}

#[cfg(not(feature = "brotli"))]
#[test]
fn no_dcb_encoder_without_brotli() {
    let prepared = Dictionary::new(old()).unwrap().prepare();
    let options = crate::EncodeOptions::new();
    let error = crate::Encoder::with_dictionary(DictionaryCoding::Dcb, &prepared, &options);
    assert_eq!(error.unwrap_err().name(), "dcb");
}

/// The window of a `dcz` frame is at most that of §5, with a dictionary
/// that is longer than 8 MB too.
#[test]
fn encoded_windows() {
    let data: Vec<u8> = (0..5_u32 << 19).flat_map(u32::to_le_bytes).collect();
    for len in [1000, data.len()] {
        let dictionary = Dictionary::new(&data[..len]).unwrap();
        for level in [-5, 3, 19] {
            // More than can be a single segment, so there is a window.
            let coding = DictionaryCoding::Dcz;
            let options = crate::EncodeOptions::new()
                .level(crate::ContentCoding::Zstd, level)
                .unwrap();
            let prepared = dictionary.prepare();
            let mut encoder = crate::Encoder::with_dictionary(coding, &prepared, &options).unwrap();
            let mut encoded = Vec::new();
            encoder.encode(&data[..10], &mut encoded);
            encoder.flush(&mut encoded);
            encoder.finish(&mut encoded);
            let window = crate::encode::tests::window(&encoded[40..]);
            assert!(window < max_window(len), "{len} {level}: {window}");
        }
    }
}
