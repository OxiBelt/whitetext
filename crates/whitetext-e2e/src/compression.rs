//! Content coding scenarios (RFC 1950, RFC 1951, RFC 1952, RFC 7932,
//! RFC 8878, RFC 9659) and compression dictionaries (RFC 9842).
//!
//! - `compression-server <protocol> <port>` serves [`FIRST`] and [`SECOND`]
//!   through `server::Compress`, as `dcb` or `dcz` to requests that offer
//!   [`FIRST`] as their dictionary, and echoes the content of a `POST` to
//!   [`ECHO`], which `server::Decompress` decodes;
//! - `compression-client <protocol> <base> <codings>` checks each coding of
//!   the comma-separated list, a client that decodes on its own, and one
//!   with dictionaries, against a server with the first two paths (the
//!   suites' servers and the compression server); and with `echo` in the
//!   list, requests with each coding. It prints a `PASS` or `FAIL` line per
//!   check, and fails when any check failed.
//!
//! The first version of the text says that it is a dictionary for the other
//! (`Use-As-Dictionary`). `X-Coding` tells in which coding a server used it,
//! since a client removes `Content-Encoding` when it decodes. The suites'
//! servers have the content of the reference implementations of Shared Brotli
//! and Zstandard (`tests/e2e/peer/compression/`).

use std::time::Duration;

use whitetext::client::{Client, Dictionaries};
use whitetext::compression::dictionary::{self, Dictionary, DictionaryCoding, UseAsDictionary};
use whitetext::compression::{
    ContentCoding, DecodeOptions, Decoder, EncodeOptions, content_codings, decode_response,
    encode_request,
};
use whitetext::server::{self, Compress, Decompress, Service};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

use crate::{MAX_BODY, transport};

/// The first version of a text, and a dictionary.
pub(crate) const FIRST: &str = "/compression/v1";
/// The second version of it.
pub(crate) const SECOND: &str = "/compression/v2";
/// Answers with the content of the request.
pub(crate) const ECHO: &str = "/compression/echo";
/// The `match` of the dictionary.
const MATCH: &str = "/compression/v*";
/// The coding of a response, for clients that do not see it any more.
const CODING_FIELD: &str = "x-coding";

const FIRST_TEXT: &str = include_str!("../../../tests/e2e/peer/compression/v1.txt");
const SECOND_TEXT: &str = include_str!("../../../tests/e2e/peer/compression/v2.txt");

/// How long the client waits for all checks.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Runs the client checks against `base` (scheme and authority).
pub(crate) async fn client(protocol: &str, base: &str, codings: &str) -> Result<(), String> {
    let checks = async {
        let builder = || transport::client(protocol);
        let mut failed = Vec::new();
        let mut check = |name: &str, result: Result<(), String>| match result {
            Ok(()) => println!("PASS {name}"),
            Err(failure) => {
                println!("FAIL {name}: {failure}");
                failed.push(name.to_owned());
            }
        };
        let (echo, names): (Vec<_>, Vec<_>) = codings.split(',').partition(|name| *name == "echo");
        let plain = builder()?.build();
        for name in names {
            let coding =
                ContentCoding::from_name(name).ok_or_else(|| format!("unknown coding `{name}`"))?;
            check(name, response(&plain, base, coding).await);
            if !echo.is_empty() {
                let name = format!("request-{name}");
                check(&name, request(&plain, base, coding).await);
            }
        }
        let client = builder()?.decompress(DecodeOptions::new()).build();
        check("decompress", get(&client, base, FIRST).await.map(|_| ()));
        check("dictionary", dictionaries(protocol, base).await);
        for &coding in DictionaryCoding::ALL {
            check(coding.name(), offered(&plain, base, coding).await);
        }
        if failed.is_empty() {
            Ok(())
        } else {
            Err(format!("checks failed: {}", failed.join(", ")))
        }
    };
    tokio::time::timeout(TIMEOUT, checks)
        .await
        .map_err(|_| format!("no result within {TIMEOUT:?}"))?
}

async fn send(client: &Client, request: Request<Body>) -> Result<Response<Body>, String> {
    let sent = client.request(request).await;
    sent.map_err(|error| format!("request failed: {error}"))
}

fn head(method: Method, base: &str, path: &str) -> Result<RequestHead, String> {
    let uri = Uri::from_bytes(format!("{base}{path}").as_bytes());
    let uri = uri.map_err(|error| format!("invalid URI: {error}"))?;
    Ok(RequestHead::from_uri(method, uri))
}

/// Checks the content of a decoded 200 (OK) response.
async fn content(response: Response<Body>, expected: &str) -> Result<ResponseHead, String> {
    let (head, body) = response.into_parts();
    let body = body.collect_limited(MAX_BODY).await;
    let body = body.map_err(|error| format!("body: {error}"))?;
    let codings = content_codings(&head.headers);
    if head.status != StatusCode::OK || !codings.is_empty() || body != expected.as_bytes() {
        return Err(format!(
            "{} with {} bytes, coded {codings:?}",
            head.status,
            body.len()
        ));
    }
    Ok(head)
}

/// Fetches a version of the text with a client that decodes it.
async fn get(client: &Client, base: &str, path: &str) -> Result<ResponseHead, String> {
    let expected = if path == FIRST {
        FIRST_TEXT
    } else {
        SECOND_TEXT
    };
    let request = Request::new(head(Method::GET, base, path)?, Body::empty());
    content(send(client, request).await?, expected).await
}

/// Asks for one coding, and decodes the response by hand.
async fn response(client: &Client, base: &str, coding: ContentCoding) -> Result<(), String> {
    let mut head = head(Method::GET, base, FIRST)?;
    head.headers
        .insert(HeaderName::ACCEPT_ENCODING, coding.to_header_value());
    let response = send(client, Request::new(head, Body::empty())).await?;
    let codings = content_codings(response.headers());
    if codings != [coding.name()] {
        return Err(format!("coded {codings:?}"));
    }
    let decoded = decode_response(&Method::GET, response, &DecodeOptions::new());
    content(decoded, FIRST_TEXT).await.map(|_| ())
}

/// Sends encoded content, which comes back as it was.
async fn request(client: &Client, base: &str, coding: ContentCoding) -> Result<(), String> {
    let head = head(Method::POST, base, ECHO)?;
    let request = Request::new(head, Body::from(SECOND_TEXT));
    let request = encode_request(request, coding, &EncodeOptions::new())
        .map_err(|error| format!("cannot encode: {error}"))?;
    let response = send(client, request).await?;
    content(response, SECOND_TEXT).await.map(|_| ())
}

/// Gets the second version without the first, then with it.
async fn dictionaries(protocol: &str, base: &str) -> Result<(), String> {
    let mut dictionaries = Dictionaries::new();
    if transport::scheme(protocol) == "http" {
        dictionaries = dictionaries.treat_as_secure(base);
    }
    let client = transport::client(protocol)?
        .decompress(DecodeOptions::new())
        .dictionaries(dictionaries.clone())
        .build();
    // The client offers both codings, and all servers prefer `dcb`.
    for (path, coding) in [(SECOND, None), (FIRST, None), (SECOND, Some("dcb"))] {
        let head = get(&client, base, path).await?;
        let used = head.headers.get(CODING_FIELD);
        let used = used.and_then(|value| value.to_str().ok());
        if used != coding {
            return Err(format!("GET {path}: {used:?}, expected {coding:?}"));
        }
    }
    match dictionaries.lock().len() {
        1 => Ok(()),
        len => Err(format!("{len} dictionaries, expected 1")),
    }
}

/// Offers the first version for one coding, and decodes the second by hand.
async fn offered(client: &Client, base: &str, coding: DictionaryCoding) -> Result<(), String> {
    let first = Dictionary::new(FIRST_TEXT).map_err(|error| error.to_string())?;
    let mut head = head(Method::GET, base, SECOND)?;
    for (name, value) in [
        (HeaderName::ACCEPT_ENCODING, coding.to_header_value()),
        (
            dictionary::AVAILABLE_DICTIONARY,
            first.hash().to_header_value(),
        ),
    ] {
        head.headers.insert(name, value);
    }
    let response = send(client, Request::new(head, Body::empty())).await?;
    let codings = content_codings(response.headers());
    if codings != [coding.name()] {
        return Err(format!("coded {codings:?}"));
    }
    let body = response.body.collect_limited(MAX_BODY).await;
    let body = body.map_err(|error| format!("body: {error}"))?;
    let options = DecodeOptions::new();
    let decoder = Decoder::with_dictionary(&codings, &options, &first);
    let mut decoder = decoder.map_err(|error| error.to_string())?;
    // One byte more than there should be, all of which fits into one call.
    let mut text = vec![0; SECOND_TEXT.len() + 1];
    let progress = decoder.decode(&body, &mut text);
    let progress = progress.map_err(|error| error.to_string())?;
    decoder.finish().map_err(|error| error.to_string())?;
    if text[..progress.produced] != *SECOND_TEXT.as_bytes() || body.len() * 10 > text.len() {
        return Err(format!(
            "{} other bytes of {}",
            progress.produced,
            body.len()
        ));
    }
    Ok(())
}

/// Serves the paths on `port`.
pub(crate) async fn server(protocol: &str, port: u16) -> Result<(), String> {
    let server = transport::server(protocol)?
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    let dictionaries = server::Dictionaries::new();
    let first = Dictionary::new(FIRST_TEXT).map_err(|error| error.to_string())?;
    dictionaries.insert(&first);
    let service = Tell(Compress::new(answer).dictionaries(dictionaries));
    eprintln!("compression server on port {port} ({protocol})");
    server
        .serve(Decompress::new(service))
        .await
        .map_err(|error| format!("server failed: {error}"))
}

/// Adds [`CODING_FIELD`] to the responses that a dictionary was used for.
struct Tell<S>(S);

impl<S: Service> Service for Tell<S> {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        let mut response = self.0.call(request).await;
        let codings = content_codings(response.headers());
        if let [coding] = &codings[..]
            && let Some(coding) = DictionaryCoding::from_name(coding)
        {
            let name = HeaderName::from_static(CODING_FIELD);
            let headers = &mut response.head.headers;
            headers.insert(name, coding.to_header_value());
        }
        response
    }
}

async fn answer(request: Request<Body>) -> Response<Body> {
    let path = request
        .head
        .path
        .as_ref()
        .map_or("", |p| p.path())
        .to_owned();
    eprintln!("{} {path} {}", request.method(), request.head.version);
    let mut head = ResponseHead::new(StatusCode::OK);
    for (name, value) in [
        (HeaderName::CONTENT_TYPE, "text/plain"),
        (HeaderName::CACHE_CONTROL, "max-age=3600"),
    ] {
        head.headers.insert(name, HeaderValue::from_static(value));
    }
    match path.as_str() {
        FIRST => {
            if let Ok(value) = UseAsDictionary::new(MATCH).to_header_value() {
                head.headers.insert(dictionary::USE_AS_DICTIONARY, value);
            }
            Response::new(head, Body::from(FIRST_TEXT))
        }
        SECOND => Response::new(head, Body::from(SECOND_TEXT)),
        ECHO => match request.body.collect_limited(MAX_BODY).await {
            Ok(content) => Response::new(head, Body::from(content)),
            Err(error) => {
                eprintln!("cannot read the content: {error}");
                Response::new(ResponseHead::new(StatusCode::BAD_REQUEST), Body::empty())
            }
        },
        _ => Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty()),
    }
}
