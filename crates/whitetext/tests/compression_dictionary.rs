//! `client::Dictionaries` against a server that knows one dictionary.

#![cfg(all(feature = "h1", feature = "gzip", feature = "compression-dictionary"))]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use whitetext::client::{Builder, Client, Dictionaries, MemoryCache};
use whitetext::compression::dictionary::{
    Dictionary, DictionaryCoding, Offer, USE_AS_DICTIONARY, UseAsDictionary, encoded_with, vary,
};
use whitetext::compression::{
    ContentCoding, DecodeError, DecodeOptions, EncodeOptions, encode_body,
};
use whitetext::server::Server;
use whitetext::{
    Body, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Response,
    ResponseHead, StatusCode, Uri,
};

/// [`new`] with [`old`] as the dictionary, from the reference encoders of
/// Shared Brotli and Zstandard.
const BROTLI_DELTA: &[u8] = &[
    0x1b, 0x88, 0x04, 0xe0, 0xa5, 0x41, 0xc2, 0xd8, 0xee, 0x34, 0x04, 0x92, 0x10, 0xc6, 0x98, 0x1a,
    0xbd, 0x9e, 0xaf, 0x1c, 0xc4, 0xf1, 0xfe, 0xf7, 0x01,
];
const DELTA: &[u8] = &[
    0x28, 0xb5, 0x2f, 0xfd, 0x60, 0x89, 0x03, 0xbd, 0x00, 0x00, 0x58, 0x6c, 0x61, 0x20, 0x6e, 0x65,
    0x77, 0x20, 0x6c, 0x69, 0x6e, 0x65, 0x02, 0x00, 0x42, 0x18, 0xc9, 0x15, 0xda, 0x08, 0xa4, 0xca,
    0x57,
];

/// The dictionary codings of the build.
const CODINGS: &str = if cfg!(feature = "brotli") {
    "dcb, dcz"
} else {
    "dcz"
};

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

/// The requests that a server got: the path, `Available-Dictionary` or
/// `-`, and `Accept-Encoding` or `-`.
type Log = Arc<Mutex<Vec<String>>>;

/// A dictionary that takes many steps to decode.
fn large() -> String {
    (0..100_000).map(|i| format!("line {i}\n")).collect()
}

/// Serves these paths:
///
/// - `/v1`: a dictionary for `/v*`, with a coding if the query is `gzip` or
///   `large`, which is [`large`].
/// - `/v2`: content that is encoded with the dictionary for who has it, as
///   `dcz` if the query is that, and else in the coding that the client wants
///   most. With the query `wrong`, that is for another dictionary, and with
///   `compress`, in a coding that there is no decoder for, next to a cookie.
/// - `/v3`: the same, but only `POST` gets it encoded.
async fn spawn() -> (SocketAddr, Log) {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let log = Log::default();
    let service_log = log.clone();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let log = service_log.clone();
        async move { serve(&request.head, &log) }
    }));
    (addr, log)
}

fn serve(request: &RequestHead, log: &Log) -> Response<Body> {
    let path = request.path.as_ref().unwrap();
    let field = |name| {
        let value = request.headers.get(name);
        value
            .map_or("-", |v: &HeaderValue| v.to_str().unwrap())
            .to_owned()
    };
    log.lock().unwrap().push(format!(
        "{} {} {}",
        path.as_str(),
        field("available-dictionary"),
        field("accept-encoding"),
    ));
    let mut head = ResponseHead::new(StatusCode::OK);
    let control = HeaderValue::from_static("max-age=100");
    head.headers.insert(HeaderName::CACHE_CONTROL, control);
    if path.path() == "/v1" {
        let field = UseAsDictionary::new("/v*").id("first").to_header_value();
        head.headers.insert(USE_AS_DICTIONARY, field.unwrap());
        let mut body = match path.query() {
            Some("large") => Body::from(large().into_bytes()),
            _ => Body::from(old().into_bytes()),
        };
        if matches!(path.query(), Some("gzip" | "large")) {
            let gzip = HeaderValue::from_static("gzip");
            head.headers.insert(HeaderName::CONTENT_ENCODING, gzip);
            body = encode_body(body, ContentCoding::Gzip, &EncodeOptions::new()).unwrap();
        }
        return Response::new(head, body);
    }
    if path.path() == "/v3" && request.method == Method::GET {
        return Response::new(head, Body::from(new().into_bytes()));
    }
    let dictionary = Dictionary::new(old()).unwrap();
    vary(&mut head.headers);
    match Offer::from_headers(&request.headers) {
        Some(offer) if offer.hash == dictionary.hash() => {
            assert_eq!(offer.id, "first");
            let coding = match path.query() {
                Some("dcz") => DictionaryCoding::Dcz,
                _ => offer.codings[0],
            };
            encoded_with(&mut head.headers, coding);
            if path.query() == Some("compress") {
                let codings = format!("compress, {coding}").into_bytes();
                let codings = HeaderValue::from_vec(codings).unwrap();
                head.headers.insert(HeaderName::CONTENT_ENCODING, codings);
                let cookie = HeaderValue::from_static("a=b");
                head.headers.insert(HeaderName::SET_COOKIE, cookie);
            }
            let hash = match path.query() {
                Some("wrong") => Dictionary::new(b"another one").unwrap().hash(),
                _ => dictionary.hash(),
            };
            let mut content = coding.header(hash);
            content.extend_from_slice(match coding {
                DictionaryCoding::Dcb => BROTLI_DELTA,
                _ => DELTA,
            });
            Response::new(head, Body::from(content))
        }
        _ => Response::new(head, Body::from(new().into_bytes())),
    }
}

/// The clients of each protocol, with dictionaries of their own.
fn clients(build: impl Fn(Builder) -> Builder) -> Vec<Client> {
    let build = |builder: Builder| build(builder.dictionaries(Dictionaries::new())).build();
    vec![
        build(Client::builder()),
        #[cfg(feature = "h2")]
        build(Client::builder().http2_prior_knowledge(true)),
    ]
}

async fn get(client: &Client, addr: SocketAddr, path: &str, fields: HeaderMap) -> Response<Body> {
    let uri = Uri::from_bytes(format!("http://{addr}{path}").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    head.headers = fields;
    client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap()
}

async fn text(client: &Client, addr: SocketAddr, path: &str) -> String {
    let response = get(client, addr, path, HeaderMap::new()).await;
    assert!(response.headers().get("content-encoding").is_none());
    String::from_utf8(response.body.collect().await.unwrap()).unwrap()
}

fn hash() -> String {
    let hash = Dictionary::new(old()).unwrap().hash();
    hash.to_header_value().to_str().unwrap().to_owned()
}

fn taken(log: &Log) -> Vec<String> {
    std::mem::take(&mut log.lock().unwrap())
}

#[tokio::test]
async fn a_dictionary_is_kept_and_used() {
    let (addr, log) = spawn().await;
    for client in clients(|builder| builder) {
        assert_eq!(text(&client, addr, "/v2").await, new());
        assert_eq!(text(&client, addr, "/v1").await, old());
        assert_eq!(text(&client, addr, "/v2").await, new());
        assert_eq!(text(&client, addr, "/v2?dcz").await, new());
        assert_eq!(text(&client, addr, "/other").await, new());
        let expected = [
            "/v2 - -".to_owned(),
            "/v1 - -".to_owned(),
            format!("/v2 {} {CODINGS}", hash()),
            format!("/v2?dcz {} {CODINGS}", hash()),
            "/other - -".to_owned(),
        ];
        assert_eq!(taken(&log), expected);
    }
}

/// The dictionary is the content without its codings, and other codings go
/// on working next to it.
#[tokio::test]
async fn with_other_codings() {
    let (addr, log) = spawn().await;
    for client in clients(|builder| builder.decompress(DecodeOptions::new())) {
        assert_eq!(text(&client, addr, "/v1?gzip").await, old());
        assert_eq!(text(&client, addr, "/v2").await, new());
        let requests = taken(&log);
        let codings = requests[0].strip_prefix("/v1?gzip - ").unwrap();
        assert_eq!(requests[1], format!("/v2 {} {codings}, {CODINGS}", hash()));
    }
}

#[tokio::test]
async fn with_a_cache() {
    let (addr, log) = spawn().await;
    for client in clients(|builder| builder.cache(MemoryCache::new(1 << 20))) {
        assert_eq!(text(&client, addr, "/v1").await, old());
        for _ in 0..2 {
            assert_eq!(text(&client, addr, "/v2").await, new());
        }
        assert_eq!(taken(&log).len(), 2);
    }
}

#[tokio::test]
async fn content_for_another_dictionary() {
    let (addr, _) = spawn().await;
    for client in clients(|builder| builder) {
        text(&client, addr, "/v1").await;
        let response = get(&client, addr, "/v2?wrong", HeaderMap::new()).await;
        let error = response.body.collect().await.unwrap_err();
        assert!(matches!(
            error.kind(),
            ErrorKind::ContentCoding(DecodeError::OtherDictionary)
        ));
    }
}

/// Such content does not reach the cache, encoded as it is.
#[tokio::test]
async fn content_in_an_unknown_coding() {
    let (addr, log) = spawn().await;
    for client in clients(|builder| builder.cache(MemoryCache::new(1 << 20))) {
        text(&client, addr, "/v1").await;
        for _ in 0..2 {
            let response = get(&client, addr, "/v2?compress", HeaderMap::new()).await;
            let error = response.body.collect().await.unwrap_err();
            assert!(matches!(
                error.kind(),
                ErrorKind::ContentCoding(DecodeError::Unsupported(coding))
                    if coding.name() == "compress"
            ));
        }
        assert_eq!(taken(&log).len(), 3);
    }
}

/// The rest of such a response counts: its cookies, and that an unsafe method
/// invalidates what the cache has for the target.
#[cfg(feature = "cookie")]
#[tokio::test]
async fn the_head_of_content_in_an_unknown_coding() {
    let (addr, log) = spawn().await;
    let jars = Mutex::new(Vec::new());
    let clients = clients(|builder| {
        let jar = whitetext::client::CookieJar::new();
        jars.lock().unwrap().push(jar.clone());
        builder.cache(MemoryCache::new(1 << 20)).cookie_jar(jar)
    });
    for (client, jar) in clients.iter().zip(jars.into_inner().unwrap()) {
        text(client, addr, "/v1").await;
        for _ in 0..2 {
            assert_eq!(text(client, addr, "/v3?compress").await, new());
        }
        assert_eq!(taken(&log).len(), 2);
        let uri = Uri::from_bytes(format!("http://{addr}/v3?compress").as_bytes()).unwrap();
        let head = RequestHead::from_uri(Method::POST, uri.clone());
        let request = Request::new(head, Body::empty());
        let response = client.request(request).await.unwrap();
        assert!(response.body.collect().await.is_err());
        assert_eq!(text(client, addr, "/v3?compress").await, new());
        assert_eq!(taken(&log).len(), 2);
        assert_eq!(jar.lock().len(), 1);
    }
}

/// A read that is cancelled while the dictionary is decoded loses nothing.
#[tokio::test]
async fn cancelled_reads() {
    let (addr, log) = spawn().await;
    for client in clients(|builder| builder) {
        let mut body = get(&client, addr, "/v1?large", HeaderMap::new()).await.body;
        loop {
            let frame = tokio::select! {
                biased;
                frame = body.frame() => frame,
                () = tokio::task::yield_now() => continue,
            };
            match frame {
                Some(frame) => drop(frame.unwrap()),
                None => break,
            }
        }
        assert_eq!(text(&client, addr, "/v2").await, new());
        let hash = Dictionary::new(large()).unwrap().hash();
        let hash = hash.to_header_value();
        assert!(taken(&log)[1].contains(hash.to_str().unwrap()));
    }
}

/// Requests that say themselves what they want, and dictionaries that are
/// not read to the end, too large or of another origin.
#[tokio::test]
async fn no_dictionary() {
    let (addr, log) = spawn().await;
    for client in clients(|builder| builder) {
        drop(get(&client, addr, "/v1", HeaderMap::new()).await);
        text(&client, addr, "/v2").await;
        text(&client, addr, "/v1").await;
        for (name, value) in [("accept-encoding", "br"), ("range", "bytes=0-9")] {
            let mut fields = HeaderMap::new();
            let name = HeaderName::from_static(name);
            fields.insert(name, HeaderValue::from_static(value));
            get(&client, addr, "/v2", fields).await;
        }
        let requests = taken(&log);
        assert!(
            requests.iter().all(|line| line.contains(" - ")),
            "{requests:?}"
        );
    }

    let (other, log) = spawn().await;
    for client in clients(|builder| builder) {
        text(&client, addr, "/v1").await;
        text(&client, other, "/v2").await;
        assert_eq!(taken(&log), ["/v2 - -"]);
    }

    let small = Dictionaries::with_limits(1 << 20, old().len() - 1);
    let client = Client::builder().dictionaries(small.clone()).build();
    assert_eq!(text(&client, addr, "/v1").await, old());
    assert!(small.lock().is_empty());
}
