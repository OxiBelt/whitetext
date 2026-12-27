//! `server::Compress` with `server::Dictionaries`.

#![cfg(all(feature = "h1", feature = "gzip", feature = "compression-dictionary"))]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;

use whitetext::client::{self, Client};
use whitetext::compression::dictionary::{
    Dictionary, DictionaryCoding, USE_AS_DICTIONARY, UseAsDictionary,
};
use whitetext::compression::negotiate::ResponsePolicy;
use whitetext::compression::{
    ContentCoding, DecodeOptions, Decoder, EncodeOptions, encode_body_with_dictionary,
};
use whitetext::server::{Compress, Dictionaries, Server};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// Version `number` of a text; the versions differ in one line.
fn version(number: usize, lines: usize) -> String {
    let line = |i| match i {
        20 => format!("this is version {number}\n"),
        _ => format!("line {i} is {}\n", i * 7919 % 10_007),
    };
    (0..lines).map(line).collect()
}

const SHORT: usize = 200;
/// More than is encoded at once.
const LONG: usize = 20_000;

/// Serves `/<number>` and `/long/<number>`, each a dictionary for the others
/// of its kind, and `/stream/<number>`, which comes in pieces. The query
/// `cors` allows every origin to read the response.
async fn answer(request: Request<Body>) -> Response<Body> {
    let path = request.head.path.as_ref().unwrap();
    let (kind, number) = path.path().rsplit_once('/').unwrap();
    let number = number.parse().unwrap();
    let mut head = ResponseHead::new(StatusCode::OK);
    let field = UseAsDictionary::new(format!("{kind}/*")).to_header_value();
    for (name, value) in [
        ("content-type", HeaderValue::from_static("text/plain")),
        ("cache-control", HeaderValue::from_static("max-age=60")),
        ("etag", HeaderValue::from_static("\"1\"")),
        ("use-as-dictionary", field.unwrap()),
    ] {
        head.headers.insert(HeaderName::from_static(name), value);
    }
    if path.query() == Some("cors") {
        let name = HeaderName::from_static("access-control-allow-origin");
        head.headers.insert(name, HeaderValue::from_static("*"));
    }
    let body = match kind {
        "/long" => Body::from(version(number, LONG)),
        "/stream" => {
            let (mut sender, body) = Body::channel(1);
            tokio::spawn(async move {
                for piece in version(number, SHORT).into_bytes().chunks(1000) {
                    // The content of an answer to `HEAD` is not read.
                    if sender.send_data(piece.to_vec()).await.is_err() {
                        return;
                    }
                    tokio::task::yield_now().await;
                }
                sender.finish();
            });
            body
        }
        _ => Body::from(version(number, SHORT)),
    };
    Response::new(head, body)
}

/// A server that knows the first version of each text.
async fn spawn(build: fn(Compress<Answer>) -> Compress<Answer>) -> (SocketAddr, Dictionaries) {
    let dictionaries = Dictionaries::new();
    for lines in [SHORT, LONG] {
        dictionaries.insert(&Dictionary::new(version(1, lines)).unwrap());
    }
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let service = Compress::new(Answer).dictionaries(dictionaries.clone());
    tokio::spawn(server.serve(Tell(build(service))));
    (addr, dictionaries)
}

/// Repeats the `Content-Encoding`, which a client that decodes removes, as
/// `x-coding`.
struct Tell(Compress<Answer>);

impl whitetext::server::Service for Tell {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        let mut response = self.0.call(request).await;
        let headers = &mut response.head.headers;
        if let Some(coding) = headers.get(HeaderName::CONTENT_ENCODING).cloned() {
            headers.insert(HeaderName::from_static("x-coding"), coding);
        }
        response
    }
}

struct Answer;

impl whitetext::server::Service for Answer {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        answer(request).await
    }
}

/// The clients of each protocol.
fn clients(build: impl Fn(client::Builder) -> client::Builder) -> Vec<Client> {
    vec![
        build(Client::builder()).build(),
        #[cfg(feature = "h2")]
        build(Client::builder().http2_prior_knowledge(true)).build(),
    ]
}

async fn send(
    client: &Client,
    method: Method,
    addr: SocketAddr,
    path: &str,
    fields: &[(&'static str, &str)],
) -> Response<Body> {
    let uri = Uri::from_bytes(format!("http://{addr}{path}").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(method, uri);
    for &(name, value) in fields {
        let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
        head.headers.insert(HeaderName::from_static(name), value);
    }
    let request = Request::new(head, Body::empty());
    client.request(request).await.unwrap()
}

fn field<'a>(response: &'a Response<Body>, name: &str) -> &'a str {
    let value = response.headers().get(name);
    value.map_or("", |value| value.to_str().unwrap())
}

fn first(lines: usize) -> Dictionary {
    Dictionary::new(version(1, lines)).unwrap()
}

fn available(dictionary: &Dictionary) -> String {
    let value = dictionary.hash().to_header_value();
    value.to_str().unwrap().to_owned()
}

fn decode(content: &[u8], coding: &str, dictionary: &Dictionary) -> Vec<u8> {
    let options = DecodeOptions::new();
    let mut decoder = Decoder::with_dictionary(&[coding], &options, dictionary).unwrap();
    let mut out = vec![0; 1 << 20];
    let (mut taken, mut len) = (0, 0);
    while taken < content.len() {
        let progress = decoder.decode(&content[taken..], &mut out[len..]).unwrap();
        taken += progress.consumed;
        len += progress.produced;
    }
    decoder.finish().unwrap();
    out.truncate(len);
    out
}

/// Each coding, for content that is short, long or comes in pieces.
#[tokio::test]
async fn responses_use_the_dictionary() {
    let (addr, _) = spawn(|service| service).await;
    for client in clients(|builder| builder) {
        for coding in DictionaryCoding::supported() {
            for (path, lines) in [("/2", SHORT), ("/long/2", LONG), ("/stream/2", SHORT)] {
                let dictionary = first(lines);
                let accept = format!("gzip, {coding}");
                let available = available(&dictionary);
                let fields = [
                    ("accept-encoding", accept.as_str()),
                    ("available-dictionary", &available),
                ];
                let response = send(&client, Method::GET, addr, path, &fields).await;
                assert_eq!(field(&response, "content-encoding"), coding.name());
                assert_eq!(field(&response, "etag"), "W/\"1\"");
                let vary: Vec<_> = response.headers().get_all(HeaderName::VARY).collect();
                assert_eq!(vary, ["accept-encoding", "available-dictionary"]);
                let content = response.body.collect().await.unwrap();
                assert!(content.len() < 1000, "{coding} {path}: {}", content.len());
                let decoded = decode(&content, coding.name(), &dictionary);
                assert!(decoded == version(2, lines).as_bytes(), "{coding} {path}");

                let response = send(&client, Method::HEAD, addr, path, &fields).await;
                assert_eq!(field(&response, "content-encoding"), coding.name());
                assert!(response.body.collect().await.unwrap().is_empty());
            }
        }
    }
}

/// The client keeps a version, and gets the next one compressed with it.
#[tokio::test]
async fn with_a_client() {
    let (addr, _) = spawn(|service| service).await;
    for client in clients(|builder| {
        builder
            .decompress(DecodeOptions::new())
            .dictionaries(client::Dictionaries::new())
    }) {
        for (kind, lines) in [("", SHORT), ("/long", LONG)] {
            for number in 1..4 {
                let path = format!("{kind}/{number}");
                let response = send(&client, Method::GET, addr, &path, &[]).await;
                assert!(response.headers().contains(USE_AS_DICTIONARY));
                // The server knows the first version only, which is what the
                // client has for the second.
                if number == 2 {
                    let coding = DictionaryCoding::supported().next().unwrap();
                    assert_eq!(field(&response, "x-coding"), coding.name());
                }
                let content = response.body.collect().await.unwrap();
                assert!(content == version(number, lines).as_bytes(), "{path}");
            }
        }
    }
}

/// Requests whose response is not compressed with a dictionary.
#[tokio::test]
async fn no_dictionary() {
    let (addr, dictionaries) = spawn(|service| service).await;
    assert_eq!(dictionaries.len(), 2);
    let known = available(&first(SHORT));
    let unknown = available(&Dictionary::new("something else").unwrap());
    let client = Client::new();
    let coding = async |path: &str, dictionary: &str, more: &[(&'static str, &str)]| {
        let mut fields = vec![
            ("accept-encoding", "gzip, dcz"),
            ("available-dictionary", dictionary),
        ];
        fields.extend_from_slice(more);
        let response = send(&client, Method::GET, addr, path, &fields).await;
        assert!(field(&response, "content-encoding").len() > 2);
        field(&response, "content-encoding").to_owned()
    };
    assert_eq!(coding("/2", &known, &[]).await, "dcz");
    assert_eq!(coding("/2", &unknown, &[]).await, "gzip");
    assert_eq!(coding("/2", "?1", &[]).await, "gzip");

    // Another origin that may not read the response (RFC 9842 §9.3.3).
    let cross = [
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-mode", "cors"),
        ("origin", "https://a.example"),
    ];
    assert_eq!(coding("/2", &known, &cross).await, "gzip");
    assert_eq!(coding("/2?cors", &known, &cross).await, "dcz");

    assert!(dictionaries.remove(first(SHORT).hash()));
    assert!(!dictionaries.remove(first(SHORT).hash()));
    assert_eq!(coding("/2", &known, &[]).await, "gzip");
    dictionaries.insert(&first(SHORT));
    assert_eq!(coding("/2", &known, &[]).await, "dcz");
}

/// The policy and the levels hold for dictionaries too.
#[tokio::test]
async fn settings() {
    let (addr, _) = spawn(|service| {
        let options = EncodeOptions::new().level(ContentCoding::Zstd, 19).unwrap();
        service
            .policy(ResponsePolicy::new().min_length(100_000))
            .options(options)
    })
    .await;
    // Most of the long text is not in this dictionary, so the level counts.
    let dictionary = first(SHORT);
    let available = available(&dictionary);
    for (path, expected) in [("/2", ""), ("/long/2", "dcz")] {
        let fields = [
            ("accept-encoding", "dcz"),
            ("available-dictionary", available.as_str()),
        ];
        let response = send(&Client::new(), Method::GET, addr, path, &fields).await;
        assert_eq!(field(&response, "content-encoding"), expected);
        if expected == "dcz" {
            let content = response.body.collect().await.unwrap();
            let len = async |level| {
                let options = EncodeOptions::new()
                    .level(ContentCoding::Zstd, level)
                    .unwrap();
                let body = Body::from(version(2, LONG));
                let prepared = dictionary.prepare();
                let body =
                    encode_body_with_dictionary(body, DictionaryCoding::Dcz, &prepared, &options);
                body.unwrap().collect().await.unwrap().len()
            };
            assert_eq!(content.len(), len(19).await);
            assert_ne!(content.len(), len(1).await);
        }
    }
}

#[tokio::test]
async fn bodies() {
    let dictionary = first(SHORT);
    let body = encode_body_with_dictionary(
        Body::from(version(2, SHORT)),
        DictionaryCoding::Dcz,
        &dictionary.prepare(),
        &EncodeOptions::new(),
    );
    let body = body.unwrap();
    // Content in memory is encoded at once.
    let length = body.length().unwrap();
    let content = body.collect().await.unwrap();
    assert_eq!(content.len() as u64, length);
    assert_eq!(
        decode(&content, "dcz", &dictionary),
        version(2, SHORT).as_bytes()
    );
}
