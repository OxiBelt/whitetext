//! Encrypted content (RFC 8188) between the client and the server.

#![cfg(all(feature = "h1", feature = "ece", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use whitetext::client::Client;
use whitetext::encryption::{Decryption, Encryption, EncryptionError, EncryptionKey};
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::ece;
use whitetext::server::{Decrypt, Encrypt, Server, Service};
use whitetext::{
    Body, Error, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead,
    Response, ResponseHead, StatusCode, Uri,
};

fn encryption(id: &str) -> Encryption {
    Encryption::new(provider(), EncryptionKey::new(id, [7; 16]).unwrap())
}

fn decryption() -> Decryption {
    Decryption::new(provider(), [EncryptionKey::new("one", [7; 16]).unwrap()])
}

/// The headers of the requests that the service got.
type Seen = Arc<Mutex<Vec<HeaderMap>>>;

/// Answers with the content of the request, with fields for caches, or as
/// the path says.
fn echo(seen: Seen) -> impl Service {
    move |request: Request<Body>| {
        let seen = Arc::clone(&seen);
        async move {
            seen.lock().unwrap().push(request.head.headers.clone());
            let path = request.head.path.as_ref().unwrap().as_str().to_owned();
            let Ok(mut content) = request.body.collect().await else {
                return Response::new(ResponseHead::new(StatusCode::BAD_REQUEST), Body::empty());
            };
            let mut head = ResponseHead::new(StatusCode::OK);
            let mut set = |name: HeaderName, value: &'static str| {
                head.headers.insert(name, HeaderValue::from_static(value));
            };
            set(HeaderName::ETAG, "\"1\"");
            set(HeaderName::CACHE_CONTROL, "max-age=60");
            if content.is_empty() {
                content.extend_from_slice(b"0123456789");
            }
            match path.as_str() {
                "/to" => {
                    set(HeaderName::LOCATION, "/");
                    head.status = StatusCode::TEMPORARY_REDIRECT;
                }
                "/part" => head.status = StatusCode::PARTIAL_CONTENT,
                "/missing" => head.status = StatusCode::NOT_FOUND,
                _ => {}
            }
            Response::new(head, Body::from(content))
        }
    }
}

/// A server that decrypts requests with key `one` and encrypts responses
/// with the key that the query names, if there is one.
async fn serve(seen: Seen) -> String {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", server.local_addr().unwrap());
    let select = |head: &RequestHead| {
        let path = head.path.as_ref().unwrap().as_str();
        let id = path.split_once('?').map_or("one", |(_, id)| id);
        (id != "plain").then(|| encryption(id))
    };
    let service = Encrypt::new(select, Decrypt::new(decryption(), echo(seen)));
    tokio::spawn(server.serve(service));
    origin
}

fn request(method: Method, uri: &str, content: &'static str) -> Request<Body> {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(method, uri), Body::from(content))
}

fn encryption_error(error: Error) -> EncryptionError {
    match error.into_kind() {
        ErrorKind::Encryption(error) => error,
        other => unreachable!("{other:?}"),
    }
}

#[tokio::test]
async fn both_ways() {
    let origin = serve(Seen::default()).await;
    let client = Client::builder().decrypt(decryption()).build();
    let post = request(Method::POST, &origin, "the secret");
    let post = encryption("one").encrypt_request(post).unwrap();
    let response = client.request(post).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains("content-encoding"));
    assert_eq!(response.headers().get("etag").unwrap(), "W/\"1\"");
    assert_eq!(response.body.collect().await.unwrap(), b"the secret");

    // Content that is not encrypted does not reach the service, and the
    // response says what does.
    let post = request(Method::POST, &origin, "the secret");
    let response = client.request(post).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let accepted = response.headers().get("accept-encoding").unwrap();
    assert_eq!(accepted, "aes128gcm");
    let post = request(Method::POST, &origin, "the secret");
    let post = encryption("other").encrypt_request(post).unwrap();
    let response = client.request(post).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn responses_that_are_not_encrypted() {
    let origin = serve(Seen::default()).await;
    let client = Client::builder().decrypt(decryption()).build();
    let get = |path: &str| client.request(request(Method::GET, &format!("{origin}{path}"), ""));
    let plain = encryption_error(get("/?plain").await.unwrap_err());
    assert_eq!(plain, EncryptionError::NotEncrypted);
    let response = get("/?two").await.unwrap();
    let error = encryption_error(response.body.collect().await.unwrap_err());
    assert_eq!(error, EncryptionError::Coding(ece::Error::UnknownKey));
    // The service makes a part although nobody asked for one.
    let response = get("/part").await.unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let response = get("/missing").await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(response.body.collect().await.unwrap(), b"0123456789");
    let head = request(Method::HEAD, &origin, "");
    let response = client.request(head).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn ranges() {
    let seen = Seen::default();
    let origin = serve(Arc::clone(&seen)).await;
    let client = Client::builder().decrypt(decryption()).build();
    let mut get = request(Method::GET, &origin, "");
    let range = HeaderValue::from_static("bytes=0-1");
    get.headers_mut().insert(HeaderName::RANGE, range);
    let tag = HeaderValue::from_static("\"1\"");
    get.headers_mut().insert(HeaderName::IF_RANGE, tag);
    let response = client.request(get).await.unwrap();
    // As it came: the client did not ask for encrypted content.
    let coding = response.headers().get("content-encoding").unwrap();
    assert_eq!(coding, "aes128gcm");
    let decrypted = decryption().decrypt_response(&Method::GET, response);
    let content = decrypted.unwrap().body.collect().await.unwrap();
    assert_eq!(content, b"0123456789");
    let seen = seen.lock().unwrap();
    for name in ["range", "if-range", "accept-encoding"] {
        assert!(!seen[0].contains(name), "{name}");
    }
}

#[tokio::test]
async fn accept_encoding() {
    let seen = Seen::default();
    let origin = serve(Arc::clone(&seen)).await;
    let client = Client::builder().decrypt(decryption()).build();
    for given in [None, Some("x, AES128GCM;q=1"), Some("x")] {
        let mut get = request(Method::GET, &origin, "");
        if let Some(given) = given {
            let given = HeaderValue::from_static(given);
            get.headers_mut().insert(HeaderName::ACCEPT_ENCODING, given);
        }
        client.request(get).await.unwrap();
        let seen = seen.lock().unwrap().pop().unwrap();
        let lines: Vec<_> = seen.get_all("accept-encoding").collect();
        match given {
            None => assert_eq!(lines, ["aes128gcm"]),
            Some("x") => assert_eq!(lines, ["x", "aes128gcm"]),
            Some(given) => assert_eq!(lines, [given]),
        }
    }
}

#[cfg(all(feature = "redirect", feature = "cache"))]
#[tokio::test]
async fn redirects_and_the_cache() {
    use whitetext::client::MemoryCache;
    let seen = Seen::default();
    let origin = serve(Arc::clone(&seen)).await;
    let client = Client::builder()
        .decrypt(decryption())
        .cache(MemoryCache::new(1 << 20))
        .build();
    for _ in 0..2 {
        let get = request(Method::GET, &format!("{origin}/to"), "");
        let response = client.request(get).await.unwrap();
        assert_eq!(response.body.collect().await.unwrap(), b"0123456789");
    }
    // The second response came from the cache, which has it encrypted.
    let requests = seen.lock().unwrap().len();
    assert!(requests < 4, "{requests}");
}

#[cfg(feature = "gzip")]
#[tokio::test]
async fn compressed_first() {
    let client = Client::builder().decrypt(decryption()).build();
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", server.local_addr().unwrap());
    let long = "the same again, ".repeat(1000);
    let content = long.clone();
    let inner = whitetext::server::Compress::new(move |_request: Request<Body>| {
        let content = content.clone();
        async move {
            let mut head = ResponseHead::new(StatusCode::OK);
            head.headers.insert(
                HeaderName::CONTENT_TYPE,
                HeaderValue::from_static("text/plain"),
            );
            Response::new(head, Body::from(content))
        }
    });
    let service = Encrypt::new(|_: &RequestHead| Some(encryption("one")), inner);
    tokio::spawn(server.serve(service));
    let response = client
        .request(request(Method::GET, &origin, ""))
        .await
        .unwrap();
    let length = response.headers().get("content-length");
    assert!(length.is_none(), "{length:?}");
    assert_eq!(response.body.collect().await.unwrap(), long.as_bytes());
    // With an `Accept-Encoding` of the caller, only the encryption goes.
    let mut get = request(Method::GET, &origin, "");
    let gzip = HeaderValue::from_static("gzip");
    get.headers_mut().insert(HeaderName::ACCEPT_ENCODING, gzip);
    let response = client.request(get).await.unwrap();
    assert_eq!(response.headers().get("content-encoding").unwrap(), "gzip");
    assert!(response.body.collect().await.unwrap().len() < long.len() / 10);
}
