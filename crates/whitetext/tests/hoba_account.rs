//! The registration of HOBA keys, fresh challenges and logging out (RFC 7486
//! §6) between the client and `server::HobaEndpoints`.

#![cfg(all(feature = "h1", feature = "hoba", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used)]

mod hoba_key;

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Arc, Mutex};

use whitetext::client::{Client, HobaAuthenticator, ProtectionSpace};
use whitetext::security::crypto::VerifyingKey;
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::hoba::{
    HOBAREG, HobaChallenge, Hobareg, KidType, MAX_REGISTRATION_LEN, Registration, hashed_kid,
};
use whitetext::server::{
    HobaChallenges, HobaEndpoints, HobaRegistration, RequireHoba, Server, Service,
};
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// The keys that a server knows, with the names of their devices.
type Keys = Arc<Mutex<HashMap<String, (String, Arc<dyn VerifyingKey>)>>>;

/// A server that takes the keys that clients register, and answers with the
/// path and the name of the device.
fn service(origin: &str, keys: Keys) -> HobaEndpoints<impl Register, impl Service> {
    let challenges = HobaChallenges::new(provider(), &[5; 32], origin).unwrap();
    let challenges = Arc::new(challenges);
    let known = Arc::clone(&keys);
    let inner = RequireHoba::new(
        Arc::clone(&challenges),
        move |kid: &str| known.lock().unwrap().get(kid).cloned(),
        |request: Request<Body>, device: String| async move {
            let path = request.head.path.as_ref().unwrap().as_str();
            let content = format!("{device} {path}");
            Response::new(ResponseHead::new(StatusCode::OK), Body::from(content))
        },
    );
    let register = move |request: Request<Body>, new: HobaRegistration| {
        assert!(request.body.is_empty());
        let device = new.device.unwrap_or_default();
        let answer = match keys.lock().unwrap().entry(new.kid) {
            Entry::Vacant(entry) => {
                entry.insert((device, new.key));
                (StatusCode::CREATED, Hobareg::RegOk)
            }
            Entry::Occupied(_) => (StatusCode::CONFLICT, Hobareg::RegInWork),
        };
        async move {
            let mut head = ResponseHead::new(answer.0);
            let value = HeaderValue::from_static(answer.1.as_str());
            head.headers.insert(HOBAREG, value);
            Response::new(head, Body::empty())
        }
    };
    HobaEndpoints::new(provider(), challenges, register, inner)
}

/// What answers a registration.
trait Register: whitetext::server::AuthenticatedService<HobaRegistration> {}
impl<T: whitetext::server::AuthenticatedService<HobaRegistration>> Register for T {}

/// Serves on loopback, taking cleartext for TLS.
async fn serve() -> String {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", server.local_addr().unwrap());
    let service = service(&origin, Keys::default()).secure_if(|_| true);
    tokio::spawn(server.serve(service));
    origin
}

fn registration() -> Registration {
    Registration::new(&*hoba_key::key().verifying_key()).unwrap()
}

#[tokio::test]
async fn a_new_client() {
    let origin = serve().await;
    let space = ProtectionSpace::new(&origin).unwrap();
    let key = hoba_key::key();
    let kid = hashed_kid(provider(), &*key.verifying_key()).unwrap();
    let authenticator = || {
        HobaAuthenticator::new(provider(), space.clone(), hoba_key::key())
            .unwrap()
            .allow_insecure_http(true)
    };
    let client = Client::builder().authenticator(authenticator()).build();
    let response = client.get(&origin).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let registration = registration().with_device("laptop").unwrap();
    let response = client.hoba_register(&origin, &registration).await.unwrap();
    let state = Hobareg::of_response(response.status(), response.headers());
    assert_eq!(state, Some(Hobareg::RegOk));
    let response = client.get(&origin).await.unwrap();
    assert_eq!(response.body.collect().await.unwrap(), b"laptop /");
    // Another key does not take the place of this one.
    let again = registration.with_kid(KidType::String, &kid).unwrap();
    let response = client.hoba_register(&origin, &again).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let state = Hobareg::of_response(response.status(), response.headers());
    assert_eq!(state, None);

    // A challenge before the request needs it.
    let challenge = client.hoba_challenge(&origin).await.unwrap().unwrap();
    let challenge = HobaChallenge::with_challenge(&challenge, 0).unwrap();
    let credentials = authenticator().answer(&challenge).unwrap();
    let uri = Uri::from_bytes(origin.as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    let value = credentials.to_header_value();
    head.headers.insert(HeaderName::AUTHORIZATION, value);
    let anonymous = Client::new();
    let response = anonymous.request(Request::new(head, Body::empty())).await;
    assert_eq!(response.unwrap().status(), StatusCode::OK);

    let response = client.hoba_logout(&origin).await.unwrap();
    let content = response.body.collect().await.unwrap();
    assert_eq!(content, b"laptop /.well-known/hoba/logout");
    let response = anonymous.hoba_logout(&origin).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

fn request(method: Method, path: &str, content: impl Into<Body>) -> Request<Body> {
    let uri = Uri::from_bytes(format!("http://example.com{path}").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(method, uri);
    let form = HeaderValue::from_static("application/x-www-form-urlencoded; charset=utf-8");
    head.headers.insert(HeaderName::CONTENT_TYPE, form);
    Request::new(head, content.into())
}

#[tokio::test]
async fn endpoints() {
    let keys = Keys::default();
    let origin = "http://example.com:80";
    let secure = service(origin, Arc::clone(&keys)).secure_if(|_| true);
    let service = service(origin, Arc::clone(&keys));
    let (register, getchal) = ("/.well-known/hoba/register", "/.well-known/hoba/getchal");
    for path in [register, getchal, "/.well-known/hoba/logout"] {
        let response = service.call(request(Method::POST, path, "")).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }
    // Others are for the service.
    let response = service.call(request(Method::GET, "/", "")).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    for path in [register, getchal] {
        let response = secure.call(request(Method::GET, path, "")).await;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.headers().get("allow").unwrap(), "POST");
    }
    let mut seen = Vec::new();
    for _ in 0..2 {
        let response = secure.call(request(Method::POST, getchal, "")).await;
        let no_store = response.headers().get("cache-control").unwrap();
        assert_eq!(no_store, "no-store");
        seen.push(response.body.collect().await.unwrap());
    }
    assert_ne!(seen[0], seen[1]);

    let good = registration().encode();
    let wrong_kid = registration().with_kid(KidType::HashedKey, "AAAA");
    let wrong_kid = wrong_kid.unwrap().encode();
    let no_key = "pub=-----BEGIN+PUBLIC+KEY-----%0AAAEC%0A-----END+PUBLIC+KEY-----";
    for (form, status) in [
        ("", StatusCode::BAD_REQUEST),
        (no_key, StatusCode::BAD_REQUEST),
        (&wrong_kid, StatusCode::BAD_REQUEST),
        (&format!("{good}&kidtype=9"), StatusCode::BAD_REQUEST),
        (
            &"a".repeat(MAX_REGISTRATION_LEN + 1),
            StatusCode::CONTENT_TOO_LARGE,
        ),
        (&good, StatusCode::CREATED),
    ] {
        assert!(keys.lock().unwrap().is_empty());
        let request = request(Method::POST, register, form.to_owned());
        assert_eq!(secure.call(request).await.status(), status, "{form:.40}");
    }
    let mut json = request(Method::POST, register, good);
    let value = HeaderValue::from_static("application/json");
    json.headers_mut().insert(HeaderName::CONTENT_TYPE, value);
    let status = secure.call(json).await.status();
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn never_in_cleartext() {
    let client = Client::new();
    let refused = client.hoba_challenge("http://example.com").await;
    let refused = refused.unwrap_err();
    assert!(matches!(refused.kind(), ErrorKind::InsecureCredentials));
    let refused = client.hoba_logout("http://example.com/path").await;
    assert!(matches!(refused.unwrap_err().kind(), ErrorKind::InvalidUri));
    // Nor after a redirect.
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", server.local_addr().unwrap());
    tokio::spawn(server.serve(|_: Request<Body>| async {
        let mut head = ResponseHead::new(StatusCode::TEMPORARY_REDIRECT);
        let to = HeaderValue::from_static("http://example.com/register");
        head.headers.insert(HeaderName::LOCATION, to);
        Response::new(head, Body::empty())
    }));
    let response = client.hoba_register(&origin, &registration()).await;
    let status = response.unwrap().status();
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(client.hoba_challenge(&origin).await.unwrap(), None);
}
