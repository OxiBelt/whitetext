//! The `Concealed` authentication scheme (RFC 9729) between the client and
//! the server, over HTTP/1.1 and HTTP/2, and with a reverse proxy between
//! them.

#![cfg(all(feature = "h1", feature = "concealed", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used)]

mod tls_support;

use std::sync::{Arc, Mutex};

use tls_support::Pki;
use tokio::net::{TcpListener, TcpStream};
use whitetext::client::{Builder, Client, ConcealedKeys, ProtectionSpace};
use whitetext::security::concealed::{
    Algorithm, CONCEALED_AUTH_EXPORT, ClientKey, EXPORT_LEN, Export, MAX_FIELD_LEN, Proof,
    PublicKey,
};
use whitetext::security::crypto::PrivateKeyFormat;
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::server::{AcceptConcealed, ForwardConcealed, Server, Service};
use whitetext::{
    Authority, Body, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead,
    Response, ResponseHead, Scheme, StatusCode, Uri,
};

/// A key of the client that the server knows by `id`, made of `seed`.
fn key(id: &str, seed: u8) -> ClientKey {
    let algorithm = Algorithm::Ed25519;
    let key = provider()
        .signature(algorithm.signature_algorithm())
        .unwrap()
        .signing_key(PrivateKeyFormat::Raw, &[seed; 32])
        .unwrap();
    ClientKey::new(id, algorithm, key).unwrap()
}

/// The server knows `alice` and `bob`.
async fn lookup(proof: Proof) -> Option<(Arc<PublicKey>, String)> {
    let seed = match proof.key_id() {
        b"alice" => 1,
        b"bob" => 2,
        _ => return None,
    };
    let name = String::from_utf8_lossy(proof.key_id());
    let realm = String::from_utf8_lossy(proof.realm());
    let user = format!("{name}@{realm}");
    Some((Arc::new(key("id", seed).public_key().unwrap()), user))
}

/// The headers that a service got.
type Seen = Arc<Mutex<Vec<HeaderMap>>>;

/// Answers 200 with the user, or 404, and keeps the headers in `seen`.
fn service(seen: &Seen, behind_frontend: bool) -> impl Service {
    let seen = Arc::clone(seen);
    let answer = move |request: Request<Body>, user: Option<String>| {
        seen.lock().unwrap().push(request.head.headers);
        async move {
            match user {
                Some(user) => Response::new(ResponseHead::new(StatusCode::OK), Body::from(user)),
                None => Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty()),
            }
        }
    };
    AcceptConcealed::new(lookup, answer).behind_frontend(behind_frontend)
}

fn last(seen: &Seen) -> HeaderMap {
    seen.lock().unwrap().pop().unwrap()
}

/// Serves `service` over TLS, and returns the origin. It names the address,
/// because Windows takes seconds to find that `localhost` is not `::1`.
async fn start_tls(service: impl Service) -> String {
    let server = Server::builder().tls(Pki::new().server_config());
    #[cfg(feature = "extended-connect")]
    let server = server.extended_connect(true);
    let server = server.bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(server.serve(service));
    format!("https://127.0.0.1:{port}")
}

/// Serves `service` in cleartext, and returns the authority.
async fn start(service: impl Service) -> String {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let authority = server.local_addr().unwrap().to_string();
    tokio::spawn(server.serve(service));
    authority
}

/// Clients over HTTP/1.1 and HTTP/2.
fn builders() -> Vec<fn() -> Builder> {
    vec![
        #[cfg(feature = "h2")]
        || tls_builder().https_http2(false),
        tls_builder,
    ]
}

fn tls_builder() -> Builder {
    Client::builder().tls(Pki::new().client_config(&[]))
}

fn with_key(origin: &str, key: ClientKey) -> ConcealedKeys {
    let space = ProtectionSpace::new(origin).unwrap();
    ConcealedKeys::new().with_key(space, key).unwrap()
}

fn get(uri: &str, fields: &[(HeaderName, &[u8])]) -> Request<Body> {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    for (name, value) in fields {
        let value = HeaderValue::from_bytes(value).unwrap();
        head.headers.append(name.clone(), value);
    }
    Request::new(head, Body::empty())
}

/// What the server says to `request`: the user, or nothing for 404.
async fn ask(client: &Client, request: Request<Body>) -> String {
    let response = client.request(request).await.unwrap();
    let known = response.status() == StatusCode::OK;
    let text = String::from_utf8(response.body.collect().await.unwrap()).unwrap();
    assert_eq!(known, !text.is_empty());
    text
}

fn authorization(headers: &HeaderMap) -> Vec<&[u8]> {
    let values = headers.get_all(HeaderName::AUTHORIZATION);
    values.map(HeaderValue::as_bytes).collect()
}

#[tokio::test]
async fn known_and_unknown_clients() {
    let seen = Seen::default();
    let origin = start_tls(service(&seen, false)).await;
    for builder in builders() {
        let ask = async |keys| {
            let client = builder().concealed(keys).build();
            ask(&client, get(&origin, &[])).await
        };
        assert_eq!(ask(with_key(&origin, key("alice", 1))).await, "alice@");
        assert_eq!(authorization(&last(&seen)).len(), 1);
        assert_eq!(ask(with_key(&origin, key("bob", 2))).await, "bob@");
        seen.lock().unwrap().clear();

        // What the server refuses, the service does not see: the key of
        // another, an unknown ID, no key.
        for keys in [
            with_key(&origin, key("alice", 2)),
            with_key(&origin, key("carol", 1)),
            ConcealedKeys::new(),
        ] {
            assert_eq!(ask(keys).await, "");
            assert_eq!(authorization(&last(&seen)).len(), 0);
        }

        // A realm of the client's configuration, and no key for others.
        let space = ProtectionSpace::new(&origin).unwrap().with_realm("wing");
        let keys = with_key("https://localhost:1", key("bob", 2));
        let keys = keys.with_key(space, key("alice", 1)).unwrap();
        assert_eq!(ask(keys).await, "alice@wing");
        let other = with_key("https://localhost:1", key("alice", 1));
        assert_eq!(ask(other).await, "");
        seen.lock().unwrap().clear();
    }
}

/// The credentials are the same for each request on a connection, and for
/// no other connection.
#[tokio::test]
async fn one_proof_for_each_connection() {
    let seen = Seen::default();
    let origin = start_tls(service(&seen, false)).await;
    for builder in builders() {
        let keys = with_key(&origin, key("alice", 1));
        let client = builder().concealed(keys.clone()).build();
        let mut values = Vec::new();
        for path in ["/a", "/b", "/c"] {
            let uri = format!("{origin}{path}");
            assert_eq!(ask(&client, get(&uri, &[])).await, "alice@");
            values.push(authorization(&last(&seen))[0].to_vec());
        }
        assert!(values.iter().all(|value| *value == values[0]));

        let other = builder().concealed(keys).build();
        assert_eq!(ask(&other, get(&origin, &[])).await, "alice@");
        assert_ne!(authorization(&last(&seen))[0], values[0]);

        // Who saw it cannot use it. The client adds none to a request that
        // has one.
        let stolen = [(HeaderName::AUTHORIZATION, &values[0][..])];
        for thief in [builder().build(), other] {
            assert_eq!(ask(&thief, get(&origin, &stolen)).await, "");
            assert_eq!(authorization(&last(&seen)).len(), 0);
        }
    }
}

#[tokio::test]
async fn other_and_malformed_credentials() {
    let seen = Seen::default();
    let origin = start_tls(service(&seen, false)).await;
    for builder in builders() {
        let client = builder()
            .concealed(with_key(&origin, key("alice", 1)))
            .build();
        for (value, kept) in [
            (&b"Basic dGVzdDp0ZXN0"[..], 1),
            (b"concealed", 0),
            (b"CONCEALED k=YWxpY2U, k=YWxpY2U", 0),
            (b"Concealed \xff", 0),
            (b"ConcealedNot k=YWxpY2U", 1),
        ] {
            let fields = [(HeaderName::AUTHORIZATION, value)];
            assert_eq!(ask(&client, get(&origin, &fields)).await, "");
            assert_eq!(authorization(&last(&seen)).len(), kept);
        }
    }
}

/// The host is taken as the request writes it.
#[tokio::test]
async fn hosts_in_any_case() {
    let seen = Seen::default();
    let origin = start_tls(service(&seen, false)).await;
    let origin = origin.replace("127.0.0.1", "localhost");
    for builder in builders() {
        let client = builder()
            .concealed(with_key(&origin, key("alice", 1)))
            .build();
        for host in ["LOCALHOST", "localhost", "LocalHost"] {
            let uri = origin.replace("localhost", host);
            assert_eq!(ask(&client, get(&uri, &[])).await, "alice@");
            // The caller may set the field too.
            let host = Uri::from_bytes(origin.as_bytes()).unwrap();
            let host = host.authority().unwrap().to_string();
            let fields = [(HeaderName::HOST, host.as_bytes())];
            assert_eq!(ask(&client, get(&uri, &fields)).await, "alice@");
        }
    }
}

/// Requests that move to another connection, also those that find out only
/// when they are sent that theirs is gone, get the credentials of the new
/// one.
#[tokio::test]
async fn connections_that_go_away() {
    let seen = Seen::default();
    let origin = start_tls(service(&seen, false)).await;
    let server = origin.replace("https://", "");
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", relay.local_addr().unwrap());
    let (cut, _) = tokio::sync::broadcast::channel::<()>(1);
    let cutter = cut.clone();
    tokio::spawn(async move {
        loop {
            let (mut client, _) = relay.accept().await.unwrap();
            let mut server = TcpStream::connect(&server).await.unwrap();
            let mut cut = cutter.subscribe();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                    _ = cut.recv() => {}
                }
            });
        }
    });
    for (number, builder) in builders().into_iter().enumerate() {
        let client = builder()
            .concealed(with_key(&origin, key("alice", 1)))
            .build();
        let mut values = Vec::new();
        for _ in 0..20 {
            let mut response = client.request(get(&origin, &[])).await;
            if let Err(error) = &response {
                // The client itself sends a request again only in HTTP/1.1.
                let kind = error.kind();
                let gone = matches!(kind, ErrorKind::Io(_) | ErrorKind::ConnectionClosed);
                assert!(gone, "{error}");
                assert!(cfg!(feature = "h2") && number == 1);
                response = client.request(get(&origin, &[])).await;
            }
            let body = response.unwrap().body.collect().await.unwrap();
            assert_eq!(body, b"alice@");
            let value = authorization(&last(&seen))[0].to_vec();
            assert!(!values.contains(&value));
            values.push(value);
            cut.send(()).unwrap();
        }
    }
}

/// A reverse proxy that ends the TLS connections, in front of the server
/// that knows the keys.
#[tokio::test]
async fn behind_a_frontend() {
    frontend(Client::new()).await;
    #[cfg(feature = "h2")]
    frontend(Client::builder().http2_prior_knowledge(true).build()).await;
}

async fn frontend(client: Client) {
    let seen = Seen::default();
    let backend = start(service(&seen, true)).await;
    let forward = {
        let backend = backend.clone();
        move |mut request: Request<Body>| {
            let client = client.clone();
            request.head.scheme = Some(Scheme::HTTP);
            request.head.authority = Some(Authority::from_bytes(backend.as_bytes()).unwrap());
            request.head.headers.remove(HeaderName::HOST);
            async move { client.request(request).await.unwrap() }
        }
    };
    let origin = start_tls(ForwardConcealed::new(forward)).await;
    let forged = Export::new([7; EXPORT_LEN]).to_header_value();
    let forged = [(CONCEALED_AUTH_EXPORT, forged.as_bytes())];
    for builder in builders() {
        let keys = with_key(&origin, key("alice", 1));
        let client = builder().concealed(keys).build();
        assert_eq!(ask(&client, get(&origin, &forged)).await, "alice@");
        // The keying material stays between the servers.
        let headers = last(&seen);
        assert!(!headers.contains(CONCEALED_AUTH_EXPORT));
        let stolen = authorization(&headers)[0].to_vec();
        let stolen = [(HeaderName::AUTHORIZATION, &stolen[..]), forged[0].clone()];
        assert_eq!(ask(&builder().build(), get(&origin, &stolen)).await, "");
    }
    // The client cannot have the backend's connection drop the field.
    let keys = with_key(&origin, key("alice", 1));
    let client = builders()[0]().concealed(keys).build();
    let fields = [(HeaderName::CONNECTION, &b"concealed-auth-export"[..])];
    assert_eq!(ask(&client, get(&origin, &fields)).await, "alice@");
}

/// The export of a client is not believed, unless the server is told that
/// its clients are frontends.
#[tokio::test]
async fn forged_keying_material() {
    let export = Export::new([7; EXPORT_LEN]);
    let credentials = key("alice", 1).credentials(&export, None).unwrap();
    let credentials = credentials.to_header_value();
    let export = export.to_header_value();
    let fields = [
        (HeaderName::AUTHORIZATION, credentials.as_bytes()),
        (CONCEALED_AUTH_EXPORT, export.as_bytes()),
    ];
    let seen = Seen::default();
    for (behind_frontend, answer) in [(false, ""), (true, "alice@")] {
        let origin = start_tls(service(&seen, behind_frontend)).await;
        for builder in builders() {
            assert_eq!(ask(&builder().build(), get(&origin, &fields)).await, answer);
            assert!(!last(&seen).contains(CONCEALED_AUTH_EXPORT));
        }
        let origin = start(service(&seen, behind_frontend)).await;
        let request = get(&format!("http://{origin}/"), &fields);
        assert_eq!(ask(&Client::new(), request).await, answer);
    }
}

#[tokio::test]
async fn unusable_spaces() {
    let space = ProtectionSpace::new("http://localhost").unwrap();
    let error = ConcealedKeys::new()
        .with_key(space, key("alice", 1))
        .unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::UnsupportedScheme));
    // A realm that cannot be sent.
    for realm in [&b"a\nb"[..], &[b'a'; MAX_FIELD_LEN + 1]] {
        let space = ProtectionSpace::new("https://localhost").unwrap();
        let error = ConcealedKeys::new()
            .with_key(space.with_realm(realm), key("alice", 1))
            .unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::Authentication(_)));
    }
    let keys = with_key("https://localhost", key("alice", 1));
    let debug = format!("{keys:?}");
    assert!(debug.contains("localhost") && !debug.contains("alice"));
}

/// With TLS 1.2, which has the extended master secret here.
#[cfg(feature = "tls12")]
#[tokio::test]
async fn tls12() {
    use whitetext::tls::TlsInfo;
    use whitetext::tls::browntls::crypto::native;
    use whitetext::tls::browntls::{ClientConfig, ProtocolVersion, ServerConfig, version};

    let pki = Pki::new();
    let mut provider = native::default_provider();
    provider.cipher_suites = native::ALL_CIPHER_SUITES.to_vec();
    provider.kx_groups = native::COMPAT_KX_GROUPS.to_vec();
    let provider = Arc::new(provider);
    let time = pki.server_config().time_provider;
    let tls = ClientConfig::builder_with_details(Arc::clone(&provider), Arc::clone(&time))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_root_certificates(pki.roots())
        .with_no_client_auth();
    let server = ServerConfig::builder_with_details(provider, time)
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![pki.server.der.clone()], pki.server.private_key())
        .unwrap();
    let server = Server::builder().tls(server);
    let server = server.bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", server.local_addr().unwrap());
    tokio::spawn(server.serve(service(&Seen::default(), false)));
    let client = Client::builder()
        .tls(tls)
        .concealed(with_key(&origin, key("alice", 1)))
        .build();
    let response = client.request(get(&origin, &[])).await.unwrap();
    let version = TlsInfo::for_response(&response).unwrap().version();
    assert_eq!(version, ProtocolVersion::TLSv1_2);
    assert_eq!(response.body.collect().await.unwrap(), b"alice@");
}

/// A shared cache does not keep what one client may see.
#[cfg(feature = "cache")]
#[tokio::test]
async fn shared_caches() {
    use whitetext::cache::CacheOptions;
    use whitetext::client::MemoryCache;

    let answer = |_: Request<Body>, user: Option<String>| async move {
        let mut head = ResponseHead::new(StatusCode::OK);
        let value = HeaderValue::from_static("max-age=60");
        head.headers.insert(HeaderName::CACHE_CONTROL, value);
        Response::new(head, Body::from(user.unwrap_or_else(|| "nobody".into())))
    };
    let origin = start_tls(AcceptConcealed::new(lookup, answer)).await;
    for (options, then) in [
        (CacheOptions::shared(), "nobody"),
        // A private cache is for one user.
        (CacheOptions::private(), "alice@"),
    ] {
        let cache = MemoryCache::new(1 << 20).with_options(options);
        for builder in builders() {
            let builder = || builder().cache(cache.clone());
            let keys = with_key(&origin, key("alice", 1));
            let client = builder().concealed(keys).build();
            assert_eq!(ask(&client, get(&origin, &[])).await, "alice@");
            assert_eq!(ask(&builder().build(), get(&origin, &[])).await, then);
        }
    }
}

/// WebSocket handshakes carry credentials, over both protocols.
#[cfg(feature = "ws")]
#[tokio::test]
async fn websockets() {
    use whitetext::websocket::Accept;

    let answer = |request: Request<Body>, user: Option<String>| async move {
        match (user, Accept::read(request)) {
            (Some(_), Ok(accept)) => {
                let (response, upgrade) = accept.accept(None).unwrap();
                tokio::spawn(async move { upgrade.await.is_ok() });
                response
            }
            _ => Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty()),
        }
    };
    let origin = start_tls(AcceptConcealed::new(lookup, answer)).await;
    let uri = origin.replace("https", "wss");
    let builders: &[fn() -> Builder] = &[
        tls_builder,
        #[cfg(feature = "extended-connect")]
        || tls_builder().https_extended_connect(true),
    ];
    for builder in builders {
        assert!(builder().build().websocket(&uri).await.is_err());
        let keys = with_key(&origin, key("alice", 1));
        builder()
            .concealed(keys)
            .build()
            .websocket(&uri)
            .await
            .unwrap();
    }
}
