//! The client certificate of a reverse proxy's TLS connections, passed on
//! in `Client-Cert` and read behind it (RFC 9440).

#![cfg(all(feature = "h1", feature = "client-cert"))]
#![allow(clippy::unwrap_used)]

#[cfg(feature = "tls")]
mod tls_support;

use whitetext::client::Client;
use whitetext::client_cert::{self, ClientCert};
use whitetext::server::{AcceptClientCert, ForwardClientCert, Server, Service};
use whitetext::{
    Authority, Body, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead,
    Response, ResponseHead, Scheme, StatusCode, Uri,
};

/// An empty SEQUENCE.
const EMPTY: &str = ":MAA=:";

async fn start(service: impl Service) -> u16 {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(server.serve(service));
    port
}

fn get(uri: &str, fields: &[(&'static str, &str)]) -> Request<Body> {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    for (name, value) in fields {
        let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
        head.headers.append(HeaderName::from_static(name), value);
    }
    Request::new(head, Body::empty())
}

/// A server behind a proxy: answers with the lengths of the certificate
/// and of its chain.
async fn backend() -> u16 {
    let answer = |_: Request<Body>, cert: Option<ClientCert>| async move {
        let head = ResponseHead::new(StatusCode::OK);
        let text = match cert {
            Some(cert) => format!("{} {}", cert.certificate().len(), cert.chain().len()),
            None => "none".into(),
        };
        Response::new(head, Body::from(text))
    };
    start(AcceptClientCert::new(answer)).await
}

/// The service of a proxy in front of the server on `port`.
fn forward(port: u16) -> impl Service {
    forward_with(Client::new(), port)
}

fn forward_with(client: Client, port: u16) -> impl Service {
    move |mut request: Request<Body>| {
        let client = client.clone();
        async move {
            request.head.scheme = Some(Scheme::HTTP);
            let backend = format!("127.0.0.1:{port}");
            request.head.authority = Some(Authority::from_bytes(backend.as_bytes()).unwrap());
            request.head.headers.remove(HeaderName::HOST);
            client.request(request).await.unwrap()
        }
    }
}

async fn text(response: Response<Body>) -> String {
    String::from_utf8(response.body.collect().await.unwrap()).unwrap()
}

fn vary(headers: &HeaderMap) -> Vec<&str> {
    let values = headers.get_all(HeaderName::VARY);
    values.map(|v| v.to_str().unwrap()).collect()
}

#[tokio::test]
async fn behind_the_proxy() {
    let port = backend().await;
    let uri = format!("http://127.0.0.1:{port}/");
    let client = Client::new();
    let response = client.request(get(&uri, &[])).await.unwrap();
    assert_eq!(vary(response.headers()), ["client-cert"]);
    assert_eq!(text(response).await, "none");

    let fields = [
        ("client-cert", EMPTY),
        ("client-cert-chain", ":MAA=:, :MAA=:"),
    ];
    let response = client.request(get(&uri, &fields)).await.unwrap();
    assert_eq!(text(response).await, "2 2");

    for fields in [
        &[("client-cert", "MAA=")][..],
        &[("client-cert-chain", EMPTY)],
        &[("client-cert", EMPTY), ("client-cert", EMPTY)],
    ] {
        let response = client.request(get(&uri, fields)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}

/// In cleartext there is no certificate, and nothing the client writes
/// makes one.
#[tokio::test]
async fn forged_fields() {
    let backend = backend().await;
    let port = start(ForwardClientCert::new(forward(backend)).chain(true)).await;
    let uri = format!("http://127.0.0.1:{port}/");
    let client = Client::new();
    let fields = [("client-cert", EMPTY), ("client-cert-chain", EMPTY)];
    for fields in [&fields[..], &fields[1..], &[("client-cert", "x")], &[]] {
        let response = client.request(get(&uri, fields)).await.unwrap();
        assert_eq!(vary(response.headers()), ["*"]);
        assert_eq!(text(response).await, "none");
    }

    let strict = ForwardClientCert::new(forward(backend)).refuse_forged(true);
    let port = start(strict).await;
    let uri = format!("http://127.0.0.1:{port}/");
    let response = client.request(get(&uri, &fields)).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response = client.request(get(&uri, &[])).await.unwrap();
    assert_eq!(text(response).await, "none");
}

/// The certificate of the connection takes the place of what the client
/// sent, over HTTP/1.1 and HTTP/2, on resumed connections too.
#[cfg(feature = "tls")]
#[tokio::test]
async fn certificates_are_passed_on() {
    use std::sync::Arc;

    use whitetext::tls::browntls::ClientConfig;

    let pki = tls_support::Pki::new();
    let backend = backend().await;
    let client_len = pki.client.der.len();
    // The client sends its issuer too.
    let sent = vec![pki.client.der.clone(), pki.ca.der.clone()];
    let config = || {
        ClientConfig::builder()
            .with_root_certificates(pki.roots())
            .with_client_auth_cert(sent.clone(), pki.client.private_key())
            .unwrap()
    };
    let seen: Arc<std::sync::Mutex<Vec<HeaderMap>>> = Arc::default();
    for chain in [false, true] {
        let inner = Arc::new(forward(backend));
        let kept = Arc::clone(&seen);
        let record = move |request: Request<Body>| {
            kept.lock().unwrap().push(request.headers().clone());
            let inner = Arc::clone(&inner);
            async move { inner.call(request).await }
        };
        let server = Server::builder().tls(pki.mutual_server_config());
        let server = server.bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(server.serve(ForwardClientCert::new(record).chain(chain)));
        let uri = format!("https://127.0.0.1:{port}/");
        let expected = format!("{client_len} {}", usize::from(chain));
        for http2 in [false, cfg!(feature = "h2")] {
            let builder = || {
                let builder = Client::builder().tls(config()).max_idle_per_host(0);
                #[cfg(feature = "h2")]
                let builder = builder.https_http2(http2);
                builder
            };
            let _ = http2;
            let client = builder().build();
            // Each request of HTTP/1.1 opens a connection, the second one
            // with the session of the first.
            for _ in 0..2 {
                let fields = [("client-cert", EMPTY), ("client-cert-chain", EMPTY)];
                let response = client.request(get(&uri, &fields)).await.unwrap();
                assert_eq!(vary(response.headers()), ["*"]);
                assert_eq!(text(response).await, expected);
            }
        }
        for headers in seen.lock().unwrap().drain(..) {
            let cert = ClientCert::from_headers(&headers).unwrap().unwrap();
            assert_eq!(cert.certificate(), pki.client.der.as_ref());
            let issuers = if chain {
                vec![pki.ca.der.to_vec()]
            } else {
                vec![]
            };
            assert_eq!(cert.chain(), issuers);
        }
    }
}

/// A proxy that lets clients without a certificate in forwards their
/// requests without the fields.
#[cfg(feature = "tls")]
#[tokio::test]
async fn optional_certificates() {
    use std::sync::Arc;

    use whitetext::tls::browntls::ServerConfig;
    use whitetext::tls::browntls::crypto::native;
    use whitetext::tls::browntls::server::WebPkiClientVerifier;

    let pki = tls_support::Pki::new();
    let provider = Arc::new(native::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(pki.roots(), provider)
        .allow_unauthenticated()
        .build()
        .unwrap();
    let config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![pki.server.der.clone()], pki.server.private_key())
        .unwrap();
    let server = Server::builder()
        .tls(config)
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(server.serve(ForwardClientCert::new(forward(backend().await))));
    let uri = format!("https://127.0.0.1:{port}/");
    let forged = [("client-cert", EMPTY)];
    let client = Client::builder().tls(pki.client_config(&[])).build();
    let response = client.request(get(&uri, &forged)).await.unwrap();
    assert_eq!(text(response).await, "none");
    let client = Client::builder().tls(pki.mutual_client_config(&[])).build();
    let response = client.request(get(&uri, &forged)).await.unwrap();
    assert_eq!(text(response).await, format!("{} 0", pki.client.der.len()));
}

/// A client cannot have the next hop drop its certificate.
#[cfg(all(feature = "tls", feature = "h2"))]
#[tokio::test]
async fn nominated_fields() {
    let pki = tls_support::Pki::new();
    let backend = backend().await;
    let h2c = Client::builder().http2_prior_knowledge(true).build();
    for to_backend in [Client::new(), h2c] {
        let forward = forward_with(to_backend, backend);
        let server = Server::builder().tls(pki.mutual_server_config());
        let server = server.bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(server.serve(ForwardClientCert::new(forward)));
        let client = Client::builder().tls(pki.mutual_client_config(&[]));
        let client = client.https_http2(false).build();
        for options in ["client-cert", "\"x, client-cert, y\""] {
            let fields = [("connection", options)];
            let request = get(&format!("https://127.0.0.1:{port}/"), &fields);
            let response = client.request(request).await.unwrap();
            assert_eq!(text(response).await, format!("{} 0", pki.client.der.len()));
        }
    }
}

/// A proxy sends the certificate in cleartext to a server on another host
/// only if it was told that it may.
#[tokio::test]
async fn cleartext_to_another_host() {
    let cert = ClientCert::new([0x30, 0]).unwrap();
    // Nobody is there (RFC 5737): the request fails before it connects.
    let mut request = get("http://192.0.2.1/", &[]);
    client_cert::replace(request.headers_mut(), Some(&cert));
    let error = Client::new().request(request).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::InsecureCredentials));
}
