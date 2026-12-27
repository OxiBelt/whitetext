//! Coded bodies over TLS: they keep what a message says about its
//! connection.

#![cfg(all(feature = "h1", feature = "gzip", feature = "tls"))]
#![allow(clippy::unwrap_used)]

mod tls_support;

use tls_support::Pki;
use whitetext::client::Client;
use whitetext::compression::{ContentCoding, DecodeOptions, EncodeOptions, encode_request};
use whitetext::server::{Compress, Decompress, Server};
use whitetext::tls::TlsInfo;
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// Answers with the content of the request, which came over TLS.
async fn echo(request: Request<Body>) -> Response<Body> {
    assert!(TlsInfo::for_request(&request).is_some());
    assert!(!request.headers().contains(HeaderName::CONTENT_ENCODING));
    let mut head = ResponseHead::new(StatusCode::OK);
    let text = HeaderValue::from_static("text/plain");
    head.headers.insert(HeaderName::CONTENT_TYPE, text);
    head.headers.insert(
        HeaderName::from_static("x-seen"),
        HeaderValue::from_static("tls"),
    );
    Response::new(head, request.body)
}

#[tokio::test]
async fn coded_bodies_keep_the_tls_connection() {
    let pki = Pki::new();
    let server = Server::builder().tls(pki.server_config());
    let server = server.bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(server.serve(Decompress::new(Compress::new(echo))));
    let builder = || Client::builder().tls(pki.client_config(&[]));
    let clients = [
        #[cfg(feature = "h2")]
        builder().https_http2(false),
        builder(),
    ];
    for client in clients {
        let client = client.decompress(DecodeOptions::new()).build();
        let content = "over TLS ".repeat(20_000);
        let uri = Uri::from_bytes(format!("https://localhost:{port}/").as_bytes()).unwrap();
        let head = RequestHead::from_uri(Method::POST, uri);
        let request = Request::new(head, Body::from(content.clone()));
        let request = encode_request(request, ContentCoding::Gzip, &EncodeOptions::new());
        let response = client.request(request.unwrap()).await.unwrap();
        assert!(response.headers().contains("x-seen"));
        assert!(TlsInfo::for_response(&response).is_some());
        assert_eq!(response.body.collect().await.unwrap(), content.as_bytes());
    }
}
