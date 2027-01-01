//! Which addresses the client connects to.

#![cfg(feature = "h1")]
#![allow(clippy::unwrap_used)]

#[cfg(feature = "tls")]
mod tls_support;

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use whitetext::client::{Builder, Client, is_public_address};
use whitetext::server::Server;
use whitetext::{Body, Error, ErrorKind, Request, Response, ResponseHead, StatusCode};

/// A server on the loopback address, with how many requests it got.
async fn serve(builder: whitetext::server::Builder) -> (u16, Arc<AtomicUsize>) {
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    tokio::spawn(server.serve(move |_: Request<Body>| {
        seen.fetch_add(1, Ordering::SeqCst);
        async { Response::new(ResponseHead::new(StatusCode::OK), Body::empty()) }
    }));
    (port, count)
}

fn is_refused(error: &Error) -> bool {
    matches!(error.kind(), ErrorKind::Io(error)
        if error.kind() == io::ErrorKind::PermissionDenied)
}

/// Asks for each of `urls` with a client that may connect to loopback
/// addresses and with one that may not.
async fn check(builder: fn() -> Builder, scheme: &str, port: u16, count: &AtomicUsize) {
    for host in ["127.0.0.1", "localhost"] {
        let url = format!("{scheme}://{host}:{port}/");
        let client = builder().allow_addresses(is_public_address).build();
        let error = client.get(&url).await.unwrap_err();
        assert!(is_refused(&error), "{url}: {error}");
        assert_eq!(count.load(Ordering::SeqCst), 0);
        let client = builder()
            .allow_addresses(|address: IpAddr| address.is_loopback())
            .build();
        assert_eq!(client.get(&url).await.unwrap().status(), StatusCode::OK);
        assert_eq!(count.swap(0, Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn in_cleartext() {
    let (port, count) = serve(Server::builder()).await;
    check(Client::builder, "http", port, &count).await;
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn over_h2c() {
    let (port, count) = serve(Server::builder().http2(true)).await;
    let builder = || Client::builder().http2_prior_knowledge(true);
    check(builder, "http", port, &count).await;
}

#[cfg(feature = "ws")]
#[tokio::test]
async fn for_websocket() {
    let (port, count) = serve(Server::builder()).await;
    let client = Client::builder().allow_addresses(is_public_address).build();
    let url = format!("ws://127.0.0.1:{port}/");
    assert!(client.websocket(&url).await.is_err());
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "tls")]
mod over_tls {
    use super::*;

    fn builder() -> Builder {
        Client::builder().tls(tls_support::Pki::new().client_config(&[]))
    }

    #[tokio::test]
    async fn refuses_addresses() {
        let config = tls_support::Pki::new().server_config();
        let (port, count) = serve(Server::builder().tls(config)).await;
        check(builder, "https", port, &count).await;
    }

    #[cfg(feature = "h2")]
    #[tokio::test]
    async fn refuses_addresses_over_http1() {
        let config = tls_support::Pki::new().server_config();
        let (port, count) = serve(Server::builder().tls(config)).await;
        check(|| builder().https_http2(false), "https", port, &count).await;
    }
}
