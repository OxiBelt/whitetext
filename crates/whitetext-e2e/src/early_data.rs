//! The early data scenarios: requests of the client in TLS early data
//! (0-RTT, RFC 8470).
//!
//! `early-data-client <protocol> <base> <declining base>` sends requests to
//! two servers of a suite (`tests/e2e/peer/nginx-early-data.conf`) that take
//! each other's TLS sessions: the first accepts early data, the second
//! declines it. The harness puts a [`relay`](crate::relay) before them, or
//! nginx might not tell early data from the rest. They answer with whether
//! the request came in early data and whether its connection resumed a
//! session, and the first has `/too-early`, which is 425 (Too Early) in
//! early data. It prints `PASS <check>` or `FAIL <check>: <why>` for each
//! check.

use std::time::Duration;

use whitetext::client::Client;
use whitetext::tls::browntls::ClientConfig;
use whitetext::{Body, HeaderName, Method, Request, RequestHead, StatusCode, Uri, early_data};

use crate::{strict, transport};

/// How long the client may take for all its checks.
const TIMEOUT: Duration = Duration::from_secs(60);

/// What the servers say of a request: in early data, after the handshake of
/// a resumed session, and after a complete one.
const EARLY: &str = "early=1 reused=r\n";
const RESUMED: &str = "early= reused=r\n";
const FULL: &str = "early= reused=.\n";

type Failure = String;

struct Peer<'a> {
    protocol: &'a str,
    base: &'a str,
}

impl Peer<'_> {
    /// Without a connection, but with the sessions that `tls` has.
    fn client(&self, tls: &ClientConfig) -> Client {
        let builder = transport::tls_client(self.protocol, tls.clone());
        builder.early_data(true).build()
    }

    /// A configuration with a session of a server that accepts early data.
    async fn session(&self) -> Result<ClientConfig, Failure> {
        let tls = transport::client_config()?;
        let get = self.request(Method::GET, self.base, "/")?;
        self.expect(&self.client(&tls), get, FULL).await?;
        Ok(tls)
    }

    fn request(&self, method: Method, base: &str, path: &str) -> Result<Request<Body>, Failure> {
        let url = format!("{base}{path}");
        let uri = Uri::from_bytes(url.as_bytes()).map_err(|_| format!("invalid URL {url}"))?;
        let head = RequestHead::from_uri(method, uri);
        Ok(Request::new(head, Body::empty()))
    }

    async fn send(
        &self,
        client: &Client,
        request: Request<Body>,
    ) -> Result<(StatusCode, String), Failure> {
        let response = client.request(request).await;
        let response = response.map_err(|error| format!("request failed: {error}"))?;
        let (status, version) = (response.status(), response.head.version);
        if version.as_str().trim_start_matches("HTTP/") != transport::version(self.protocol) {
            return Err(format!("the response came over {version}"));
        }
        let body = response.body.collect_limited(1 << 16).await;
        let body = body.map_err(|error| format!("cannot read the body: {error}"))?;
        Ok((status, String::from_utf8_lossy(&body).into_owned()))
    }

    async fn expect(
        &self,
        client: &Client,
        request: Request<Body>,
        expected: &str,
    ) -> Result<(), Failure> {
        let line = format!("{} {:?}", request.method(), request.head.path);
        let (status, body) = self.send(client, request).await?;
        if status != StatusCode::OK || body != expected {
            return Err(format!("{line}: {status} {body:?}, expected {expected:?}"));
        }
        Ok(())
    }

    /// Only a safe request that opens a connection goes out early.
    async fn accepted(&self) -> Result<(), Failure> {
        let tls = self.session().await?;
        let client = self.client(&tls);
        let get = || self.request(Method::GET, self.base, "/");
        self.expect(&client, get()?, EARLY).await?;
        self.expect(&client, get()?, RESUMED).await?;
        let post = self.request(Method::POST, self.base, "/")?;
        self.expect(&self.client(&tls), post, RESUMED).await
    }

    /// The client sends a request that came too early again, but not one
    /// that says itself that it was in early data.
    async fn too_early(&self) -> Result<(), Failure> {
        let tls = self.session().await?;
        let get = || self.request(Method::GET, self.base, "/too-early");
        self.expect(&self.client(&tls), get()?, RESUMED).await?;
        let mut marked = get()?;
        let headers = marked.headers_mut();
        headers.insert(HeaderName::EARLY_DATA, early_data::MARKED);
        let (status, _) = self.send(&self.client(&tls), marked).await?;
        if status != StatusCode::TOO_EARLY {
            return Err(format!("{status} for a marked request"));
        }
        Ok(())
    }

    /// The session allows early data, so the client sends it, and sends the
    /// request again after the handshake.
    async fn declined(&self, declining: &str) -> Result<(), Failure> {
        let tls = self.session().await?;
        let get = self.request(Method::GET, declining, "/")?;
        self.expect(&self.client(&tls), get, RESUMED).await
    }
}

pub(crate) async fn client(protocol: &str, base: &str, declining: &str) -> Result<(), Failure> {
    let peer = Peer { protocol, base };
    let checks = async {
        strict::print(vec![
            ("accepted", peer.accepted().await),
            ("425", peer.too_early().await),
            ("declined", peer.declined(declining).await),
        ])
    };
    let done = tokio::time::timeout(TIMEOUT, checks).await;
    done.unwrap_or_else(|_| Err(format!("not done within {TIMEOUT:?}")))
}
