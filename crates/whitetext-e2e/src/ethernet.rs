//! The Ethernet proxying scenarios (`tests/e2e/ethernet.py`,
//! draft-ietf-masque-connect-ethernet-18), between two TAP interfaces of
//! the kernel ([`Stack`]).
//!
//! - `ethernet-server <protocol> <port> <stack>`: `server::EthernetProxy`
//!   whose template names a segment. [`SEGMENT`] is `stack`, for frames of
//!   up to [`MTU`] bytes of payload from the first source address that a
//!   client uses; any other segment is refused. Without TLS it expects a
//!   proxy in front that ended it.
//! - `ethernet-client <protocol> <template> <stack>`: asks for a segment
//!   that the proxy does not have, then opens a tunnel to [`SEGMENT`] and
//!   relays it to `stack`, with [`ADDRESSES`], until the results of its
//!   checks come. It prints the refusal's status and `Proxy-Status` error,
//!   the HTTP version and the results.

use std::time::Duration;

use whitetext::client::Client;
use whitetext::connect_ethernet::{EthernetTunnel, Link, SourceFilter, Template};
use whitetext::proxy_status::{ErrorType, ProxyStatus};
use whitetext::server::{EthernetClient, EthernetProxy};
use whitetext::uri_template::Variables;
use whitetext::{Body, Error, ErrorKind, HeaderMap, Request, Response, ResponseHead, StatusCode};

use crate::stack::Stack;
use crate::{proxy, transport};

/// The segment that the proxy has.
const SEGMENT: &str = "lab";
/// The largest payload of the frames that the proxy takes, less than the
/// client's interface sends.
const MTU: usize = 1400;
/// The addresses of the client's interface, in the network of the target
/// of `ethernet_stack.py`.
const ADDRESSES: &str = "192.0.2.1 2001:db8::1";
/// How long the client may take.
const TIMEOUT: Duration = Duration::from_secs(60);

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

async fn not_found(_: Request<Body>) -> Response<Body> {
    Response::new(
        ResponseHead::new(StatusCode::NOT_FOUND),
        Body::full("not found\n"),
    )
}

/// The port of `client` on its segment: the interface at `stack`.
async fn attach(client: EthernetClient, stack: String) -> Result<(Stack, Link), ErrorType> {
    if client.variables().get("segment").map(String::as_str) != Some(SEGMENT) {
        return Err(ErrorType::HttpRequestDenied);
    }
    let device = Stack::connect(&stack)
        .await
        .map_err(|_| ErrorType::DestinationUnavailable)?;
    let link = Link::new().mtu(MTU).sources(SourceFilter::first(1));
    Ok((device, link))
}

/// Runs the Ethernet proxy of `protocol` on `port` until it fails.
pub(crate) async fn server(protocol: &str, port: u16, stack: &str) -> Result<(), String> {
    // Requests are matched by path and query only.
    let template = Template::parse(&format!(
        "https://whitetext-ethernet:{port}/.well-known/masque/ethernet/{{segment}}/"
    ))
    .map_err(text)?;
    let stack = stack.to_owned();
    let segment = move |client| attach(client, stack.clone());
    let service = EthernetProxy::new(template, segment, not_found)
        .name(proxy::ID)
        .allow_cleartext(transport::scheme(protocol) == "http");
    let server = transport::server(protocol)?
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("Ethernet proxy listening on port {port}");
    server.serve(service).await.map_err(text)
}

/// Runs the checks of `stack` through the proxy of `template`.
pub(crate) async fn client(protocol: &str, template: &str, stack: &str) -> Result<String, String> {
    tokio::time::timeout(TIMEOUT, exchange(protocol, template, stack))
        .await
        .map_err(|_| format!("no results within {TIMEOUT:?}"))?
}

async fn open(
    client: &Client,
    template: &Template,
    segment: &str,
) -> Result<EthernetTunnel, Error> {
    let mut variables = Variables::new();
    variables.set("segment", segment);
    client
        .connect_ethernet_with(template, &variables, HeaderMap::new())
        .await
}

async fn exchange(protocol: &str, template: &str, stack: &str) -> Result<String, String> {
    let template = Template::parse(template).map_err(text)?;
    let client = transport::client(protocol)?.build();
    let refusal = match open(&client, &template, "unknown").await {
        Ok(_) => return Err("an unknown segment was not refused".to_owned()),
        Err(error) => match error.into_kind() {
            ErrorKind::TunnelRefused(head) => head,
            other => return Err(format!("an unknown segment: {other:?}")),
        },
    };
    let error = ProxyStatus::from_headers(&refusal.headers)
        .ok()
        .and_then(|status| status.members().first().and_then(|m| m.error()))
        .map_or_else(|| "none".to_owned(), |e| e.as_str().to_owned());

    let tunnel = open(&client, &template, SEGMENT)
        .await
        .map_err(|error| format!("tunnel refused: {error}"))?;
    let device = Stack::connect(stack).await.map_err(text)?;
    device.set_up(ADDRESSES).await;
    let relayed = tunnel.relay(&device).await;
    relayed.map_err(|error| format!("the tunnel failed: {error}"))?;
    Ok(format!(
        "{} {error}\n{}\n{}",
        refusal.status.as_u16(),
        transport::version(protocol),
        device.results().ok_or("the proxy ended the tunnel")?
    ))
}
