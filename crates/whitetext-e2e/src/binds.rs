//! The client of the bound UDP proxying scenarios (`tests/e2e/binds.py`,
//! draft-ietf-masque-connect-udp-listen-16).
//!
//! `bind-client <protocol> <template> <peer>` opens bound UDP tunnels
//! through the proxy of `template` to `<peer>`, a host and port in the
//! network of the proxy (`tests/e2e/peer/bind_peer.py`). The peer answers a
//! datagram `X` with `stranger:X` from another port and then with
//! `seen:<address>:X`, where the address is the one that `X` came from. It
//! prints the name of each check that passed, a line each, and the HTTP
//! version:
//!
//! - `bound`: the proxy gave the tunnel one public address;
//! - `uncompressed`: both answers arrive through the uncompressed context,
//!   and the peer saw the public address;
//! - `compressed`: the same with a context for the peer;
//! - `closed`: with the uncompressed context and those of other peers
//!   closed, only the peer gets through;
//! - `refused`: the proxy refuses a context for [`PROHIBITED`];
//! - `target`: a bound tunnel for the peer as the target of its request
//!   reaches it without a context.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use whitetext::HeaderMap;
use whitetext::connect_udp::Template;
use whitetext::connect_udp::bind::{BindScope, Binding, BoundEvent, BoundTunnel, ContextEvent};

use crate::transport;

/// A peer that no proxy of the scenarios allows.
const PROHIBITED: &str = "127.0.0.1:9";
/// How long the client may take.
const LIMIT: Duration = Duration::from_secs(20);

/// Runs the checks and prints them.
pub(crate) async fn client(protocol: &str, template: &str, peer: &str) -> ExitCode {
    let result = tokio::time::timeout(LIMIT, checks(protocol, template, peer)).await;
    let error = match result {
        Ok(Ok(())) => {
            println!("{}", transport::version(protocol));
            return ExitCode::SUCCESS;
        }
        Ok(Err(error)) => error,
        Err(_) => format!("not done within {LIMIT:?}"),
    };
    eprintln!("{error}");
    ExitCode::FAILURE
}

async fn checks(protocol: &str, template: &str, name: &str) -> Result<(), String> {
    let template = Template::parse(template).map_err(text)?;
    let client = transport::client(protocol)?.build();
    let peer = tokio::net::lookup_host(name)
        .await
        .map_err(text)?
        .find(SocketAddr::is_ipv4)
        .ok_or("the peer has no address")?;

    let mut tunnel = client.bind_udp(&template).await.map_err(text)?;
    let seen = seen(&tunnel)?;
    println!("bound");

    let any = tunnel.open(None).await.map_err(text)?;
    exchange(&mut tunnel, peer, &seen, "one", true).await?;
    println!("uncompressed");

    // The proxy may have opened a context for the peer by now.
    if !tunnel.contexts().iter().any(|c| c.peer == Some(peer)) {
        tunnel.open(Some(peer)).await.map_err(text)?;
    }
    exchange(&mut tunnel, peer, &seen, "two", true).await?;
    println!("compressed");

    tunnel.close(any.id).await.map_err(text)?;
    for context in tunnel.contexts() {
        if context.peer != Some(peer) {
            tunnel.close(context.id).await.map_err(text)?;
        }
    }
    exchange(&mut tunnel, peer, &seen, "three", false).await?;
    println!("closed");

    let prohibited = PROHIBITED.parse().map_err(text)?;
    let context = tunnel.open(Some(prohibited)).await.map_err(text)?;
    loop {
        match next(&mut tunnel).await? {
            BoundEvent::Context(ContextEvent::Closed(closed)) if closed == context => break,
            BoundEvent::Context(ContextEvent::Accepted(accepted)) if accepted == context => {
                return Err(format!("{PROHIBITED} was not refused"));
            }
            BoundEvent::Context(_) => {}
            other => return Err(format!("got {other:?}, expected a refusal")),
        }
    }
    println!("refused");
    tunnel.finish().await.map_err(text)?;

    let scope = BindScope::Target(name.parse().map_err(text)?);
    let binding = client
        .bind_udp_with(&template, &scope, HeaderMap::new())
        .await
        .map_err(text)?;
    let Binding::Bound(mut tunnel) = binding else {
        return Err("the tunnel to the target is not bound".to_owned());
    };
    let expected = format!("{}four", self::seen(&tunnel)?);
    tunnel.send_to_target(b"four").await.map_err(text)?;
    match next(&mut tunnel).await? {
        BoundEvent::Target(payload) if payload == expected.as_bytes() => {}
        other => return Err(format!("got {other:?}, expected {expected:?}")),
    }
    println!("target");
    tunnel.finish().await.map_err(text)
}

/// What the peer's answers begin with when it sees the public address of
/// `tunnel`.
fn seen(tunnel: &BoundTunnel) -> Result<String, String> {
    match tunnel.public_addresses()[..] {
        [public] => Ok(format!("seen:{public}:")),
        ref other => Err(format!("public addresses {other:?}")),
    }
}

/// Sends `payload` to `peer` and gets its answers: with `stranger` first
/// the one from another port of it, else none from there.
async fn exchange(
    tunnel: &mut BoundTunnel,
    peer: SocketAddr,
    seen: &str,
    payload: &str,
    stranger: bool,
) -> Result<(), String> {
    tunnel
        .send(peer, payload.as_bytes())
        .await
        .map_err(|error| format!("cannot send: {error}"))?;
    let mut answers = Vec::new();
    while answers.len() < 1 + usize::from(stranger) {
        if let BoundEvent::Datagram(from, payload) = next(tunnel).await? {
            let payload = String::from_utf8_lossy(&payload).into_owned();
            answers.push((from == peer, from.ip() == peer.ip(), payload));
        }
    }
    let mut expected = vec![(true, true, format!("{seen}{payload}"))];
    if stranger {
        expected.insert(0, (false, true, format!("stranger:{payload}")));
    }
    answers.sort();
    if answers == expected {
        Ok(())
    } else {
        Err(format!("got {answers:?}, expected {expected:?}"))
    }
}

async fn next(tunnel: &mut BoundTunnel) -> Result<BoundEvent, String> {
    tunnel
        .recv()
        .await
        .ok_or("the tunnel closed")?
        .map_err(|error| format!("cannot receive: {error}"))
}

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}
