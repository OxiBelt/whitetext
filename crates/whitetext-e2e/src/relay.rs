//! `relay <host> <port>...` accepts TCP connections on each port, connects
//! them to the same port of `host`, and holds what the server sends for
//! [`DELAY`], as a network with a round-trip time would.
//!
//! The early data scenarios ([`crate::early_data`]) need that. nginx reads
//! early data and the end of the handshake together if both are there, and
//! then says that the request came after the handshake (`$ssl_early_data`),
//! although it was in early data. A client finishes the handshake only once
//! it has the server's part of it, so holding that leaves nginx the time to
//! read the early data alone.

use std::time::Duration;

use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};

/// Much more than nginx takes to read a request, even on a busy machine.
const DELAY: Duration = Duration::from_millis(250);

/// Passes on what `from` sends until it ends, each piece after `delay`.
async fn copy(mut from: OwnedReadHalf, mut to: OwnedWriteHalf, delay: Duration) -> io::Result<()> {
    let mut buffer = vec![0; 1 << 16];
    loop {
        let n = from.read(&mut buffer).await?;
        if n == 0 {
            return to.shutdown().await;
        }
        tokio::time::sleep(delay).await;
        to.write_all(&buffer[..n]).await?;
    }
}

async fn relay(client: TcpStream, host: &str, port: u16) -> io::Result<()> {
    let server = TcpStream::connect((host, port)).await?;
    client.set_nodelay(true)?;
    server.set_nodelay(true)?;
    let (from_client, to_client) = client.into_split();
    let (from_server, to_server) = server.into_split();
    tokio::try_join!(
        copy(from_client, to_server, Duration::ZERO),
        copy(from_server, to_client, DELAY),
    )?;
    Ok(())
}

async fn listen(host: String, port: u16) -> Result<(), String> {
    let listener = TcpListener::bind(("0.0.0.0", port)).await;
    let listener = listener.map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("relay to {host} on port {port}");
    loop {
        let (client, _) = listener
            .accept()
            .await
            .map_err(|error| format!("cannot accept on port {port}: {error}"))?;
        let host = host.clone();
        tokio::spawn(async move {
            if let Err(error) = relay(client, &host, port).await {
                eprintln!("connection to {host}:{port}: {error}");
            }
        });
    }
}

pub(crate) async fn server(host: &str, ports: Vec<u16>) -> Result<(), String> {
    let mut listeners = tokio::task::JoinSet::new();
    for port in ports {
        listeners.spawn(listen(host.to_owned(), port));
    }
    match listeners.join_next().await {
        Some(ended) => ended.map_err(|error| format!("a listener failed: {error}"))?,
        None => Err("no port to listen on".into()),
    }
}
