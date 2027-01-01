//! What the WebTransport tests share.

#![allow(dead_code, clippy::unwrap_used)]

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use whitetext::webtransport::{Config, Limits, RecvStream, Role, Session, WebTransport};

/// Runs `future`, which must not hang.
pub(crate) async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), future)
        .await
        .unwrap()
}

/// Two ends of a session over a pipe, without settings.
pub(crate) fn pair(config: &Config) -> (WebTransport, WebTransport) {
    let (a, b) = tokio::io::duplex(4096);
    let none = Limits::default();
    let session = |role| Session::new(role, config.clone(), none, none);
    (
        WebTransport::new(session(Role::Client), a),
        WebTransport::new(session(Role::Server), b),
    )
}

/// Sends back what comes on the streams for both ends and in datagrams,
/// until the session is over.
pub(crate) async fn echo(session: WebTransport) {
    let streams = async {
        while let Ok((mut send, mut recv)) = session.accept_bi().await {
            tokio::spawn(async move {
                tokio::io::copy(&mut recv, &mut send).await?;
                send.shutdown().await
            });
        }
    };
    let datagrams = async {
        while let Ok(datagram) = session.recv_datagram().await {
            session.send_datagram(&datagram).await.unwrap();
        }
    };
    tokio::join!(streams, datagrams);
}

/// Sends `data` on a stream of its own, and returns what comes back.
pub(crate) async fn exchange(session: &WebTransport, data: &[u8]) -> Vec<u8> {
    let (mut send, recv) = session.open_bi().await.unwrap();
    let write = async {
        send.write_all(data).await.unwrap();
        send.finish().unwrap();
    };
    let ((), answer) = tokio::join!(write, read(recv));
    answer.unwrap()
}

/// Everything that comes on a stream.
pub(crate) async fn read(mut stream: impl AsyncRead + Unpin) -> std::io::Result<Vec<u8>> {
    let mut data = Vec::new();
    stream.read_to_end(&mut data).await?;
    Ok(data)
}

/// The next stream that the peer opened for itself, read to its end.
pub(crate) async fn accept(session: &WebTransport) -> Vec<u8> {
    let stream: RecvStream = session.accept_uni().await.unwrap();
    read(stream).await.unwrap()
}
