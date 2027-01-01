//! WebTransport sessions on Tokio, over a pipe.

#![cfg(all(feature = "h1", feature = "webtransport"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod webtransport_support;

use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use webtransport_support::{accept, echo, exchange, pair, read, within};
use whitetext::ErrorKind;
use whitetext::webtransport::{
    CloseReason, Config, DatagramError, Direction, Limits, Role, Session, SessionErrorKind,
    StreamError, WebTransport,
};

fn stream_error(error: &io::Error) -> StreamError {
    *error.get_ref().unwrap().downcast_ref().unwrap()
}

fn closed(code: u32, reason: &str) -> CloseReason {
    CloseReason::Remote {
        code,
        reason: reason.into(),
    }
}

#[tokio::test]
async fn streams_and_datagrams_come_back() {
    let (client, server) = pair(&Config::default());
    tokio::spawn(echo(server));
    // Much more than the windows, on several streams at once.
    let data: Vec<u8> = (0..3 << 20).map(|i: u32| (i % 251) as u8).collect();
    let small = async {
        for i in 0..200_u8 {
            assert_eq!(exchange(&client, &[i]).await, [i]);
        }
    };
    let large = exchange(&client, &data);
    let ((), a, b) = within(async { tokio::join!(small, large, exchange(&client, &data)) }).await;
    assert!(a == data && b == data);

    client.send_datagram(b"one").await.unwrap();
    client.send_datagram(b"").await.unwrap();
    assert_eq!(within(client.recv_datagram()).await.unwrap(), b"one");
    assert_eq!(within(client.recv_datagram()).await.unwrap(), b"");
    let error = client.send_datagram(&[0; 65_536]).await.unwrap_err();
    assert!(matches!(
        error.kind(),
        ErrorKind::WebTransportDatagram(DatagramError::TooLarge)
    ));
    assert!(client.id().is_none() && client.protocol().is_none());
    let error = client.export_keying_material(b"label", b"", 32).await;
    assert!(matches!(error.unwrap_err().kind(), ErrorKind::Tls(_)));
}

#[tokio::test]
async fn both_ends_open_streams() {
    let (client, server) = pair(&Config::default());
    for (from, to) in [(&client, &server), (&server, &client)] {
        let mut stream = within(from.open_uni()).await.unwrap();
        assert_eq!(stream.id().direction(), Direction::Unidirectional);
        stream.write_all(b"hello").await.unwrap();
        stream.shutdown().await.unwrap();
        // It ended already.
        stream.shutdown().await.unwrap();
        assert_eq!(stream.finish(), Err(StreamError::NoStream));
        drop(stream);
        assert_eq!(within(accept(to)).await, b"hello");
        // The peer learns of a stream before there is data.
        let (_send, recv) = from.open_bi().await.unwrap();
        let (send, _recv) = within(to.accept_bi()).await.unwrap();
        assert_eq!(send.id(), recv.id());
    }
}

#[tokio::test]
async fn opening_waits_for_the_peer() {
    let mut config = Config::default();
    config.windows.max_streams_uni = 2;
    let (client, server) = pair(&config);
    let first = within(client.open_uni()).await.unwrap();
    let _second = within(client.open_uni()).await.unwrap();
    let blocked = {
        let client = client.clone();
        tokio::spawn(async move { client.open_uni().await })
    };
    let mut accepted = within(server.accept_uni()).await.unwrap();
    assert_eq!(accepted.id(), first.id());
    tokio::task::yield_now().await;
    assert!(!blocked.is_finished());
    drop(first);
    // Dropping it without its end resets it.
    let error = within(accepted.read_u8()).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(stream_error(&error), StreamError::Reset(0));
    within(blocked).await.unwrap().unwrap();
}

#[tokio::test]
async fn either_side_of_a_stream_can_give_up() {
    let (client, server) = pair(&Config::default());
    let (mut send, mut recv) = within(client.open_bi()).await.unwrap();
    send.write_all(b"some").await.unwrap();
    let (mut other_send, mut other_recv) = within(server.accept_bi()).await.unwrap();
    // The data before the reset still comes.
    other_send.write_all(b"data").await.unwrap();
    let mut data = [0; 4];
    within(recv.read_exact(&mut data)).await.unwrap();
    other_send.reset(7);
    let error = within(recv.read_u8()).await.unwrap_err();
    assert_eq!(stream_error(&error), StreamError::Reset(7));

    other_recv.stop(9);
    assert_eq!(within(send.stopped()).await, Some(9));
    let error = send.write_all(b"more").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(stream_error(&error), StreamError::Stopped(9));

    // A writer that waits for the peer is told as well.
    let mut send = client.open_uni().await.unwrap();
    let writer = tokio::spawn(async move { send.write_all(&vec![0; 4 << 20]).await });
    drop(within(server.accept_uni()).await.unwrap());
    let error = within(writer).await.unwrap().unwrap_err();
    assert_eq!(stream_error(&error), StreamError::Stopped(0));
}

#[tokio::test]
async fn an_end_closes_the_session() {
    let (client, server) = pair(&Config::default());
    let mut send = within(client.open_uni()).await.unwrap();
    send.write_all(b"last words").await.unwrap();
    client.send_datagram(b"bye").await.unwrap();
    assert!(client.close_reason().is_none());
    client.close(3, "enough");
    client.close(4, "too late");
    let local = CloseReason::Local {
        code: 3,
        reason: "enough".into(),
    };
    assert_eq!(client.closed().await, local);
    assert_eq!(within(server.closed()).await, closed(3, "enough"));

    // What came before is still there.
    assert_eq!(server.recv_datagram().await.unwrap(), b"bye");
    let mut recv = server.accept_uni().await.unwrap();
    let mut data = [0; 10];
    recv.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"last words");
    let error = recv.read_u8().await.unwrap_err();
    assert_eq!(stream_error(&error), StreamError::SessionClosed);
    for error in [
        server.accept_uni().await.unwrap_err(),
        server.open_uni().await.unwrap_err(),
        server.recv_datagram().await.unwrap_err(),
        server.send_datagram(b"").await.unwrap_err(),
    ] {
        assert!(
            matches!(error.kind(), ErrorKind::WebTransport(r) if *r == closed(3, "enough")),
            "{error}"
        );
    }
    assert_eq!(send.stopped().await, None);
    server.draining().await;
}

#[tokio::test]
async fn whoever_waits_learns_of_the_end() {
    let (client, server) = pair(&Config::default());
    let (mut send, mut recv) = within(client.open_bi()).await.unwrap();
    let _held = within(server.accept_bi()).await.unwrap();
    within(async {
        tokio::join!(
            async { drop(client.accept_bi().await.unwrap_err()) },
            async { drop(client.recv_datagram().await.unwrap_err()) },
            client.draining(),
            async { drop(recv.read_u8().await.unwrap_err()) },
            async { assert_eq!(send.stopped().await, None) },
            async { assert_eq!(client.closed().await, closed(5, "")) },
            // Polled last, after all others wait.
            async { server.close(5, "") },
        )
    })
    .await;
}

#[tokio::test]
async fn dropping_every_handle_closes() {
    let (client, server) = pair(&Config::default());
    let mut stream = within(client.open_uni()).await.unwrap();
    let another = client.clone();
    drop(client);
    drop(another);
    // The stream keeps the session.
    stream.write_all(b"still here").await.unwrap();
    stream.finish().unwrap();
    assert_eq!(within(accept(&server)).await, b"still here");
    assert!(server.close_reason().is_none());
    drop(stream);
    assert_eq!(within(server.closed()).await, closed(0, ""));
}

#[tokio::test]
async fn a_peer_can_ask_to_end() {
    let (client, server) = pair(&Config::default());
    server.drain();
    within(client.draining()).await;
    assert!(client.close_reason().is_none());
    let mut stream = client.open_uni().await.unwrap();
    stream.finish().unwrap();
    assert_eq!(within(accept(&server)).await, b"");
}

fn client_over(io: tokio::io::DuplexStream) -> WebTransport {
    let none = Limits::default();
    WebTransport::new(
        Session::new(Role::Client, Config::default(), none, none),
        io,
    )
}

#[tokio::test]
async fn the_transport_can_end_or_fail() {
    // The end without a capsule.
    let (io, mut peer) = tokio::io::duplex(1024);
    let client = client_over(io);
    peer.shutdown().await.unwrap();
    assert_eq!(within(client.closed()).await, closed(0, ""));
    // The other direction ends as well.
    within(read(&mut peer)).await.unwrap();

    // An end within a capsule.
    let (io, mut peer) = tokio::io::duplex(1024);
    let client = client_over(io);
    peer.write_all(&[0x00, 0x05]).await.unwrap();
    drop(peer);
    assert!(matches!(
        within(client.closed()).await,
        CloseReason::Error(_)
    ));

    // A capsule that breaks the protocol: data on a stream of this end.
    let (io, mut peer) = tokio::io::duplex(1024);
    let client = client_over(io);
    let id = whitetext::webtransport::StreamId::from_u64(0).unwrap();
    let mut capsule = Vec::new();
    whitetext::webtransport::encode_stream(id, b"x", false, &mut capsule);
    peer.write_all(&capsule).await.unwrap();
    let CloseReason::Error(error) = within(client.closed()).await else {
        panic!("no error");
    };
    assert_eq!(error.kind(), SessionErrorKind::StreamState);
    let error = client.open_uni().await.unwrap_err();
    assert!(error.to_string().starts_with("WebTransport "), "{error}");
    // The transport is dropped.
    within(read(&mut peer)).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_does_not_read_is_left() {
    let (io, peer) = tokio::io::duplex(16);
    let client = client_over(io);
    client.send_datagram(&[0; 1000]).await.unwrap();
    client.close(0, "");
    let (mut rest, _writer) = tokio::io::split(peer);
    tokio::time::sleep(std::time::Duration::from_secs(11)).await;
    // It was dropped after what the pipe holds.
    assert_eq!(read(&mut rest).await.unwrap().len(), 16);
}
