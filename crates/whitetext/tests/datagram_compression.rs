//! Capsule tunnels with compressed datagrams
//! (draft-ietf-masque-http-datagram-compression-02) over HTTP/1.1 and
//! `h2c`.

#![cfg(all(feature = "h1", feature = "datagram-compression"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tokio::sync::mpsc;
use whitetext::capsule::{Accept, Capsule, Config, Event, Tunnel};
use whitetext::client::Client;
use whitetext::datagram_compression::{
    Capabilities, CompressedEvent, CompressedTunnel, ContextCapsule, ContextError, ContextKind,
    DERIVED_ASSIGN, DatagramCompression, Definition, DerivedFields, Layout, Received,
    StaticSegment, Template, Undeliverable,
};
use whitetext::server::Server;
use whitetext::{Body, ErrorKind, Method, Request, RequestHead, Uri};

const TOKEN: &str = "example";

/// UDP over IPv4 with 4 bytes of data, whose lengths and checksums are
/// right.
const PACKET: &[u8] = b"\x45\x00\x00\x20\x00\x00\x40\x00\x40\x11\xb6\xc9\xc0\x00\x02\x01\
    \xc0\x00\x02\x02\xc1\x99\x11\x51\x00\x0c\xd0\x24data";

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), future)
        .await
        .unwrap()
}

/// Two ends of a tunnel for each HTTP version, the client's with
/// `client` and the server's with `server`.
async fn tunnels(
    client: DatagramCompression,
    server: DatagramCompression,
) -> Vec<(CompressedTunnel, CompressedTunnel)> {
    let mut tunnels = Vec::new();
    for (tunnel, request, accepted, response) in raw_tunnels(client, server).await {
        let client = client.client(Layout::Ip, &response);
        let server = server.proxy(Layout::Ip, &request);
        tunnels.push((
            CompressedTunnel::new(tunnel, client),
            CompressedTunnel::new(accepted, server),
        ));
    }
    tunnels
}

type Raw = (Tunnel, whitetext::HeaderMap, Tunnel, whitetext::HeaderMap);

/// The same without compression, but with the header fields.
async fn raw_tunnels(client: DatagramCompression, server: DatagramCompression) -> Vec<Raw> {
    let clients = [
        Client::new(),
        #[cfg(feature = "extended-connect")]
        Client::builder().http2_prior_knowledge(true).build(),
    ];
    let mut tunnels = Vec::new();
    for http in clients {
        let (accepted, mut accepting) = mpsc::unbounded_channel();
        let service = move |request: Request<Body>| {
            let headers = request.head.headers.clone();
            let (mut response, upgrade) = Accept::read(request, TOKEN).unwrap().accept();
            server.offer(Layout::Ip, &mut response.head.headers);
            let accepted = accepted.clone();
            tokio::spawn(async move { accepted.send((headers, upgrade.await.unwrap())) });
            std::future::ready(response)
        };
        let builder = Server::builder();
        #[cfg(feature = "extended-connect")]
        let builder = builder.extended_connect(true);
        let listener = builder.bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(listener.serve(service));
        let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
        let mut head = RequestHead::from_uri(Method::GET, uri);
        client.offer(Layout::Ip, &mut head.headers);
        let opened = http.open_tunnel(head, TOKEN, Config::default());
        let (tunnel, response) = within(opened).await.unwrap();
        let (request, accepted) = within(accepting.recv()).await.unwrap();
        tunnels.push((tunnel, request, accepted, response.headers));
    }
    tunnels
}

async fn event(tunnel: &mut CompressedTunnel) -> CompressedEvent {
    within(tunnel.recv()).await.unwrap().unwrap()
}

fn datagram(payload: &[u8]) -> CompressedEvent {
    CompressedEvent::Datagram {
        context_id: 0,
        payload: payload.to_vec(),
    }
}

/// Reads the next datagram of `to`, and what comes before it.
async fn next(to: &mut CompressedTunnel) -> (Vec<u8>, usize) {
    let mut contexts = 0;
    loop {
        match event(to).await {
            CompressedEvent::Datagram {
                context_id: 0,
                payload,
            } => return (payload, contexts),
            CompressedEvent::Context(_) => contexts += 1,
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn packets_arrive_unchanged_both_ways() {
    let both = DatagramCompression::new();
    for (mut client, mut server) in tunnels(both, both).await {
        let mut contexts = 0;
        for _ in 0..6 {
            client.send(PACKET).await.unwrap();
            let (packet, defined) = next(&mut server).await;
            assert_eq!(packet, PACKET);
            contexts += defined;
            // The next packet takes the acknowledgements along.
            server.send(PACKET).await.unwrap();
            assert_eq!(next(&mut client).await.0, PACKET);
        }
        // Each end acknowledged two contexts and got two acknowledged, but
        // for the last ones of the client.
        assert_eq!(contexts, 4);
        let sender = client.with_contexts(|c| (c.is_acknowledged(2), c.is_acknowledged(4)));
        assert_eq!(sender, (true, true));
        client.finish().await.unwrap();
        assert!(within(server.recv()).await.is_none());
    }
}

#[tokio::test]
async fn halves_acknowledge_without_packets() {
    let both = DatagramCompression::new();
    for (mut client, server) in tunnels(both, both).await {
        let (mut sender, mut receiver) = server.split();
        // In a task of its own, so the futures have to be `Send`.
        let echo = tokio::spawn(async move {
            loop {
                sender.unacknowledged().await;
                sender.acknowledge().await.unwrap();
            }
        });
        let read = async { while within(receiver.recv()).await.unwrap().is_ok() {} };
        let test = async {
            client.send(PACKET).await.unwrap();
            let acknowledged = CompressedEvent::Context(Received::Acknowledged { context_id: 2 });
            assert_eq!(event(&mut client).await, acknowledged);
        };
        tokio::select! {
            ended = echo => panic!("{ended:?}"),
            () = read => panic!("the tunnel ended"),
            () = test => {}
        }
    }
}

#[tokio::test]
async fn contexts_by_hand() {
    // The client uses no contexts, whatever the server takes.
    let quiet = DatagramCompression::new().compress(false);
    for (mut client, mut server) in tunnels(quiet, DatagramCompression::new()).await {
        let refused = client.assign(0, Definition::Derived(DerivedFields::IP));
        assert!(matches!(
            refused.await.unwrap_err().kind(),
            ErrorKind::DatagramContextRefused(_)
        ));
        let segments = vec![StaticSegment::new(0, PACKET[..20].to_vec())];
        let template = Definition::Template(Template::new(segments).unwrap());
        let id = server.assign(0, template).await.unwrap();
        assert_eq!(id, 1);
        let CompressedEvent::Context(Received::Assigned { context_id, .. }) =
            event(&mut client).await
        else {
            panic!("no context");
        };
        assert_eq!(context_id, id);
        client.acknowledge().await.unwrap();
        client.acknowledge().await.unwrap();
        let acknowledged = CompressedEvent::Context(Received::Acknowledged { context_id });
        assert_eq!(event(&mut server).await, acknowledged);
        let short = server.with_contexts(|contexts| contexts.compress(id, PACKET));
        let short = short.unwrap();
        assert_eq!(short.len(), 1 + PACKET.len() - 20);
        server.send_datagram(&short).await.unwrap();
        assert_eq!(event(&mut client).await, datagram(PACKET));

        // Closed, a context is of no use.
        assert!(server.close(id).await.unwrap());
        assert!(!server.close(id).await.unwrap());
        let closed = CompressedEvent::Context(Received::Closed {
            context_ids: vec![id],
        });
        assert_eq!(event(&mut client).await, closed);
        client.send_datagram(&[2, 1]).await.unwrap();
        let unknown = CompressedEvent::Dropped(Undeliverable::UnknownContext);
        assert_eq!(event(&mut server).await, unknown);

        // Other capsules pass.
        let other = Capsule::new(0x2a, b"value".to_vec());
        client.send_capsule(&other).await.unwrap();
        let other = CompressedEvent::Other(Event::Capsule(other));
        assert_eq!(event(&mut server).await, other);
    }
}

#[tokio::test]
async fn cancelled_contexts_break_the_tunnel() {
    let both = DatagramCompression::new();
    for (mut client, server) in tunnels(both, both).await {
        // Nobody reads until the buffers are full.
        let soon = Duration::from_millis(200);
        let datagram = [&[0][..], &[0; 60_000]].concat();
        while let Ok(sent) = tokio::time::timeout(soon, client.send_datagram(&datagram)).await {
            sent.unwrap();
        }
        // The first packet defines a context, which may not arrive.
        let sent = tokio::time::timeout(soon, client.send(PACKET)).await;
        assert!(sent.is_err());
        for _ in 0..2 {
            let error = within(client.send(PACKET)).await.unwrap_err();
            assert!(matches!(error.kind(), ErrorKind::ConnectionClosed));
        }
        let derived = Definition::Derived(DerivedFields::IP);
        assert!(client.assign(0, derived).await.is_err());
        drop(server);
    }
}

#[tokio::test]
async fn limits_of_the_peer_hold() {
    let limited = DatagramCompression::new().accept(Capabilities {
        mtu: Some(100),
        ..Capabilities::default()
    });
    let quiet = DatagramCompression::new().compress(false);
    for (mut client, mut server) in tunnels(quiet, limited).await {
        let error = client.send(&[0; 101]).await.unwrap_err();
        let ErrorKind::PacketTooLong(error) = error.kind() else {
            panic!("{error}");
        };
        assert_eq!(error.mtu, 100);
        // The tunnel goes on.
        client.send(&[0; 100]).await.unwrap();
        assert_eq!(event(&mut server).await, datagram(&[0; 100]));
        client
            .send_datagram(&[&[0][..], &[0; 101]].concat())
            .await
            .unwrap();
        let too_long = CompressedEvent::Dropped(Undeliverable::TooLong);
        assert_eq!(event(&mut server).await, too_long);
    }
}

#[tokio::test]
async fn broken_capsules_end_the_tunnel() {
    let both = DatagramCompression::new();
    let assign = |context_id| ContextCapsule::Assign {
        context_id,
        next_context_id: 0,
        definition: Definition::Derived(DerivedFields::IP),
    };
    let assign = |context_id| assign(context_id).to_capsule().unwrap();
    // A context of the other end, one that was used before, and one that is
    // too long to be read.
    for (capsules, reason) in [
        (vec![assign(1)], None),
        (vec![assign(2), assign(2)], None),
        (
            vec![Capsule::new(DERIVED_ASSIGN, vec![0; 70_000])],
            Some(ContextError::TOO_LONG),
        ),
    ] {
        for (mut client, request, accepted, _) in raw_tunnels(both, both).await {
            let mut server = CompressedTunnel::new(accepted, both.proxy(Layout::Ip, &request));
            for capsule in &capsules {
                client.send(capsule).await.unwrap();
            }
            let error = loop {
                match within(server.recv()).await.unwrap() {
                    Ok(CompressedEvent::Context(_)) => {}
                    Ok(other) => panic!("{other:?}"),
                    Err(error) => break error,
                }
            };
            let ErrorKind::DatagramContext(error) = error.kind() else {
                panic!("{error}");
            };
            assert!(reason.is_none_or(|reason| reason == *error));
            assert!(server.recv().await.is_none());
        }
    }
}

#[tokio::test]
async fn acknowledgements_that_nobody_sends_are_bounded() {
    let both = DatagramCompression::new();
    for (mut client, request, accepted, _) in raw_tunnels(both, both).await {
        let mut server = CompressedTunnel::new(accepted, both.proxy(Layout::Ip, &request));
        let kind = ContextKind::Derived;
        let flood = async {
            for context_id in (2..).step_by(2) {
                let assign = ContextCapsule::Assign {
                    context_id,
                    next_context_id: 0,
                    definition: Definition::Derived(DerivedFields::IP),
                };
                let close = ContextCapsule::Close { kind, context_id };
                for capsule in [assign, close] {
                    let capsule = capsule.to_capsule().unwrap();
                    if client.send(&capsule).await.is_err() {
                        return;
                    }
                }
            }
        };
        let read = async {
            let mut contexts = 0;
            loop {
                match within(server.recv()).await.unwrap() {
                    Ok(CompressedEvent::Context(Received::Assigned { .. })) => contexts += 1,
                    Ok(CompressedEvent::Context(_)) => {}
                    Ok(other) => panic!("{other:?}"),
                    Err(error) => return (contexts, error),
                }
            }
        };
        let (contexts, error) = tokio::select! {
            () = flood => panic!("no error"),
            ended = read => ended,
        };
        assert_eq!(contexts, 1024);
        assert!(matches!(
            error.kind(),
            ErrorKind::DatagramContext(ContextError::FLOOD)
        ));
    }
}
