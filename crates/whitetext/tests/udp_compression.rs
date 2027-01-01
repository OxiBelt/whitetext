//! UDP tunnels (RFC 9298) with compressed datagrams
//! (draft-ietf-masque-http-datagram-compression-02), over HTTP/1.1 and
//! `h2c`.

#![cfg(all(
    feature = "h1",
    feature = "connect-udp",
    feature = "datagram-compression"
))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;
use whitetext::capsule::{Config, DATAGRAM, Event};
use whitetext::client::{Builder, Client};
use whitetext::connect_udp::{Target, Template, UPGRADE_TOKEN};
use whitetext::datagram_compression::{
    Capabilities, CompressedEvent, CompressedTunnel, DatagramCompression, Definition, Layout,
    Received, StaticSegment, Template as Bytes, is_context_capsule,
};
use whitetext::server::{Server, UdpProxy};
use whitetext::{
    Body, ErrorKind, HeaderMap, Method, Request, RequestHead, Response, ResponseHead, StatusCode,
};

const COMPRESSION: DatagramCompression = DatagramCompression::new();

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), future)
        .await
        .unwrap()
}

/// A client for each HTTP version.
fn clients(set: impl Fn(Builder) -> Builder) -> Vec<Client> {
    vec![
        set(Client::builder()).build(),
        #[cfg(feature = "extended-connect")]
        set(Client::builder()).http2_prior_knowledge(true).build(),
    ]
}

async fn not_found(_: Request<Body>) -> Response<Body> {
    Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty())
}

/// A proxy with compression (and ECN, where it can), and its template.
async fn proxy() -> Template {
    let builder = Server::builder();
    #[cfg(feature = "extended-connect")]
    let builder = builder.extended_connect(true);
    let listener = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let template = format!("http://{addr}/.well-known/masque/udp/{{target_host}}/{{target_port}}/");
    let template = Template::parse(&template).unwrap();
    let proxy = UdpProxy::new(template.clone(), not_found)
        .allow(|addr| addr.ip().is_loopback())
        .datagram_compression(COMPRESSION);
    #[cfg(feature = "connect-udp-ecn-dscp")]
    let proxy = proxy.ecn_dscp(whitetext::server::EcnDscp::ecn_only());
    tokio::spawn(listener.serve(proxy));
    template
}

/// A UDP peer that sends every datagram back.
async fn echo_peer() -> Target {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0; 65536];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    addr.to_string().parse().unwrap()
}

/// Like the packets of a QUIC connection.
fn payload(i: u8) -> Vec<u8> {
    let encrypted = (0..60).map(|n: u8| i.wrapping_mul(31).wrapping_add(n.wrapping_mul(7)));
    let mut payload = vec![i | 0x40];
    payload.extend_from_slice(b"connection");
    payload.extend(encrypted);
    payload
}

/// Opens a tunnel without the client's own support of compression.
async fn raw_tunnel(
    client: &Client,
    template: &Template,
    target: &Target,
    headers: HeaderMap,
) -> (whitetext::capsule::Tunnel, HeaderMap) {
    let mut head = RequestHead::from_uri(Method::GET, template.expand(target).unwrap());
    for (name, value) in headers.iter() {
        head.headers.append(name.clone(), value.clone());
    }
    let opened = client.open_tunnel(head, UPGRADE_TOKEN, Config::default());
    let (tunnel, response) = within(opened).await.unwrap();
    (tunnel, response.headers)
}

#[tokio::test]
async fn payloads_arrive_unchanged() {
    let (template, peer) = (proxy().await, echo_peer().await);
    for client in clients(|builder| builder.datagram_compression(COMPRESSION)) {
        let mut tunnel = within(client.connect_udp(&template, &peer)).await.unwrap();
        assert_eq!(tunnel.peer_mtu(), None);
        let odd = [vec![], vec![0], vec![0x40; 9], vec![7; 1400]];
        for sent in (0..30).map(payload).chain(odd) {
            tunnel.send(&sent).await.unwrap();
            assert_eq!(within(tunnel.recv()).await.unwrap().unwrap(), sent);
        }
        // Longer than UDP allows.
        let error = tunnel.send(&vec![0; 65_528]).await.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::Datagram(_)));
        tunnel.finish().await.unwrap();
        assert!(within(tunnel.recv()).await.is_none());
    }
}

#[tokio::test]
async fn proxies_compress_and_acknowledge() {
    let (template, peer) = (proxy().await, echo_peer().await);
    let mut headers = HeaderMap::new();
    COMPRESSION.offer(Layout::Opaque, &mut headers);
    for client in clients(|builder| builder) {
        let (tunnel, response) = raw_tunnel(&client, &template, &peer, headers.clone()).await;
        assert_eq!(
            Capabilities::from_headers(&response),
            Capabilities::recommended(Layout::Opaque)
        );
        let compressor = COMPRESSION.client(Layout::Opaque, &response);
        let mut tunnel = CompressedTunnel::new(tunnel, compressor);

        // The proxy has nothing else to send when it acknowledges this.
        let segments = vec![StaticSegment::new(1, b"connection".to_vec())];
        let definition = Definition::Template(Bytes::new(segments).unwrap());
        let context_id = tunnel.assign(0, definition).await.unwrap();
        let acknowledged = CompressedEvent::Context(Received::Acknowledged { context_id });
        assert_eq!(within(tunnel.recv()).await.unwrap().unwrap(), acknowledged);

        let mut assigned = 0;
        for i in 0..20 {
            let sent = payload(i);
            let short = tunnel.with_contexts(|contexts| contexts.compress(context_id, &sent));
            let short = short.unwrap();
            assert_eq!(short.len(), 1 + sent.len() - 10);
            tunnel.send_datagram(&short).await.unwrap();
            loop {
                match within(tunnel.recv()).await.unwrap().unwrap() {
                    CompressedEvent::Datagram { payload, .. } => {
                        assert_eq!(payload, sent);
                        break;
                    }
                    CompressedEvent::Context(Received::Assigned { .. }) => {
                        assigned += 1;
                        tunnel.acknowledge().await.unwrap();
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
        assert_eq!(assigned, 1);
    }
}

#[tokio::test]
async fn clients_without_it_see_no_contexts() {
    let (template, peer) = (proxy().await, echo_peer().await);
    for client in clients(|builder| builder) {
        let (mut tunnel, _) = raw_tunnel(&client, &template, &peer, HeaderMap::new()).await;
        for i in 0..20 {
            let datagram = [&[0][..], &payload(i)].concat();
            tunnel.send_datagram(&datagram).await.unwrap();
            let Event::Capsule(capsule) = within(tunnel.recv()).await.unwrap().unwrap() else {
                panic!("too long");
            };
            assert!(!is_context_capsule(capsule.capsule_type));
            assert_eq!((capsule.capsule_type, capsule.value), (DATAGRAM, datagram));
        }
    }
}

#[tokio::test]
async fn payloads_over_the_limit_of_a_client_are_dropped() {
    let (template, peer) = (proxy().await, echo_peer().await);
    let limited = COMPRESSION.accept(Capabilities {
        mtu: Some(100),
        ..Capabilities::default()
    });
    for client in clients(|builder| builder.datagram_compression(limited)) {
        let mut tunnel = within(client.connect_udp(&template, &peer)).await.unwrap();
        for len in [101, 100] {
            tunnel.send(&vec![1; len]).await.unwrap();
        }
        let received = within(tunnel.recv()).await.unwrap().unwrap();
        assert_eq!(received, [1; 100]);
    }
}

/// A tunnel uses one of the two extensions.
#[cfg(all(target_os = "linux", feature = "connect-udp-ecn-dscp"))]
#[tokio::test]
async fn tunnels_with_markings_are_not_compressed() {
    use whitetext::HeaderName;
    use whitetext::connect_udp::ecn_dscp::{Contexts, Dscp, Ecn, Marking};

    let (template, peer) = (proxy().await, echo_peer().await);
    let mut headers = HeaderMap::new();
    COMPRESSION.offer(Layout::Opaque, &mut headers);
    let markings = Contexts::client(&[]).field_value();
    headers.append(HeaderName::ECN_DSCP_CONTEXT_ID, markings);
    for client in clients(|builder| builder.datagram_compression(COMPRESSION)) {
        let (_, response) = raw_tunnel(&client, &template, &peer, headers.clone()).await;
        assert!(response.get(HeaderName::ECN_DSCP_CONTEXT_ID).is_some());
        assert!(response.get(HeaderName::HTTP_DATAGRAM_CONTEXTS).is_none());

        let opened = client.connect_udp_marked(&template, &peer, Contexts::client(&[]));
        let mut tunnel = within(opened).await.unwrap();
        assert!(tunnel.is_enabled());
        for sent in (0..30).map(payload) {
            let marking = Marking::new(Dscp::DEFAULT, Ecn::Ect1);
            tunnel.send(&sent, marking).await.unwrap();
            let (received, _) = within(tunnel.recv()).await.unwrap().unwrap();
            assert_eq!(received, sent);
        }
    }
}
