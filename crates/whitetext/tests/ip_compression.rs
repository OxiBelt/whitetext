//! IP tunnels (RFC 9484) with compressed datagrams
//! (draft-ietf-masque-http-datagram-compression-02), over TLS with
//! HTTP/1.1 and HTTP/2.

#![cfg(all(
    feature = "h1",
    feature = "connect-ip",
    feature = "datagram-compression"
))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod ip_support;
mod tls_support;

use std::time::Duration;

use ip_support::{
    Memory, addr, assigned, clients, clients_with, icmp_type, packet, prefix, start, template,
};
use tokio::sync::mpsc;
use whitetext::capsule::{Accept, Config, DATAGRAM, Event, Tunnel};
use whitetext::client::Client;
use whitetext::connect_ip::{
    AddressPool, IpEvent, IpNetwork, IpTunnel, Link, Role, RouteSet, Scope, UPGRADE_TOKEN,
};
use whitetext::datagram_compression::{
    Capabilities, CompressedEvent, CompressedTunnel, DatagramCompression, Definition,
    DerivedFields, Layout, Received, StaticSegment, Template, is_context_capsule,
};
use whitetext::server::IpProxy;
use whitetext::{
    Body, ErrorKind, HeaderMap, HeaderName, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode,
};

const COMPRESSION: DatagramCompression = DatagramCompression::new();

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), future)
        .await
        .unwrap()
}

/// The ones' complement sum of `bytes`, after `sum`.
fn sum(sum: u32, bytes: &[u8]) -> u32 {
    let words = bytes.chunks(2).map(|word| match word {
        [high, low] => u32::from(u16::from_be_bytes([*high, *low])),
        rest => u32::from(rest[0]) << 8,
    });
    let mut sum = sum + words.sum::<u32>();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum
}

/// A UDP packet with the right lengths and checksums.
fn udp(source: &str, destination: &str, data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(8 + data.len()).unwrap();
    let mut udp = [&[0xc1, 0x99, 0x11, 0x51][..], &len.to_be_bytes(), &[0, 0]].concat();
    udp.extend_from_slice(data);
    let mut packet = packet(source, destination, 17, &udp);
    let (addresses, payload) = match packet[0] >> 4 {
        4 => (12..20, 20),
        _ => (8..40, 40),
    };
    if payload == 20 {
        let header = !(sum(0, &packet[..20]) as u16);
        packet[10..12].copy_from_slice(&header.to_be_bytes());
    }
    let pseudo = sum(17 + u32::from(len), &packet[addresses]);
    let checksum = !(sum(pseudo, &packet[payload..]) as u16);
    packet[payload + 6..payload + 8].copy_from_slice(&checksum.to_be_bytes());
    packet
}

async fn not_found(_: Request<Body>) -> Response<Body> {
    Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty())
}

/// A proxy with addresses of both IP versions: its port, what goes into its
/// device and what comes out.
async fn proxy(
    compression: DatagramCompression,
) -> (u16, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
    let (device, into, out) = Memory::new();
    let (network, driver) = IpNetwork::builder()
        .pool(AddressPool::new(prefix("192.0.2.0/24")))
        .unwrap()
        .pool(AddressPool::new(prefix("2001:db8::/64")))
        .unwrap()
        .build(device);
    tokio::spawn(driver);
    let proxy = IpProxy::new(template(1), network, not_found)
        .verify_mtu(false)
        .datagram_compression(compression);
    (start(proxy).await, into, out)
}

/// Opens a tunnel without the client's own support of compression.
async fn raw_tunnel(client: &Client, port: u16, headers: &HeaderMap) -> (Tunnel, HeaderMap) {
    let uri = template(port).expand(&Scope::any()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    for (name, value) in headers.iter() {
        head.headers.append(name.clone(), value.clone());
    }
    let opened = client.open_tunnel(head, UPGRADE_TOKEN, Config::default());
    let (tunnel, response) = within(opened).await.unwrap();
    (tunnel, response.headers)
}

async fn open(client: &Client, port: u16) -> IpTunnel {
    let (template, any) = (template(port), Scope::any());
    within(client.connect_ip(&template, &any)).await.unwrap()
}

async fn next(tunnel: &mut IpTunnel) -> IpEvent {
    within(tunnel.recv()).await.unwrap().unwrap()
}

#[tokio::test]
async fn packets_arrive_unchanged() {
    let (port, into, mut out) = proxy(COMPRESSION).await;
    let clients = clients_with(|builder| builder.datagram_compression(COMPRESSION));
    for (i, client) in clients.iter().enumerate() {
        let mut tunnel = open(client, port).await;
        for _ in 0..2 {
            // The addresses and routes.
            next(&mut tunnel).await;
        }
        assert_eq!(tunnel.peer_mtu(), None);
        let own = format!("192.0.2.{}", i + 2);
        let own6 = format!("2001:db8::{}", i + 2);
        for (own, host) in [(&own, "203.0.113.1"), (&own6, "2001:db8:1::1")] {
            for n in 0..10 {
                let data = vec![n; usize::from(n) * 100];
                let sent = udp(own, host, &data);
                tunnel.send(&sent).await.unwrap();
                assert_eq!(within(out.recv()).await.unwrap(), sent);
                let back = udp(host, own, &data);
                into.send(back.clone()).await.unwrap();
                let IpEvent::Packet(mut received) = next(&mut tunnel).await else {
                    panic!("no packet");
                };
                // The proxy took one off the hop limit and set the IPv4
                // header checksum.
                let (hops, checksum) = if own.contains(':') {
                    (7, 0..0)
                } else {
                    (8, 10..12)
                };
                assert_eq!(received[hops], 63);
                received[hops] = 64;
                assert_eq!(
                    sum(0, &received[checksum.clone()]) != 0,
                    !checksum.is_empty()
                );
                received[checksum.clone()].copy_from_slice(&back[checksum]);
                assert_eq!(received, back);
            }
        }
        // Both ends used their contexts for both flows, and checks still
        // hold behind them: a source that is not the client's.
        let forged = udp("192.0.2.200", "203.0.113.1", b"data");
        let refused = tunnel.send(&forged).await.unwrap_err();
        assert!(matches!(refused.kind(), ErrorKind::IpPacket(_)));
        tunnel.finish().await.unwrap();
        assert!(within(tunnel.recv()).await.is_none());
    }
    assert!(out.try_recv().is_err());
}

/// The packet of `event`, if it is one.
fn datagram(event: CompressedEvent) -> Option<Vec<u8>> {
    match event {
        CompressedEvent::Datagram { payload, .. } => Some(payload),
        _ => None,
    }
}

#[tokio::test]
async fn proxies_compress_and_check() {
    let (port, into, mut out) = proxy(COMPRESSION).await;
    for (i, client) in clients().iter().enumerate() {
        let mut headers = HeaderMap::new();
        COMPRESSION.offer(Layout::Ip, &mut headers);
        let (tunnel, response) = raw_tunnel(client, port, &headers).await;
        assert_eq!(
            Capabilities::from_headers(&response),
            Capabilities::recommended(Layout::Ip)
        );
        let mut tunnel = CompressedTunnel::new(tunnel, COMPRESSION.client(Layout::Ip, &response));
        let own = format!("192.0.2.{}", i + 2);

        // The proxy defines contexts and uses them.
        let (mut kinds, mut packets) = (0, 0);
        while packets < 5 {
            into.send(udp("203.0.113.1", &own, b"data")).await.unwrap();
            loop {
                match within(tunnel.recv()).await.unwrap().unwrap() {
                    CompressedEvent::Context(Received::Assigned { .. }) => {
                        kinds += 1;
                        tunnel.acknowledge().await.unwrap();
                    }
                    CompressedEvent::Datagram { .. } => break,
                    // Addresses and routes.
                    CompressedEvent::Other(_) => {}
                    other => panic!("{other:?}"),
                }
            }
            packets += 1;
        }
        assert_eq!(kinds, 2);

        // A template with a forged source: the proxy answers with an ICMP
        // error, and only the right one gets out.
        let wrong = udp("192.0.2.200", "203.0.113.1", b"forged");
        let mut errors = Vec::new();
        let fine = udp(&own, "203.0.113.1", b"fine");
        for packet in [&wrong, &fine] {
            let segments = vec![StaticSegment::new(12, packet[12..20].to_vec())];
            let template = Definition::Template(Template::new(segments).unwrap());
            let id = tunnel.assign(0, template).await.unwrap();
            while !tunnel.with_contexts(|contexts| contexts.is_acknowledged(id)) {
                let event = within(tunnel.recv()).await.unwrap().unwrap();
                errors.extend(datagram(event));
            }
            let short = tunnel.with_contexts(|contexts| contexts.compress(id, packet));
            tunnel.send_datagram(&short.unwrap()).await.unwrap();
        }
        assert_eq!(within(out.recv()).await.unwrap(), fine);
        while errors.is_empty() {
            let event = within(tunnel.recv()).await.unwrap().unwrap();
            errors.extend(datagram(event));
        }
        assert_eq!(icmp_type(&errors[0]), 3);

        // A capsule that breaks the rules ends the tunnel.
        let id = tunnel.assign(0, Definition::Derived(DerivedFields::IP));
        id.await.unwrap();
        let bad = whitetext::capsule::Capsule::new(
            whitetext::datagram_compression::DERIVED_ASSIGN,
            vec![3, 0, 4],
        );
        tunnel.send_capsule(&bad).await.unwrap();
        while let Some(Ok(_)) = within(tunnel.recv()).await {}
    }
}

#[tokio::test]
async fn others_see_no_contexts() {
    // A client that does not offer it, and a proxy that does not know it.
    let (port, into, _out) = proxy(COMPRESSION).await;
    for (i, client) in clients().iter().enumerate() {
        let (mut tunnel, _) = raw_tunnel(client, port, &HeaderMap::new()).await;
        let own = format!("192.0.2.{}", i + 2);
        for _ in 0..5 {
            let packet = udp("203.0.113.1", &own, b"data");
            into.send(packet.clone()).await.unwrap();
            loop {
                let Event::Capsule(capsule) = within(tunnel.recv()).await.unwrap().unwrap() else {
                    panic!("too long");
                };
                assert!(!is_context_capsule(capsule.capsule_type));
                if capsule.capsule_type == DATAGRAM {
                    assert_eq!(capsule.value[0], 0);
                    assert_eq!(capsule.value.len(), 1 + packet.len());
                    break;
                }
            }
        }
    }
    let (mut accepted, port) = server(None).await;
    for client in clients_with(|builder| builder.datagram_compression(COMPRESSION)) {
        let mut tunnel = open(&client, port).await;
        let (headers, raw) = within(accepted.recv()).await.unwrap();
        assert!(headers.contains(HeaderName::HTTP_DATAGRAM_CONTEXTS));
        let mut raw = IpTunnel::new(raw, Role::Proxy);
        let everywhere = RouteSet::from_prefixes([prefix("0.0.0.0/0")]);
        raw.assign_addresses(&[assigned(0, "192.0.2.2/32")])
            .await
            .unwrap();
        raw.advertise_routes(everywhere).await.unwrap();
        for _ in 0..2 {
            next(&mut tunnel).await;
        }
        for _ in 0..5 {
            let packet = udp("192.0.2.2", "203.0.113.1", b"data");
            tunnel.send(&packet).await.unwrap();
            assert_eq!(next(&mut raw).await, IpEvent::Packet(packet));
        }
    }
}

/// Serves `connect-ip` requests without a look at them, with the header
/// field of `compression`: the header section and tunnel of each, and the
/// port.
async fn server(
    compression: Option<DatagramCompression>,
) -> (mpsc::UnboundedReceiver<(HeaderMap, Tunnel)>, u16) {
    let (out, tunnels) = mpsc::unbounded_channel();
    let service = move |request: Request<Body>| {
        let out = out.clone();
        let headers = request.head.headers.clone();
        let accept = Accept::read(request, UPGRADE_TOKEN).unwrap();
        let (mut response, upgrade) = accept.accept();
        if let Some(compression) = compression {
            compression.offer(Layout::Ip, &mut response.head.headers);
        }
        tokio::spawn(async move { out.send((headers, upgrade.await.unwrap())) });
        std::future::ready(response)
    };
    (tunnels, start(service).await)
}

#[tokio::test]
async fn senders_learn_the_mtu_of_a_client() {
    let (port, into, mut out) = proxy(COMPRESSION).await;
    let limited = COMPRESSION.accept(Capabilities {
        mtu: Some(1300),
        ..Capabilities::default()
    });
    let clients = clients_with(|builder| builder.datagram_compression(limited));
    for (i, client) in clients.iter().enumerate() {
        let mut tunnel = open(client, port).await;
        for _ in 0..2 {
            next(&mut tunnel).await;
        }
        let own = format!("192.0.2.{}", i + 2);
        let own6 = format!("2001:db8::{}", i + 2);
        for (own, host, kind, headers) in [
            (&own, "203.0.113.1", 3, 28),
            (&own6, "2001:db8:1::1", 2, 48),
        ] {
            let of_len = |len: usize| udp(host, own, &vec![1; len - headers]);
            into.send(of_len(1301)).await.unwrap();
            let error = within(out.recv()).await.unwrap();
            assert_eq!(icmp_type(&error), kind);
            let at = if kind == 3 { 20 } else { 40 };
            // The next-hop MTU.
            assert_eq!(error[at + 6..at + 8], 1300u16.to_be_bytes());
            assert!(error.windows(4).any(|w| w == &of_len(1301)[..4]));
            into.send(of_len(1300)).await.unwrap();
            let IpEvent::Packet(packet) = next(&mut tunnel).await else {
                panic!("no packet");
            };
            assert_eq!(packet.len(), 1300);
        }
        assert_eq!(tunnel.link().local_addresses()[0].prefix.addr(), addr(&own));
    }
}

#[tokio::test]
async fn relays_acknowledge_contexts() {
    let (mut tunnels, port) = server(Some(COMPRESSION)).await;
    for client in clients_with(|builder| builder.datagram_compression(COMPRESSION)) {
        let tunnel = open(&client, port).await;
        // It never has a packet to send.
        let (device, _to_device, mut from_device) = Memory::new();
        let relay = tokio::spawn(tunnel.relay(device, |_| {}));
        let (headers, raw) = within(tunnels.recv()).await.unwrap();
        let mut proxy = CompressedTunnel::new(raw, COMPRESSION.proxy(Layout::Ip, &headers));
        let mut link = Link::new(Role::Proxy);
        let everywhere = RouteSet::from_prefixes([prefix("0.0.0.0/0")]);
        for capsule in [
            link.assign(&[assigned(0, "192.0.2.2/32")]).unwrap(),
            link.advertise(everywhere).unwrap(),
        ] {
            proxy.send_capsule(&capsule).await.unwrap();
        }
        let packet = udp("203.0.113.1", "192.0.2.2", b"data");
        for context_id in [1, 3] {
            while !proxy.with_contexts(|contexts| contexts.is_open(context_id)) {
                proxy.send(&packet).await.unwrap();
            }
            let acknowledged = Received::Acknowledged { context_id };
            let acknowledged = CompressedEvent::Context(acknowledged);
            assert_eq!(within(proxy.recv()).await.unwrap().unwrap(), acknowledged);
        }
        proxy.send(&packet).await.unwrap();
        for _ in 0..4 {
            assert_eq!(within(from_device.recv()).await.unwrap(), packet);
        }
        proxy.finish().await.unwrap();
        within(relay).await.unwrap().unwrap();
    }
}
