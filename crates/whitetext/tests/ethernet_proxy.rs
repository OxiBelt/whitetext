//! The Ethernet proxy (draft-ietf-masque-connect-ethernet-18) of the
//! high-level server, with the high-level client, over TLS with HTTP/1.1 and
//! HTTP/2.

#![cfg(all(feature = "h1", feature = "connect-ethernet"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod ethernet_support;
mod tls_support;

use std::sync::Arc;
use std::time::Duration;

use ethernet_support::{Memory, clients, frame, host, start, template, within};
use tokio::sync::mpsc;
use whitetext::capsule::Config;
use whitetext::client::Client;
use whitetext::connect_ethernet::{
    DropReason, EthernetTunnel, Link, SourceFilter, Template, UPGRADE_TOKEN,
};
use whitetext::proxy_status::ErrorType;
use whitetext::server::{EthernetClient, EthernetProxy, EthernetSegment, Server, Service};
use whitetext::uri_template::Variables;
use whitetext::{
    Body, Error, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead,
    Response, ResponseHead, StatusCode, Uri,
};

/// The segment's side of a client's port.
struct Port {
    client: EthernetClient,
    device: Arc<Memory>,
    into: mpsc::Sender<Vec<u8>>,
    out: mpsc::Receiver<Vec<u8>>,
}

/// A segment with a memory device for each client, which is one host behind
/// an MTU of 1500, and what gives the segment's side of them.
fn segment() -> (impl EthernetSegment, mpsc::UnboundedReceiver<Port>) {
    let (ports, attached) = mpsc::unbounded_channel();
    let attach = move |client: EthernetClient| {
        let ports = ports.clone();
        async move {
            if client.variables().get("vlan").is_some_and(|v| v != "42") {
                return Err(ErrorType::DestinationUnavailable);
            }
            let (device, into, out) = Memory::new();
            let device = Arc::new(device);
            let port = Port {
                client,
                device: Arc::clone(&device),
                into,
                out,
            };
            ports
                .send(port)
                .map_err(|_| ErrorType::ProxyInternalError)?;
            let link = Link::new().mtu(1500).sources(SourceFilter::first(1));
            Ok((device, link))
        }
    };
    (attach, attached)
}

async fn teapot(_: Request<Body>) -> Response<Body> {
    let teapot = StatusCode::from_u16(418).unwrap();
    Response::new(ResponseHead::new(teapot), Body::empty())
}

fn proxy(template: Template) -> (EthernetProxy<impl EthernetSegment, impl Service>, Ports) {
    let (segment, ports) = segment();
    let proxy = EthernetProxy::new(template, segment, teapot);
    (proxy.name("proxy.example"), ports)
}

type Ports = mpsc::UnboundedReceiver<Port>;

async fn open(client: &Client, port: u16) -> Result<EthernetTunnel, Error> {
    within(client.connect_ethernet(&template(port))).await
}

#[tokio::test]
async fn frames_go_through_the_proxy() {
    let (proxy, mut ports) = proxy(template(1));
    let port = start(proxy).await;
    for client in clients() {
        let mut tunnel = open(&client, port).await.unwrap();
        let mut segment = within(ports.recv()).await.unwrap();
        assert!(segment.client.variables().is_empty());
        assert!(segment.client.tls().is_some());
        let path = segment.client.head().path.as_ref().unwrap();
        assert_eq!(path.as_str(), "/.well-known/masque/ethernet/");

        let sent = frame(host(1), host(2), &[3; 1500]);
        tunnel.send(&sent).await.unwrap();
        assert_eq!(within(segment.out.recv()).await.unwrap(), sent);
        // The link limits the client only.
        let back = frame(host(2), host(1), &[4; 9000]);
        segment.into.send(back.clone()).await.unwrap();
        assert_eq!(within(tunnel.recv()).await.unwrap().unwrap(), back);

        // Another host's address, and too large.
        tunnel.send(&frame(host(2), host(3), b"")).await.unwrap();
        let large = frame(host(1), host(2), &[3; 1501]);
        tunnel.send(&large).await.unwrap();
        tunnel.send(&sent).await.unwrap();
        assert_eq!(within(segment.out.recv()).await.unwrap(), sent);
        let dropped = segment.device.dropped.lock().unwrap().clone();
        assert_eq!(dropped, [DropReason::Source, DropReason::Oversized]);

        // The end of the client gives the device back.
        tunnel.finish().await.unwrap();
        assert!(within(tunnel.recv()).await.is_none());
        let device = Arc::downgrade(&segment.device);
        drop(segment.device);
        while device.upgrade().is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(segment.out.recv().await.is_none());
    }
}

#[tokio::test]
async fn clients_have_ports_of_their_own() {
    let (proxy, mut ports) = proxy(template(1));
    let port = start(proxy).await;
    for client in clients() {
        let mut first = open(&client, port).await.unwrap();
        let first_port = within(ports.recv()).await.unwrap();
        let mut second = open(&client, port).await.unwrap();
        let mut second_port = within(ports.recv()).await.unwrap();
        // The proxy passes nothing between them, and one may go.
        let sent = frame(host(1), host(2), b"first");
        first.send(&sent).await.unwrap();
        drop(first_port);
        assert!(within(first.recv()).await.is_none());
        let sent = frame(host(2), host(1), b"second");
        second.send(&sent).await.unwrap();
        assert_eq!(within(second_port.out.recv()).await.unwrap(), sent);
        second_port.into.send(sent.clone()).await.unwrap();
        assert_eq!(within(second.recv()).await.unwrap().unwrap(), sent);
    }
}

/// The status and the error of `Proxy-Status` of a refusal.
fn refusal(error: &Error) -> (u16, Option<&str>) {
    let ErrorKind::TunnelRefused(head) = error.kind() else {
        panic!("{error}");
    };
    let field = head.headers.get(HeaderName::PROXY_STATUS).map(|value| {
        let value = std::str::from_utf8(value.as_bytes()).unwrap();
        value.strip_prefix("proxy.example;error=").unwrap()
    });
    (head.status.as_u16(), field)
}

/// Sends a `connect-ethernet` request for `uri` with `fields`.
async fn request(client: &Client, uri: &str, fields: &[(HeaderName, &'static str)]) -> Error {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    for (name, value) in fields {
        let value = HeaderValue::from_static(value);
        head.headers.append(name.clone(), value);
    }
    let opened = client.open_tunnel(head, UPGRADE_TOKEN, Config::default());
    within(opened).await.unwrap_err()
}

#[tokio::test]
async fn refusals() {
    let vlans = Template::parse("https://proxy.example/vlan/{vlan}/").unwrap();
    let (proxy, mut ports) = proxy(vlans);
    let port = start(proxy).await;
    let own = format!("https://127.0.0.1:{port}/vlan/{{vlan}}/");
    let own = Template::parse(&own).unwrap();
    for client in clients() {
        for (vlan, refused) in [("42", None), ("7", Some("destination_unavailable"))] {
            let mut variables = Variables::new();
            variables.set("vlan", vlan);
            let opened = client.connect_ethernet_with(&own, &variables, HeaderMap::new());
            match (within(opened).await, refused) {
                (Ok(_), None) => {
                    let port = ports.recv().await.unwrap();
                    assert_eq!(port.client.variables()["vlan"], "42");
                }
                (Err(error), Some(_)) => assert_eq!(refusal(&error), (503, refused)),
                (other, _) => panic!("{other:?}"),
            }
        }
        let base = format!("https://127.0.0.1:{port}");
        let vlan = format!("{base}/vlan/42/");
        for (uri, fields, status) in [
            (format!("{base}/other/"), vec![], 404),
            (format!("{base}/vlan/%ff/"), vec![], 404),
            (vlan.clone(), vec![(HeaderName::EARLY_DATA, "1")], 425),
            (vlan, vec![(HeaderName::CONTENT_TYPE, "text/plain")], 400),
        ] {
            let error = request(&client, &uri, &fields).await;
            assert_eq!(refusal(&error), (status, None), "{uri}");
        }
        assert!(ports.try_recv().is_err());
        let response = within(client.get(&format!("{base}/vlan/42/"))).await;
        assert_eq!(response.unwrap().status().as_u16(), 418);
    }
}

#[tokio::test]
async fn cleartext_needs_permission() {
    for allowed in [false, true] {
        let (proxy, mut ports) = proxy(template(1));
        let server = Server::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(server.serve(proxy.allow_cleartext(allowed)));
        let uri = format!("http://127.0.0.1:{port}/.well-known/masque/ethernet/");
        let client = Client::new();
        if allowed {
            let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
            let head = RequestHead::from_uri(Method::GET, uri);
            let opened = client.open_tunnel(head, UPGRADE_TOKEN, Config::default());
            let _tunnel = within(opened).await.unwrap();
            assert!(ports.recv().await.unwrap().client.tls().is_none());
        } else {
            let error = request(&client, &uri, &[]).await;
            assert_eq!(refusal(&error), (403, Some("http_request_denied")));
            assert!(ports.try_recv().is_err());
        }
    }
}

/// An idle timeout that is long next to the time between frames, so that a
/// busy machine that stops a test for a while does not end a tunnel early.
const IDLE: Duration = Duration::from_secs(2);

#[tokio::test]
async fn idle_tunnels_end() {
    let (proxy, mut ports) = proxy(template(1));
    let port = start(proxy.idle_timeout(Some(IDLE))).await;
    for client in clients() {
        let mut tunnel = open(&client, port).await.unwrap();
        let mut segment = within(ports.recv()).await.unwrap();
        let start = tokio::time::Instant::now();
        // Frames either way keep it open for longer than that.
        for n in 0..5 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let frame = frame(host(1), host(2), &[n]);
            if n % 2 == 0 {
                segment.into.send(frame).await.unwrap();
                assert!(within(tunnel.recv()).await.unwrap().is_ok());
            } else {
                tunnel.send(&frame).await.unwrap();
                assert!(within(segment.out.recv()).await.is_some());
            }
        }
        assert!(within(tunnel.recv()).await.is_none());
        assert!(start.elapsed() >= Duration::from_millis(4400));
    }
}

#[tokio::test]
async fn dropped_frames_keep_no_tunnel_open() {
    let (proxy, mut ports) = proxy(template(1));
    let port = start(proxy.idle_timeout(Some(IDLE))).await;
    for client in clients() {
        let tunnel = open(&client, port).await.unwrap();
        let mut segment = within(ports.recv()).await.unwrap();
        let (mut sender, mut receiver) = tunnel.split();
        sender
            .send(&frame(host(1), host(2), b"first"))
            .await
            .unwrap();
        assert!(within(segment.out.recv()).await.is_some());
        let flood = tokio::spawn(async move {
            // Of another host than the first one.
            while sender
                .send(&frame(host(3), host(2), b"forged"))
                .await
                .is_ok()
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        assert!(!matches!(within(receiver.recv()).await, Some(Ok(_))));
        assert!(segment.out.try_recv().is_err());
        assert!(!segment.device.dropped.lock().unwrap().is_empty());
        flood.abort();
    }
}

#[tokio::test]
async fn lost_clients_give_their_port_back() {
    let (proxy, mut ports) = proxy(template(1));
    let port = start(proxy).await;
    for client in clients() {
        let tunnel = open(&client, port).await.unwrap();
        let mut segment = within(ports.recv()).await.unwrap();
        let device = Arc::downgrade(&segment.device);
        drop(segment.device);
        // Without the end of the stream.
        drop(tunnel);
        assert!(within(segment.out.recv()).await.is_none());
        assert!(device.upgrade().is_none());
    }
}

#[tokio::test]
async fn sites_are_joined() {
    // The VPN of §8.2: a segment on either side.
    let (ports, mut attached) = mpsc::unbounded_channel();
    let attach = move |_: EthernetClient| {
        let ports = ports.clone();
        async move {
            let (device, into, out) = Memory::new();
            ports.send((into, out)).unwrap();
            Ok::<_, ErrorType>((device, Link::new()))
        }
    };
    let port = start(EthernetProxy::new(template(1), attach, teapot)).await;
    for client in clients() {
        let tunnel = open(&client, port).await.unwrap();
        let (into_proxy, mut from_proxy) = attached.recv().await.unwrap();
        let (device, into_client, mut from_client) = Memory::new();
        let relay = tokio::spawn(tunnel.relay(device));
        for n in 1..20 {
            // Every host of either side, and the protocols of bridges.
            let there = frame(host(n), host(100 + n), &[n]);
            into_client.send(there.clone()).await.unwrap();
            assert_eq!(within(from_proxy.recv()).await.unwrap(), there);
            let bridges = "01:80:c2:00:00:00".parse().unwrap();
            let back = frame(host(100 + n), bridges, &[n]);
            into_proxy.send(back.clone()).await.unwrap();
            assert_eq!(within(from_client.recv()).await.unwrap(), back);
        }
        drop(into_client);
        within(relay).await.unwrap().unwrap();
        assert!(within(from_proxy.recv()).await.is_none());
    }
}
