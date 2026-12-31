//! Ethernet proxying (draft-ietf-masque-connect-ethernet-18): tunnels
//! between the high-level client and a server that accepts them itself,
//! over TLS with HTTP/1.1 and HTTP/2.

#![cfg(all(feature = "h1", feature = "connect-ethernet"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod ethernet_support;
mod tls_support;

use std::sync::Arc;

use ethernet_support::{Memory, clients, frame, host, start, template, within};
use tokio::sync::mpsc;
use whitetext::capsule::{Accept, Capsule, CapsuleError, Tunnel};
use whitetext::client::Client;
use whitetext::connect_ethernet::{
    self, DropReason, EthernetTunnel, Link, MAX_FRAME_LEN, MacAddr, SourceFilter, Template,
    UPGRADE_TOKEN,
};
use whitetext::uri_template::Variables;
use whitetext::{
    Body, ErrorKind, HeaderMap, HeaderName, HeaderValue, Request, RequestHead, Response,
    ResponseHead, StatusCode,
};

/// Serves `connect-ethernet` requests without a look at them: the port, and
/// the request and tunnel of each.
async fn server() -> (u16, mpsc::UnboundedReceiver<(RequestHead, Tunnel)>) {
    let (out, tunnels) = mpsc::unbounded_channel();
    let service = move |request: Request<Body>| {
        let out = out.clone();
        async move {
            let accept = match Accept::read(request, UPGRADE_TOKEN) {
                Ok(accept) => accept,
                Err(refusal) => return refusal,
            };
            let head = accept.head().clone();
            let (response, upgrade) = accept.accept();
            tokio::spawn(async move { out.send((head, upgrade.await.unwrap())) });
            response
        }
    };
    (start(service).await, tunnels)
}

async fn next(tunnel: &mut EthernetTunnel) -> Vec<u8> {
    within(tunnel.recv()).await.unwrap().unwrap()
}

#[tokio::test]
async fn frames_go_both_ways() {
    let (port, mut tunnels) = server().await;
    for client in clients() {
        let template = template(port);
        let mut client = within(client.connect_ethernet(&template)).await.unwrap();
        let (head, tunnel) = within(tunnels.recv()).await.unwrap();
        connect_ethernet::check_request(&head, &template).unwrap();
        assert!(whitetext::capsule::is_signaled(&head.headers));
        let mut proxy = EthernetTunnel::new(tunnel, Link::new());

        // A broadcast, the largest frame, one without a payload.
        for sent in [
            frame(host(1), MacAddr::BROADCAST, b"who has"),
            frame(host(1), host(2), &vec![7; MAX_FRAME_LEN - 14]),
            frame(host(1), host(2), b""),
        ] {
            client.send(&sent).await.unwrap();
            assert_eq!(next(&mut proxy).await, sent);
            proxy.send(&sent).await.unwrap();
            assert_eq!(next(&mut client).await, sent);
        }

        // What is no frame is not sent, and the tunnel goes on.
        let error = client.send(&[0; 13]).await.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::EthernetFrame(_)));
        assert_eq!(error.to_string(), "Ethernet frame ends inside its header");

        client.finish().await.unwrap();
        assert!(within(proxy.recv()).await.is_none());
        proxy.finish().await.unwrap();
        assert!(within(client.recv()).await.is_none());
    }
}

/// Sends what a link with an MTU of 1500 that takes host 1 only drops, and
/// then a frame that it takes.
async fn send_mixed(tunnel: &mut Tunnel) -> Vec<u8> {
    let last = frame(host(1), host(2), &[1; 1500]);
    for frame in [
        &frame(host(9), host(2), b"forged")[..],
        &frame(host(1), host(2), &[1; 1501]),
        &frame(host(1), host(2), &[1; 70_000]),
        &[0; 13],
        &[],
    ] {
        let datagram = [&[0], frame].concat();
        tunnel.send_datagram(&datagram).await.unwrap();
    }
    // Another context, no context, and another capsule.
    tunnel.send_datagram(&[2, 1, 2, 3]).await.unwrap();
    tunnel.send_datagram(&[]).await.unwrap();
    tunnel.send(&Capsule::new(0x1234, vec![1])).await.unwrap();
    let datagram = [&[0], &last[..]].concat();
    tunnel.send_datagram(&datagram).await.unwrap();
    last
}

fn strict() -> Link {
    Link::new().mtu(1500).sources(SourceFilter::only([host(1)]))
}

#[tokio::test]
async fn links_drop_frames() {
    let (port, mut tunnels) = server().await;
    for client in clients() {
        let client = within(client.connect_ethernet(&template(port))).await;
        let mut client = client.unwrap().with_link(strict());
        let (_, mut tunnel) = within(tunnels.recv()).await.unwrap();
        let sent = tokio::spawn(async move { (send_mixed(&mut tunnel).await, tunnel) });
        let received = next(&mut client).await;
        let (last, tunnel) = sent.await.unwrap();
        assert_eq!(received, last);
        let counts = client.dropped();
        assert_eq!(
            (counts.malformed, counts.oversized, counts.source),
            (2, 2, 1)
        );
        // The peer went away without an end.
        drop(tunnel);
        assert!(within(client.recv()).await.unwrap().is_err());
        assert!(within(client.recv()).await.is_none());
    }
}

#[tokio::test]
async fn streams_that_end_in_a_capsule_fail() {
    let (port, mut tunnels) = server().await;
    let client = clients().remove(0);
    let client = within(client.connect_ethernet(&template(port))).await;
    let (_, tunnel) = within(tunnels.recv()).await.unwrap();
    let (mut sender, _receiver) = tunnel.split();
    // Cancelled while it writes a frame that the client does not read.
    let large = vec![0; 32 << 20];
    let sending = sender.send_datagram(&large);
    let cut = tokio::time::timeout(std::time::Duration::from_millis(200), sending);
    assert!(cut.await.is_err());
    let mut client = client.unwrap();
    let end = tokio::spawn(async move { client.recv().await });
    let _ = sender.finish().await;
    let error = within(end).await.unwrap().unwrap().unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::Capsule(CapsuleError::Truncated)),
        "{error:?}"
    );
}

#[tokio::test]
async fn relays_join_a_device() {
    let (port, mut tunnels) = server().await;
    for client in clients() {
        let client = within(client.connect_ethernet(&template(port))).await;
        let client = client.unwrap().with_link(strict());
        let (_, mut tunnel) = within(tunnels.recv()).await.unwrap();
        let (device, to_device, mut from_device) = Memory::new();
        let device = Arc::new(device);
        let relay = tokio::spawn(client.relay(Arc::clone(&device)));

        // The device learns what did not reach it.
        let last = send_mixed(&mut tunnel).await;
        assert_eq!(within(from_device.recv()).await, Some(last));
        let dropped = device.dropped.lock().unwrap().clone();
        assert_eq!(
            dropped,
            [
                DropReason::Source,
                DropReason::Oversized,
                DropReason::Oversized,
                DropReason::Malformed,
                DropReason::Malformed,
            ]
        );
        assert!(from_device.try_recv().is_err());

        // Runts of the device are dropped too.
        let mut proxy = EthernetTunnel::new(tunnel, Link::new());
        let out = frame(host(1), host(2), b"out");
        for sent in [vec![0; 5], out.clone()] {
            to_device.send(sent).await.unwrap();
        }
        assert_eq!(next(&mut proxy).await, out);

        // A device that has no room loses frames, and the tunnel goes on.
        for n in 0..80 {
            let frame = frame(host(1), host(2), &[n]);
            proxy.send(&frame).await.unwrap();
        }
        // Closing the device ends the tunnel.
        drop(to_device);
        assert!(within(proxy.recv()).await.is_none());
        proxy.finish().await.unwrap();
        within(relay).await.unwrap().unwrap();
        drop(device);
        let mut kept = 0;
        while from_device.recv().await.is_some() {
            kept += 1;
        }
        assert_eq!(kept, 64);
    }
}

#[tokio::test]
async fn devices_get_no_frame_over_their_limit() {
    let (port, mut tunnels) = server().await;
    for client in clients() {
        let client = within(client.connect_ethernet(&template(port))).await;
        let (_, tunnel) = within(tunnels.recv()).await.unwrap();
        let (device, _to_device, mut from_device) = Memory::new();
        let device = Arc::new(device);
        // The link takes frames of any size.
        let relay = tokio::spawn(client.unwrap().relay(Arc::clone(&device)));
        let mut proxy = EthernetTunnel::new(tunnel, Link::new());
        let largest = frame(host(1), host(2), &vec![7; MAX_FRAME_LEN - 14]);
        proxy.send(&[&largest[..], &[7]].concat()).await.unwrap();
        proxy.send(&largest).await.unwrap();
        assert_eq!(within(from_device.recv()).await, Some(largest));
        assert_eq!(*device.dropped.lock().unwrap(), [DropReason::Oversized]);
        proxy.finish().await.unwrap();
        within(relay).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn relays_end_with_the_peer() {
    let (port, mut tunnels) = server().await;
    for client in clients() {
        for clean in [true, false] {
            let client = within(client.connect_ethernet(&template(port))).await;
            let client = client.unwrap();
            let (_, mut tunnel) = within(tunnels.recv()).await.unwrap();
            let (device, _to_device, mut from_device) = Memory::new();
            let relay = tokio::spawn(client.relay(device));
            if clean {
                tunnel.finish().await.unwrap();
                within(relay).await.unwrap().unwrap();
                assert!(within(tunnel.recv()).await.is_none());
            } else {
                drop(tunnel);
                assert!(within(relay).await.unwrap().is_err());
            }
            assert!(from_device.recv().await.is_none());
        }
    }
}

#[tokio::test]
async fn templates_may_have_variables() {
    let (port, mut tunnels) = server().await;
    let template = format!("https://127.0.0.1:{port}/l2/{{site}}/{{?vlan}}");
    let template = Template::parse(&template).unwrap();
    let mut variables = Variables::new();
    variables.set("site", "Zürich/1").set("vlan", "42");
    for client in clients() {
        let opened = client.connect_ethernet_with(&template, &variables, HeaderMap::new());
        let _client = within(opened).await.unwrap();
        let (head, _tunnel) = within(tunnels.recv()).await.unwrap();
        let seen = connect_ethernet::check_request(&head, &template).unwrap();
        assert_eq!(seen["site"], "Zürich/1");
        assert_eq!(seen["vlan"], "42");
    }
}

#[tokio::test]
async fn tunnels_need_tls_and_a_proxy() {
    let unsupported = |error: whitetext::Error| {
        assert!(matches!(error.kind(), ErrorKind::UnsupportedScheme));
    };
    let cleartext = Template::parse("http://127.0.0.1:9/ethernet/").unwrap();
    for client in clients() {
        unsupported(client.connect_ethernet(&cleartext).await.unwrap_err());
    }
    let plain = Client::new();
    unsupported(plain.connect_ethernet(&template(9)).await.unwrap_err());

    let refuse = |request: Request<Body>| async move {
        // Only the request with the credentials gets as far as 403.
        let authorized = request.head.headers.get(HeaderName::AUTHORIZATION);
        Response::new(
            ResponseHead::new(match authorized {
                Some(value) if value.as_bytes() == b"Basic dTpw" => StatusCode::FORBIDDEN,
                _ => StatusCode::UNAUTHORIZED,
            }),
            Body::empty(),
        )
    };
    let port = start(refuse).await;
    let mut fields = HeaderMap::new();
    let credentials = HeaderValue::from_static("Basic dTpw");
    fields.append(HeaderName::AUTHORIZATION, credentials);
    let none = Variables::new();
    for client in clients() {
        let template = template(port);
        let plain = client.connect_ethernet(&template);
        let with = client.connect_ethernet_with(&template, &none, fields.clone());
        for (error, status) in [
            (within(plain).await.unwrap_err(), StatusCode::UNAUTHORIZED),
            (within(with).await.unwrap_err(), StatusCode::FORBIDDEN),
        ] {
            let ErrorKind::TunnelRefused(head) = error.kind() else {
                panic!("{error}");
            };
            assert_eq!(head.status, status);
        }
    }
}
