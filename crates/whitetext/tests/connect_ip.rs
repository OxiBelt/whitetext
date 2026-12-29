//! IP proxying (RFC 9484): tunnels between the high-level client and
//! a server that accepts them itself, over TLS with HTTP/1.1 and HTTP/2.

#![cfg(all(feature = "h1", feature = "connect-ip"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod ip_support;
mod tls_support;

use std::time::Duration;

use ip_support::{Memory, addr, assigned, clients, icmp_type, packet, prefix, start, template};
use tokio::sync::mpsc;
use whitetext::capsule::{Accept, Capsule, Tunnel};
use whitetext::client::Client;
use whitetext::connect_ip::{
    self, ADDRESS_ASSIGN, AssignedAddress, IpEvent, IpTunnel, Rejection, Role, RouteSet, Scope,
    ScopeTarget, Template, UPGRADE_TOKEN, is_mtu_probe_reply, mtu_probe, parse_packet,
};
use whitetext::{
    Body, ErrorKind, HeaderMap, HeaderName, HeaderValue, Request, RequestHead, Response,
    ResponseHead, StatusCode,
};

const LIMIT: Duration = Duration::from_secs(20);

/// Serves `connect-ip` requests without a look at them: the port, and the
/// request and tunnel of each.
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

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(LIMIT, future).await.unwrap()
}

async fn next(tunnel: &mut IpTunnel) -> IpEvent {
    within(tunnel.recv()).await.unwrap().unwrap()
}

#[tokio::test]
async fn addresses_routes_and_packets() {
    let (port, mut tunnels) = server().await;
    for client in clients() {
        let scope = Scope {
            target: ScopeTarget::Prefix(prefix("203.0.113.0/24")),
            ipproto: Some(17),
        };
        let mut client = within(client.connect_ip(&template(port), &scope))
            .await
            .unwrap();
        let (head, tunnel) = within(tunnels.recv()).await.unwrap();
        let seen = connect_ip::check_request(&head, &template(port)).unwrap();
        assert_eq!(seen, scope);
        let mut proxy = IpTunnel::new(tunnel, Role::Proxy);

        // The client asks, and the proxy grants one of two addresses.
        let wanted = [prefix("0.0.0.0/32"), prefix("::/128")];
        let requests = client.request_addresses(&wanted).await.unwrap();
        assert_eq!(
            next(&mut proxy).await,
            IpEvent::AddressRequest(requests.clone())
        );
        let answer = [
            assigned(requests[0].request_id, "192.0.2.11/32"),
            AssignedAddress::refusal(requests[1].request_id, &wanted[1]),
        ];
        proxy.assign_addresses(&answer).await.unwrap();
        assert_eq!(next(&mut client).await, IpEvent::Addresses(answer.to_vec()));

        // Without routes, nothing can be sent.
        let mut out = packet("192.0.2.11", "203.0.113.1", 17, b"to the target");
        let error = client.send(&out).await.unwrap_err();
        assert!(matches!(
            error.kind(),
            ErrorKind::IpPacket(Rejection::Destination)
        ));
        let routes = RouteSet::from_prefixes([prefix("203.0.113.0/24")]).for_protocol(17);
        proxy.advertise_routes(routes.clone()).await.unwrap();
        assert_eq!(next(&mut client).await, IpEvent::Routes(routes.clone()));
        assert_eq!(client.link().peer_routes(), &routes);

        client.send(&out).await.unwrap();
        assert_eq!(next(&mut proxy).await, IpEvent::Packet(out.clone()));
        let mut back = packet("203.0.113.1", "192.0.2.11", 17, &[9; 60_000]);
        proxy.forward(&mut back).await.unwrap();
        // The proxy took one off the hop limit.
        assert_eq!(parse_packet(&back).unwrap().hop_limit, 63);
        assert_eq!(next(&mut client).await, IpEvent::Packet(back));
        out[8] = 1;
        let error = client.forward(&mut out).await.unwrap_err();
        assert!(matches!(
            error.kind(),
            ErrorKind::IpPacket(Rejection::HopLimit)
        ));

        // Refused packets leave the tunnel usable.
        let other = packet("192.0.2.12", "203.0.113.1", 17, b"");
        let error = client.send(&other).await.unwrap_err();
        assert!(matches!(
            error.kind(),
            ErrorKind::IpPacket(Rejection::Source)
        ));
        let error = client.request_addresses(&[]).await.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::IpCapsule(_)));

        // The network behind the client counts once the proxy accepts it.
        let network = RouteSet::from_prefixes([prefix("198.51.100.0/24")]);
        let inside = packet("198.51.100.7", "203.0.113.1", 17, b"");
        client.advertise_routes(network.clone()).await.unwrap();
        for accepted in [false, true] {
            assert_eq!(next(&mut proxy).await, IpEvent::Routes(network.clone()));
            if accepted {
                proxy.accept_routes(network.clone());
            }
            client.send(&inside).await.unwrap();
            let expected = match accepted {
                false => IpEvent::Rejected(inside.clone(), Rejection::Source),
                true => IpEvent::Packet(inside.clone()),
            };
            assert_eq!(next(&mut proxy).await, expected);
            client.advertise_routes(network.clone()).await.unwrap();
        }
        assert_eq!(next(&mut proxy).await, IpEvent::Routes(network));

        client.finish().await.unwrap();
        assert!(within(proxy.recv()).await.is_none());
        proxy.finish().await.unwrap();
        assert!(within(client.recv()).await.is_none());
    }
}

#[tokio::test]
async fn packets_that_do_not_pass_are_reported() {
    let (port, mut tunnels) = server().await;
    for client in clients() {
        let client = client.connect_ip(&template(port), &Scope::any()).await;
        let mut client = client.unwrap();
        let (_, mut tunnel) = within(tunnels.recv()).await.unwrap();
        let datagram = |packet: &[u8]| [&[0], packet].concat();
        // Before any route, and with an address of its own choice.
        let forged = packet("203.0.113.1", "192.0.2.11", 17, b"early");
        tunnel.send_datagram(&datagram(&forged)).await.unwrap();
        assert_eq!(
            next(&mut client).await,
            IpEvent::Rejected(forged, Rejection::Source)
        );
        // Unknown contexts, unknown capsules and empty datagrams are
        // dropped; what is not a packet is reported.
        tunnel.send_datagram(&[2, 1, 2, 3]).await.unwrap();
        tunnel.send_datagram(&[]).await.unwrap();
        tunnel.send(&Capsule::new(0x1234, vec![1])).await.unwrap();
        tunnel.send_datagram(&datagram(b"?")).await.unwrap();
        assert!(matches!(
            next(&mut client).await,
            IpEvent::Rejected(p, Rejection::Malformed(_)) if p == b"?"
        ));
        // A malformed capsule ends the tunnel.
        let malformed = Capsule::new(ADDRESS_ASSIGN, vec![0, 5]);
        tunnel.send(&malformed).await.unwrap();
        let error = within(client.recv()).await.unwrap().unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::IpCapsule(_)));
        assert!(client.recv().await.is_none());
    }
}

#[tokio::test]
async fn address_capsules_over_the_limit_end_the_tunnel() {
    let (port, mut tunnels) = server().await;
    let client = clients().remove(0);
    let mut client = client
        .connect_ip(&template(port), &Scope::any())
        .await
        .unwrap();
    let (_, mut tunnel) = within(tunnels.recv()).await.unwrap();
    let long = Capsule::new(ADDRESS_ASSIGN, vec![0; 70_000]);
    tokio::spawn(async move { tunnel.send(&long).await });
    let error = within(client.recv()).await.unwrap().unwrap_err();
    assert!(matches!(
        error.kind(),
        ErrorKind::IpCapsule(connect_ip::InvalidIpCapsule::TOO_LONG)
    ));
}

#[tokio::test]
async fn tunnels_need_tls_and_a_proxy() {
    let unsupported = |error: whitetext::Error| {
        assert!(matches!(error.kind(), ErrorKind::UnsupportedScheme));
    };
    let any = Scope::any();
    let cleartext = "http://127.0.0.1:9/{target}/{ipproto}/";
    let cleartext = Template::parse(cleartext).unwrap();
    for client in clients() {
        unsupported(client.connect_ip(&cleartext, &any).await.unwrap_err());
    }
    unsupported(
        Client::new()
            .connect_ip(&template(9), &any)
            .await
            .unwrap_err(),
    );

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
    fields.append(
        HeaderName::AUTHORIZATION,
        HeaderValue::from_static("Basic dTpw"),
    );
    for client in clients() {
        let template = template(port);
        let plain = client.connect_ip(&template, &any);
        let with = client.connect_ip_with(&template, &any, fields.clone());
        for (error, status) in [
            (within(plain).await.unwrap_err(), StatusCode::UNAUTHORIZED),
            (within(with).await.unwrap_err(), StatusCode::FORBIDDEN),
        ] {
            let ErrorKind::TunnelRefused(head) = error.kind() else {
                panic!("{error}");
            };
            assert_eq!(head.status, status);
        }
        // The template cannot say what to narrow the tunnel to.
        let fixed = Template::parse(&format!("https://localhost:{port}/vpn")).unwrap();
        let narrow = Scope {
            ipproto: Some(6),
            ..Scope::any()
        };
        let error = client.connect_ip(&fixed, &narrow).await.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::InvalidUri));
    }
}

#[tokio::test]
async fn relays_join_a_device() {
    let (port, mut tunnels) = server().await;
    for client in clients() {
        let client = client.connect_ip(&template(port), &Scope::any()).await;
        let client = client.unwrap();
        let (_, tunnel) = within(tunnels.recv()).await.unwrap();
        let mut proxy = IpTunnel::new(tunnel, Role::Proxy);
        let (device, to_device, mut from_device) = Memory::new();
        let (events, mut seen) = mpsc::unbounded_channel();
        let relay = tokio::spawn(client.relay(device, move |event| {
            events.send(event.clone()).unwrap();
        }));
        let addresses = [
            assigned(0, "192.0.2.11/32"),
            assigned(0, "2001:db8::11/128"),
        ];
        proxy.assign_addresses(&addresses).await.unwrap();
        let everywhere = RouteSet::from_prefixes([prefix("0.0.0.0/0"), prefix("::/0")]);
        proxy.advertise_routes(everywhere.clone()).await.unwrap();
        assert_eq!(
            within(seen.recv()).await,
            Some(IpEvent::Addresses(addresses.to_vec()))
        );
        assert_eq!(within(seen.recv()).await, Some(IpEvent::Routes(everywhere)));

        // Packets go both ways, unchanged; one with a wrong source is
        // dropped.
        for (source, payload) in [("192.0.2.99", "forged"), ("192.0.2.11", "fine")] {
            let out = packet(source, "203.0.113.1", 6, payload.as_bytes());
            to_device.send(out).await.unwrap();
        }
        let out = packet("192.0.2.11", "203.0.113.1", 6, b"fine");
        assert_eq!(next(&mut proxy).await, IpEvent::Packet(out));
        let back = packet("203.0.113.1", "192.0.2.11", 6, b"back");
        proxy.send(&back).await.unwrap();
        assert_eq!(within(from_device.recv()).await, Some(back));

        // The MTU probe is answered without the device.
        let router = "2001:db8::1".parse().unwrap();
        proxy.send(&mtu_probe(router, 1, 1)).await.unwrap();
        let IpEvent::Packet(reply) = next(&mut proxy).await else {
            panic!("no reply");
        };
        assert!(is_mtu_probe_reply(&reply, router, 1));
        assert_eq!(parse_packet(&reply).unwrap().source, addr("2001:db8::11"));

        // Address requests of the proxy are refused, and keep what it has.
        let requests = proxy.request_addresses(&[prefix("::/64")]).await.unwrap();
        let refusal = AssignedAddress::refusal(requests[0].request_id, &prefix("::/64"));
        assert_eq!(next(&mut proxy).await, IpEvent::Addresses(vec![refusal]));

        // Closing the device ends the tunnel.
        drop(to_device);
        assert!(within(proxy.recv()).await.is_none());
        proxy.finish().await.unwrap();
        within(relay).await.unwrap().unwrap();
        assert!(from_device.try_recv().is_err());
    }
}

#[tokio::test]
async fn relays_report_packets_and_end_with_the_peer() {
    let (port, mut tunnels) = server().await;
    for client in clients() {
        let client = client.connect_ip(&template(port), &Scope::any()).await;
        let client = client.unwrap();
        let (_, mut tunnel) = within(tunnels.recv()).await.unwrap();
        let (device, _to_device, mut from_device) = Memory::new();
        let relay = tokio::spawn(client.relay(device, |_| {}));
        let mut link = connect_ip::Link::new(Role::Proxy);
        let address = [assigned(0, "192.0.2.11/32")];
        tunnel.send(&link.assign(&address).unwrap()).await.unwrap();
        let routes = RouteSet::from_prefixes([prefix("203.0.113.0/24")]);
        tunnel.send(&link.advertise(routes).unwrap()).await.unwrap();
        // From outside the routes, and to another address.
        for (source, destination) in [("10.0.0.1", "192.0.2.11"), ("203.0.113.1", "192.0.2.12")] {
            let wrong = packet(source, destination, 6, b"payload");
            tunnel
                .send_datagram(&[&[0], &wrong[..]].concat())
                .await
                .unwrap();
            let reply = within(tunnel.recv()).await.unwrap().unwrap();
            let whitetext::capsule::Event::Capsule(reply) = reply else {
                panic!("skipped");
            };
            let info = parse_packet(&reply.value[1..]).unwrap();
            assert_eq!(info.source, addr("192.0.2.11"));
            assert_eq!(info.destination, addr(source));
            assert_eq!(icmp_type(&reply.value[1..]), 3);
        }
        tunnel.finish().await.unwrap();
        within(relay).await.unwrap().unwrap();
        assert!(within(tunnel.recv()).await.is_none());
        assert!(from_device.recv().await.is_none());
    }
}

#[tokio::test]
async fn probes_get_answers() {
    let (port, mut tunnels) = server().await;
    // From an address that has no route.
    let router = "2001:db8:ffff::1".parse().unwrap();
    let probe = mtu_probe(router, 7, 0);
    for client in clients() {
        for (leases, own) in [
            (&["2001:db8:1::/64"][..], "2001:db8:1::1"),
            (&["2001:db8:1::/64", "2001:db8:2::7/128"], "2001:db8:2::7"),
        ] {
            for relayed in [true, false] {
                let mut client = within(client.connect_ip(&template(port), &Scope::any()))
                    .await
                    .unwrap();
                let (_, mut tunnel) = within(tunnels.recv()).await.unwrap();
                let leases: Vec<_> = leases.iter().map(|lease| assigned(0, lease)).collect();
                let mut link = connect_ip::Link::new(Role::Proxy);
                tunnel.send(&link.assign(&leases).unwrap()).await.unwrap();
                tunnel
                    .send_datagram(&[&[0], &probe[..]].concat())
                    .await
                    .unwrap();
                let (device, _to_device, mut from_device) = Memory::new();
                if relayed {
                    tokio::spawn(client.relay(device, |_| {}));
                } else {
                    assert_eq!(next(&mut client).await, IpEvent::Addresses(leases));
                    let IpEvent::Packet(probe) = next(&mut client).await else {
                        panic!("no probe");
                    };
                    assert!(client.reply_to_echo(&probe).await.unwrap());
                    let other = packet("203.0.113.1", "192.0.2.1", 6, b"payload");
                    assert!(!client.reply_to_echo(&other).await.unwrap());
                }
                let reply = within(tunnel.recv()).await.unwrap().unwrap();
                let whitetext::capsule::Event::Capsule(reply) = reply else {
                    panic!("skipped");
                };
                let reply = &reply.value[1..];
                assert!(is_mtu_probe_reply(reply, router, 7));
                assert_eq!(parse_packet(reply).unwrap().source, addr(own));
                assert!(from_device.try_recv().is_err());
            }
        }
    }
}
