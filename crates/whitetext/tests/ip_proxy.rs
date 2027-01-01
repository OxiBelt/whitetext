//! The IP proxy (RFC 9484) of the high-level server, with the high-level
//! client, over TLS with HTTP/1.1 and HTTP/2.

#![cfg(all(feature = "h1", feature = "connect-ip"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod ip_support;
mod tls_support;

use std::time::Duration;

use ip_support::{Memory, addr, assigned, clients, icmp_type, packet, prefix, start, template};
use tokio::sync::mpsc;
use whitetext::capsule::{Capsule, Config};
use whitetext::client::Client;
use whitetext::connect_ip::{
    ADDRESS_ASSIGN, ADDRESS_REQUEST, AddressPool, IpEvent, IpNetwork, IpNetworkBuilder, IpTunnel,
    ROUTE_ADVERTISEMENT, RouteSet, Scope, ScopeTarget, UPGRADE_TOKEN, echo_reply, parse_packet,
};
use whitetext::server::{IpProxy, Server};
use whitetext::{
    Body, Error, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response,
    ResponseHead, StatusCode, Uri,
};

const LIMIT: Duration = Duration::from_secs(20);

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(LIMIT, future).await.unwrap()
}

async fn teapot(_: Request<Body>) -> Response<Body> {
    Response::new(
        ResponseHead::new(StatusCode::from_u16(418).unwrap()),
        Body::empty(),
    )
}

type Proxy = IpProxy<fn(Request<Body>) -> futures::Teapot>;

mod futures {
    use std::pin::Pin;

    use whitetext::{Body, Response};

    pub(crate) type Teapot = Pin<Box<dyn Future<Output = Response<Body>> + Send>>;
}

/// A network with both IP versions, and its device.
fn builder() -> IpNetworkBuilder {
    IpNetwork::builder()
        .pool(AddressPool::new(prefix("192.0.2.0/24")))
        .unwrap()
        .pool(AddressPool::new(prefix("2001:db8::/64")))
        .unwrap()
}

/// Runs the network of `builder`: the proxy on it, what goes into its
/// device and what comes out.
fn proxy(builder: IpNetworkBuilder) -> (Proxy, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
    let (device, into, out) = Memory::new();
    let (network, driver) = builder.build(device);
    tokio::spawn(driver);
    let inner: fn(Request<Body>) -> futures::Teapot = |request| Box::pin(teapot(request));
    (IpProxy::new(template(1), network, inner), into, out)
}

/// The next event but for the MTU probes, which are answered.
async fn next(tunnel: &mut IpTunnel) -> Option<Result<IpEvent, Error>> {
    loop {
        let event = within(tunnel.recv()).await;
        if let Some(Ok(IpEvent::Packet(packet))) = &event
            && parse_packet(packet).unwrap().destination == addr("ff02::1")
        {
            let link = tunnel.link();
            let mut own = link.local_addresses().iter().map(|a| a.prefix.addr());
            let own = own.next_back().unwrap();
            let reply = echo_reply(packet, own).unwrap();
            tunnel.send(&reply).await.unwrap();
            continue;
        }
        return event;
    }
}

async fn event(tunnel: &mut IpTunnel) -> IpEvent {
    next(tunnel).await.unwrap().unwrap()
}

/// Reads the addresses and routes that a tunnel starts with.
async fn begin(tunnel: &mut IpTunnel) -> RouteSet {
    assert!(matches!(event(tunnel).await, IpEvent::Addresses(_)));
    match event(tunnel).await {
        IpEvent::Routes(routes) => routes,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn packets_go_through_the_proxy() {
    let routes = ["203.0.113.0/24", "2001:db8:1::/48"].map(prefix);
    let (proxy, into, mut out) = proxy(builder().routes(routes));
    let port = start(proxy).await;
    for (i, client) in clients().iter().enumerate() {
        let any = Scope::any();
        let mut tunnel = within(client.connect_ip(&template(port), &any))
            .await
            .unwrap();
        // Leases go round.
        let own = format!("192.0.2.{}", i + 2);
        let own6 = format!("2001:db8::{}", i + 2);
        let leases = [format!("{own}/32"), format!("{own6}/128")];
        let mut leases = leases.map(|lease| assigned(0, &lease)).to_vec();
        assert_eq!(event(&mut tunnel).await, IpEvent::Addresses(leases.clone()));
        let IpEvent::Routes(routes) = event(&mut tunnel).await else {
            panic!("no routes");
        };
        assert!(routes.contains(addr("203.0.113.1"), 6));
        assert!(!routes.contains(addr("198.51.100.1"), 6));

        // Asking for an address gives the one that is there.
        let requests = tunnel.request_addresses(&[prefix("0.0.0.0/32")]).await;
        leases[0].request_id = requests.unwrap()[0].request_id;
        assert_eq!(event(&mut tunnel).await, IpEvent::Addresses(leases));

        for (own, host) in [(&own, "203.0.113.1"), (&own6, "2001:db8:1::1")] {
            let sent = packet(own, host, 17, b"to the host");
            tunnel.send(&sent).await.unwrap();
            assert_eq!(within(out.recv()).await.unwrap(), sent);
            let back = packet(host, own, 17, b"from the host");
            into.send(back.clone()).await.unwrap();
            let IpEvent::Packet(received) = event(&mut tunnel).await else {
                panic!("no packet");
            };
            assert_eq!(parse_packet(&received).unwrap().hop_limit, 63);
            assert_eq!(received.len(), back.len());
        }
        tunnel.finish().await.unwrap();
        assert!(next(&mut tunnel).await.is_none());
        assert!(out.try_recv().is_err());
    }
}

/// Opens a tunnel without the checks that the client's own has.
async fn raw_tunnel(client: &Client, port: u16) -> whitetext::capsule::Tunnel {
    let uri = template(port).expand(&Scope::any()).unwrap();
    let head = RequestHead::from_uri(Method::GET, uri);
    let opened = client.open_tunnel(head, UPGRADE_TOKEN, Config::default());
    within(opened).await.unwrap().0
}

/// The next IP packet of a raw tunnel that is no MTU probe.
async fn raw_packet(tunnel: &mut whitetext::capsule::Tunnel) -> Vec<u8> {
    loop {
        let event = within(tunnel.recv()).await.unwrap().unwrap();
        if let whitetext::capsule::Event::Capsule(capsule) = event
            && capsule.capsule_type == 0
            && parse_packet(&capsule.value[1..]).unwrap().destination != addr("ff02::1")
        {
            return capsule.value[1..].to_vec();
        }
    }
}

#[tokio::test]
async fn clients_keep_to_their_addresses_and_routes() {
    let routes = ["203.0.113.0/24", "2001:db8:1::/48"].map(prefix);
    let (proxy, _into, mut out) = proxy(builder().routes(routes).mtu(1400));
    let port = start(proxy).await;
    for (i, client) in clients().iter().enumerate() {
        let mut tunnel = raw_tunnel(client, port).await;
        let own = format!("192.0.2.{}", i + 2);
        let own6 = format!("2001:db8::{}", i + 2);
        let big = vec![0; 2000];
        for (source, destination, payload, reported) in [
            // A forged source, no route, and too large.
            ("192.0.2.200", "203.0.113.1", &b"x"[..], Some(3)),
            (&own, "198.51.100.1", b"x", Some(3)),
            (&own, "203.0.113.1", &big, Some(3)),
            (&own6, "2001:db8:2::1", b"x", Some(1)),
            (&own6, "2001:db8:1::1", &big, Some(2)),
            (&own, "127.0.0.1", b"x", Some(3)),
            // Dropped without a report.
            (&own6, "fe80::1", b"x", None),
            (&own6, "ff02::2", b"x", None),
        ] {
            let packet = packet(source, destination, 17, payload);
            let datagram = [&[0], &packet[..]].concat();
            tunnel.send_datagram(&datagram).await.unwrap();
            let Some(kind) = reported else { continue };
            let report = raw_packet(&mut tunnel).await;
            let info = parse_packet(&report).unwrap();
            assert_eq!(info.destination, addr(source));
            let router = if info.source.is_ipv4() {
                "192.0.2.1"
            } else {
                "2001:db8::1"
            };
            assert_eq!(info.source, addr(router));
            assert_eq!(icmp_type(&report), kind, "{source} {destination}");
        }
        // Only this one gets out.
        let fine = packet(&own, "203.0.113.1", 6, b"fine");
        let datagram = [&[0], &fine[..]].concat();
        tunnel.send_datagram(&datagram).await.unwrap();
        assert_eq!(within(out.recv()).await.unwrap(), fine);
        assert!(out.try_recv().is_err());
        // A Request ID may not be used twice: the stream is aborted.
        for _ in 0..2 {
            let request = Capsule::new(ADDRESS_REQUEST, vec![1, 4, 0, 0, 0, 0, 32]);
            tunnel.send(&request).await.unwrap();
        }
        let end = loop {
            match within(tunnel.recv()).await {
                Some(Ok(_)) => {}
                end => break end,
            }
        };
        assert!(matches!(end, Some(Err(_))), "{end:?}");
    }
}

#[tokio::test]
async fn clients_cannot_open_destinations() {
    let (proxy, _into, mut out) = proxy(builder().routes([prefix("203.0.113.0/24")]));
    let port = start(proxy).await;
    for (i, client) in clients().iter().enumerate() {
        let mut tunnel = raw_tunnel(client, port).await;
        // Assigns the proxy every address, and advertises every route.
        let everything = vec![0, 4, 0, 0, 0, 0, 0];
        let capsule = Capsule::new(ADDRESS_ASSIGN, everything);
        tunnel.send(&capsule).await.unwrap();
        let everything = [&[4][..], &[0; 4], &[0xff; 4], &[0]].concat();
        let capsule = Capsule::new(ROUTE_ADVERTISEMENT, everything);
        tunnel.send(&capsule).await.unwrap();
        let own = format!("192.0.2.{}", i + 2);
        for (source, destination) in [(&own[..], "10.0.0.1"), ("192.0.2.200", "203.0.113.1")] {
            let refused = packet(source, destination, 17, b"x");
            let datagram = [&[0], &refused[..]].concat();
            tunnel.send_datagram(&datagram).await.unwrap();
            assert_eq!(icmp_type(&raw_packet(&mut tunnel).await), 3);
        }
        assert!(out.try_recv().is_err());
    }
}

#[tokio::test]
async fn addresses_count_though_the_client_reads_nothing() {
    for client in clients() {
        let (proxy, into, mut out) = proxy(builder());
        let port = start(proxy).await;
        let mut tunnel = raw_tunnel(&client, port).await;
        // More than what the client's side takes while it does not read.
        let large = packet("203.0.113.1", "192.0.2.2", 17, &[0; 60_000]);
        for _ in 0..400 {
            into.send(large.clone()).await.unwrap();
        }
        // Swaps its address, which another client may get from here on.
        let request = Capsule::new(ADDRESS_REQUEST, vec![1, 4, 192, 0, 2, 9, 32]);
        tunnel.send(&request).await.unwrap();
        for own in ["192.0.2.2", "192.0.2.9"] {
            let packet = packet(own, "203.0.113.1", 17, b"x");
            let datagram = [&[0], &packet[..]].concat();
            tunnel.send_datagram(&datagram).await.unwrap();
        }
        let passed = within(out.recv()).await.unwrap();
        assert_eq!(parse_packet(&passed).unwrap().source, addr("192.0.2.9"));
    }
}

#[tokio::test]
async fn link_local_routers() {
    let pool = AddressPool::new(prefix("2001:db8::/64"));
    let pool = pool.with_router(addr("fe80::1")).unwrap();
    let (proxy, _into, mut out) = proxy(IpNetwork::builder().pool(pool).unwrap());
    let port = start(proxy).await;
    for client in clients() {
        let mut tunnel = within(client.connect_ip(&template(port), &Scope::any()))
            .await
            .unwrap();
        begin(&mut tunnel).await;
        let own = tunnel.link().local_addresses()[0].prefix.addr();
        // An answer to no probe, and the answer to the first one.
        let stray = [&[129, 0, 0, 0, 0xab, 0xcd, 0, 0], &[0; 8][..]].concat();
        let stray = packet(&own.to_string(), "fe80::1", 58, &stray);
        tunnel.send(&stray).await.unwrap();
        let Some(Ok(IpEvent::Packet(probe))) = within(tunnel.recv()).await else {
            panic!("no probe");
        };
        assert_eq!(parse_packet(&probe).unwrap().source, addr("fe80::1"));
        let reply = echo_reply(&probe, own).unwrap();
        tunnel.send(&reply).await.unwrap();
        // No other probe follows, and nothing for the link leaves it.
        let more = tokio::time::timeout(Duration::from_secs(4), tunnel.recv());
        assert!(more.await.is_err());
        assert!(out.try_recv().is_err());
    }
}

#[tokio::test]
async fn requests_in_early_data_come_too_early() {
    let (proxy, _into, _out) = proxy(builder());
    let port = start(proxy).await;
    for client in clients() {
        let uri = template(port).expand(&Scope::any()).unwrap();
        let mut head = RequestHead::from_uri(Method::GET, uri);
        let marked = HeaderValue::from_static("1");
        head.headers.append(HeaderName::EARLY_DATA, marked);
        let opened = client.open_tunnel(head, UPGRADE_TOKEN, Config::default());
        let error = within(opened).await.unwrap_err();
        let ErrorKind::TunnelRefused(head) = error.kind() else {
            panic!("{error}");
        };
        assert_eq!(head.status, StatusCode::TOO_EARLY);
    }
}

/// The status and the error of `Proxy-Status` of a refusal.
fn refusal(result: Result<IpTunnel, Error>) -> (u16, Option<String>) {
    let error = result.unwrap_err();
    let ErrorKind::TunnelRefused(head) = error.kind() else {
        panic!("{error}");
    };
    let field = head.headers.get(HeaderName::PROXY_STATUS).map(|value| {
        let value = std::str::from_utf8(value.as_bytes()).unwrap();
        let (name, error) = value.split_once(";error=").unwrap();
        assert_eq!(name, "proxy.example");
        error.to_owned()
    });
    (head.status.as_u16(), field)
}

#[tokio::test]
async fn refusals() {
    let pool = AddressPool::new(prefix("192.0.2.0/30"));
    let network = IpNetwork::builder().pool(pool).unwrap();
    let (proxy, _into, _out) = proxy(network.routes([prefix("203.0.113.0/24")]));
    let port = start(proxy.name("proxy.example")).await;
    let scope = |target, ipproto| Scope { target, ipproto };
    let named = |name: &str| ScopeTarget::Name(name.to_owned());
    for client in clients() {
        for (scope, status, error) in [
            (
                scope(ScopeTarget::Prefix(prefix("198.51.100.0/24")), None),
                502,
                "destination_ip_prohibited",
            ),
            (
                scope(named("localhost"), None),
                502,
                "destination_ip_prohibited",
            ),
            (scope(named("name.invalid"), None), 502, "dns_error"),
            (scope(ScopeTarget::Any, Some(0)), 403, "http_request_denied"),
            (
                scope(ScopeTarget::Any, Some(44)),
                403,
                "http_request_denied",
            ),
        ] {
            let result = within(client.connect_ip(&template(port), &scope)).await;
            assert_eq!(
                refusal(result),
                (status, Some(error.to_owned())),
                "{scope:?}"
            );
        }
        // Outside of the template, and values that are none.
        for (path, status) in [("/other/", 404), ("/.well-known/masque/ip/a/256/", 400)] {
            let uri = format!("https://127.0.0.1:{port}{path}");
            let head = RequestHead::from_uri(Method::GET, Uri::from_bytes(uri.as_bytes()).unwrap());
            let opened = client.open_tunnel(head, UPGRADE_TOKEN, Config::default());
            let error = within(opened).await.unwrap_err();
            assert!(matches!(
                error.kind(),
                ErrorKind::TunnelRefused(head) if head.status.as_u16() == status
            ));
        }
        // The only address is taken, until its tunnel ends.
        let any = Scope::any();
        let mut only = within(client.connect_ip(&template(port), &any))
            .await
            .unwrap();
        begin(&mut only).await;
        let result = within(client.connect_ip(&template(port), &any)).await;
        let limit = "connection_limit_reached".to_owned();
        assert_eq!(refusal(result), (503, Some(limit)));
        drop(only);
        let again = async {
            while client.connect_ip(&template(port), &any).await.is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        within(again).await;
        // Its tunnel was dropped too; wait for the address.
        let free = async {
            loop {
                if let Ok(mut tunnel) = client.connect_ip(&template(port), &any).await {
                    tunnel.finish().await.unwrap();
                    assert!(matches!(next(&mut tunnel).await, Some(Ok(_))));
                    while next(&mut tunnel).await.is_some() {}
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        within(free).await;

        let other = format!("https://127.0.0.1:{port}/");
        let response = within(client.get(&other)).await.unwrap();
        assert_eq!(response.status().as_u16(), 418);
    }
}

#[tokio::test]
async fn cleartext_needs_permission() {
    for allowed in [false, true] {
        let (proxy, _into, _out) = proxy(builder());
        let server = Server::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(server.serve(proxy.name("proxy.example").allow_cleartext(allowed)));
        let uri = format!("http://127.0.0.1:{port}/.well-known/masque/ip/*/*/");
        let head = RequestHead::from_uri(Method::GET, Uri::from_bytes(uri.as_bytes()).unwrap());
        let client = Client::new();
        let opened = client.open_tunnel(head, UPGRADE_TOKEN, Config::default());
        match (within(opened).await, allowed) {
            (Ok(_), true) => {}
            (Err(error), false) => {
                let refused = refusal(Err(error));
                assert_eq!(refused, (403, Some("http_request_denied".to_owned())));
            }
            (other, _) => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn idle_tunnels_end() {
    let (proxy, into, _out) = proxy(builder());
    // Long next to the time between packets, so that a busy machine that
    // stops the test for a while does not end the tunnel early.
    let idle = Duration::from_secs(2);
    let port = start(proxy.idle_timeout(Some(idle))).await;
    for client in clients() {
        let scope = Scope {
            target: ScopeTarget::Prefix(prefix("203.0.113.0/24")),
            ipproto: None,
        };
        let mut tunnel = within(client.connect_ip(&template(port), &scope))
            .await
            .unwrap();
        begin(&mut tunnel).await;
        let own = tunnel.link().local_addresses()[0].prefix.addr().to_string();
        let start = tokio::time::Instant::now();
        // Packets keep it open for longer than that.
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            into.send(packet("203.0.113.1", &own, 6, b""))
                .await
                .unwrap();
            assert!(matches!(event(&mut tunnel).await, IpEvent::Packet(_)));
        }
        assert!(next(&mut tunnel).await.is_none());
        assert!(start.elapsed() >= Duration::from_millis(4400));
    }
}

#[tokio::test]
async fn the_end_of_the_device_ends_tunnels() {
    for client in clients() {
        let (proxy, into, _out) = proxy(builder());
        let port = start(proxy.name("proxy.example")).await;
        let any = Scope::any();
        let mut tunnel = within(client.connect_ip(&template(port), &any))
            .await
            .unwrap();
        begin(&mut tunnel).await;
        drop(into);
        assert!(next(&mut tunnel).await.is_none());
        let result = within(client.connect_ip(&template(port), &any)).await;
        let gone = "destination_unavailable".to_owned();
        assert_eq!(refusal(result), (503, Some(gone)));
    }
}

#[tokio::test]
async fn sites_are_joined() {
    // The VPN of §8.2: 203.0.113.0/24 behind the proxy, 198.51.100.0/24
    // behind the client, whose device is relayed.
    let network = builder().routes([prefix("203.0.113.0/24")]);
    let network = network.accept_routes([prefix("198.51.100.0/24")]);
    let (proxy, into, mut out) = proxy(network);
    let port = start(proxy).await;
    for client in clients() {
        let any = Scope::any();
        let mut tunnel = within(client.connect_ip(&template(port), &any))
            .await
            .unwrap();
        begin(&mut tunnel).await;
        let branch = RouteSet::from_prefixes([prefix("198.51.100.0/24")]);
        tunnel.advertise_routes(branch).await.unwrap();
        let (device, to_client, mut from_client) = Memory::new();
        let relay = tokio::spawn(tunnel.relay(device, |_| {}));
        let there = packet("198.51.100.7", "203.0.113.9", 6, b"there");
        to_client.send(there.clone()).await.unwrap();
        assert_eq!(within(out.recv()).await.unwrap(), there);
        let back = packet("203.0.113.9", "198.51.100.7", 6, b"back");
        into.send(back.clone()).await.unwrap();
        let received = within(from_client.recv()).await.unwrap();
        assert_eq!(received[20..], back[20..]);
        drop(to_client);
        within(relay).await.unwrap().unwrap();
    }
}
