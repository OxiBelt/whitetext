//! Bound UDP tunnels (draft-ietf-masque-connect-udp-listen-16) between the
//! high-level client and `server::UdpProxy`, over HTTP/1.1 and `h2c`, to
//! UDP peers on loopback.

#![cfg(all(feature = "h1", feature = "connect-udp-bind"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::{Future, Ready, ready};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use whitetext::capsule::{Capsule, Config, Event, Tunnel};
use whitetext::client::Client;
use whitetext::connect_udp::bind::{
    self, BindCapsule, BindError, BindScope, Binding, BoundEvent, BoundTunnel, Context,
    ContextEvent, header_value,
};
use whitetext::connect_udp::{Target, Template, UPGRADE_TOKEN};
use whitetext::proxy_status::{ErrorType, ProxyStatus};
use whitetext::server::{BindAddresses, Builder, Server, UdpProxy};
use whitetext::{
    Body, Error, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead,
    Response, ResponseHead, StatusCode,
};

const LIMIT: Duration = Duration::from_secs(10);
/// How long to wait for what must not come.
const QUIET: Duration = Duration::from_millis(200);
const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// The port that the proxies of these tests refuse.
const REFUSED: u16 = 9;

type Service = fn(Request<Body>) -> Ready<Response<Body>>;

fn not_found(_: Request<Body>) -> Ready<Response<Body>> {
    let head = ResponseHead::new(StatusCode::NOT_FOUND);
    ready(Response::new(head, Body::empty()))
}

fn on_v4() -> BindAddresses {
    BindAddresses::new().address(V4).unwrap()
}

/// A proxy on loopback that allows loopback peers and binds to `addresses`.
async fn start(builder: Builder, addresses: BindAddresses) -> Template {
    let listener = builder.bind("127.0.0.1:0").await.unwrap();
    let template = Template::parse(&format!(
        "http://{}/.well-known/masque/udp/{{target_host}}/{{target_port}}/",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let proxy = UdpProxy::new(template.clone(), not_found as Service)
        .name("proxy.test")
        .allow(|peer| peer.ip().is_loopback() && peer.port() != REFUSED)
        .bind(addresses);
    tokio::spawn(listener.serve(proxy));
    template
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, future).await.unwrap()
}

/// A tunnel over HTTP/1.1, and the address where peers reach it.
async fn open(addresses: BindAddresses) -> (BoundTunnel, SocketAddr) {
    let template = start(Server::builder(), addresses).await;
    let tunnel = within(Client::new().bind_udp(&template)).await.unwrap();
    let public = tunnel.public_addresses()[0];
    (tunnel, public)
}

async fn next(tunnel: &mut BoundTunnel) -> BoundEvent {
    within(tunnel.recv()).await.unwrap().unwrap()
}

/// Opens a context that the proxy must accept.
async fn accepted(tunnel: &mut BoundTunnel, peer: Option<SocketAddr>) -> Context {
    let context = tunnel.open(peer).await.unwrap();
    let event = BoundEvent::Context(ContextEvent::Accepted(context));
    assert_eq!(next(tunnel).await, event);
    context
}

struct Peer(UdpSocket);

impl Peer {
    async fn new() -> Self {
        Self(UdpSocket::bind((V4, 0)).await.unwrap())
    }

    fn addr(&self) -> SocketAddr {
        self.0.local_addr().unwrap()
    }

    async fn send(&self, to: SocketAddr, payload: &[u8]) {
        self.0.send_to(payload, to).await.unwrap();
    }

    async fn recv(&self) -> (Vec<u8>, SocketAddr) {
        let mut buf = vec![0; 65536];
        let (n, from) = within(self.0.recv_from(&mut buf)).await.unwrap();
        (buf[..n].to_vec(), from)
    }
}

async fn exchanges_with_peers(mut tunnel: BoundTunnel) {
    let public = tunnel.public_addresses()[0];
    assert_eq!(public.ip(), V4);
    let (a, b) = (Peer::new().await, Peer::new().await);
    accepted(&mut tunnel, None).await;
    let context = accepted(&mut tunnel, Some(a.addr())).await;
    for peer in [&a, &b] {
        // Either side may be first.
        peer.send(public, b"knock").await;
        let event = BoundEvent::Datagram(peer.addr(), b"knock".to_vec());
        assert_eq!(next(&mut tunnel).await, event);
        for payload in [&b"hello"[..], b"", &[7; 1400]] {
            tunnel.send(peer.addr(), payload).await.unwrap();
            // Every peer sees the client at the same address.
            assert_eq!(peer.recv().await, (payload.to_vec(), public));
        }
    }
    // Only the peer with a context of its own gets through once the
    // uncompressed one is closed.
    let all = tunnel.contexts()[0];
    assert_ne!(all, context);
    tunnel.close(all.id).await.unwrap();
    // The proxy has seen that once it answers this one.
    let c = Peer::new().await;
    accepted(&mut tunnel, Some(c.addr())).await;
    b.send(public, b"stranger").await;
    a.send(public, b"friend").await;
    let event = BoundEvent::Datagram(a.addr(), b"friend".to_vec());
    assert_eq!(next(&mut tunnel).await, event);
    tunnel.finish().await.unwrap();
    assert!(within(tunnel.recv()).await.is_none());
}

#[tokio::test]
async fn http1_exchanges_with_peers() {
    exchanges_with_peers(open(on_v4()).await.0).await;
}

#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn h2c_exchanges_with_peers() {
    let template = start(Server::builder().extended_connect(true), on_v4()).await;
    let client = Client::builder().http2_prior_knowledge(true).build();
    let a = within(client.bind_udp(&template)).await.unwrap();
    let b = within(client.bind_udp(&template)).await.unwrap();
    assert_ne!(a.public_addresses(), b.public_addresses());
    tokio::join!(exchanges_with_peers(a), exchanges_with_peers(b));
}

#[tokio::test]
async fn nobody_gets_in_at_first() {
    let (mut tunnel, public) = open(on_v4()).await;
    let peer = Peer::new().await;
    peer.send(public, b"knock").await;
    let nothing = tokio::time::timeout(QUIET, tunnel.recv()).await;
    assert!(nothing.is_err());
    let refused = tunnel.send(peer.addr(), b"x").await.unwrap_err();
    assert!(matches!(
        refused.kind(),
        ErrorKind::Bind(BindError::NoContext)
    ));
}

#[tokio::test]
async fn refused_peers_are_out_of_reach_either_way() {
    // A peer on a port of its own that the proxy refuses.
    let refused = Peer::new().await;
    let port = refused.addr().port();
    let listener = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let template = Template::parse(&format!(
        "http://{}/{{target_host}}/{{target_port}}",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let proxy = UdpProxy::new(template.clone(), not_found as Service)
        .allow(move |peer| peer.port() != port)
        .bind(on_v4());
    tokio::spawn(listener.serve(proxy));
    let mut tunnel = within(Client::new().bind_udp(&template)).await.unwrap();
    let public = tunnel.public_addresses()[0];
    accepted(&mut tunnel, None).await;

    let context = tunnel.open(Some(refused.addr())).await.unwrap();
    let event = BoundEvent::Context(ContextEvent::Closed(context));
    assert_eq!(next(&mut tunnel).await, event);
    // Nor through the uncompressed context, in either direction.
    tunnel.send(refused.addr(), b"x").await.unwrap();
    refused.send(public, b"y").await;
    let allowed = Peer::new().await;
    allowed.send(public, b"z").await;
    let event = BoundEvent::Datagram(allowed.addr(), b"z".to_vec());
    assert_eq!(next(&mut tunnel).await, event);
    let nothing = tokio::time::timeout(QUIET, refused.recv()).await;
    assert!(nothing.is_err());
}

#[tokio::test]
async fn a_peer_that_is_gone_ends_nothing() {
    let (mut tunnel, _) = open(on_v4()).await;
    accepted(&mut tunnel, None).await;
    let gone = Peer::new().await.addr();
    for _ in 0..3 {
        // Answered with an ICMP error.
        tunnel.send(gone, b"x").await.unwrap();
    }
    tokio::time::sleep(QUIET).await;
    let peer = Peer::new().await;
    tunnel.send(peer.addr(), b"x").await.unwrap();
    assert_eq!(peer.recv().await.0, b"x");
}

#[tokio::test]
async fn contexts_are_limited() {
    let (mut tunnel, _) = open(on_v4().max_contexts(1)).await;
    accepted(&mut tunnel, None).await;
    let peer = Some(SocketAddr::new(V4, 1));
    let context = tunnel.open(peer).await.unwrap();
    let event = BoundEvent::Context(ContextEvent::Closed(context));
    assert_eq!(next(&mut tunnel).await, event);
}

async fn bind_to(template: &Template, target: Target) -> Result<Binding, Error> {
    let client = Client::new();
    let scope = BindScope::Target(target);
    within(client.bind_udp_with(template, &scope, HeaderMap::new())).await
}

#[tokio::test]
async fn a_target_needs_no_context() {
    let template = start(Server::builder(), on_v4()).await;
    let peer = Peer::new().await;
    let target = peer.addr().to_string().parse().unwrap();
    let Binding::Bound(mut tunnel) = bind_to(&template, target).await.unwrap() else {
        panic!("not bound");
    };
    let public = tunnel.public_addresses()[0];
    tunnel.send_to_target(b"x").await.unwrap();
    assert_eq!(peer.recv().await, (b"x".to_vec(), public));
    peer.send(public, b"y").await;
    assert_eq!(next(&mut tunnel).await, BoundEvent::Target(b"y".to_vec()));

    let error = bind_to(&template, format!("127.0.0.1:{REFUSED}").parse().unwrap()).await;
    let expected = ErrorType::DestinationIpProhibited;
    assert_eq!(
        refusal(error.unwrap_err()),
        (StatusCode::BAD_GATEWAY, Some(expected))
    );
}

#[tokio::test]
async fn proxies_without_the_family_or_the_extension_open_plain_tunnels() {
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    for addresses in [
        BindAddresses::new(),
        BindAddresses::new().address(v6).unwrap(),
    ] {
        let template = start(Server::builder(), addresses).await;
        let peer = Peer::new().await;
        let target = peer.addr().to_string().parse().unwrap();
        let Binding::Plain(mut tunnel) = bind_to(&template, target).await.unwrap() else {
            panic!("bound");
        };
        tunnel.send(b"x").await.unwrap();
        assert_eq!(peer.recv().await.0, b"x");
    }
}

/// A tunnel for `*` whose capsules the test writes itself.
async fn open_raw(addresses: BindAddresses) -> Tunnel {
    let template = start(Server::builder(), addresses).await;
    let uri = bind::expand(&template, &BindScope::Any).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    head.headers
        .append(HeaderName::CONNECT_UDP_BIND, header_value());
    let client = Client::new();
    let opened = client.open_tunnel(head, UPGRADE_TOKEN, Config::default());
    within(opened).await.unwrap().0
}

fn assign(id: u64, peer: Option<SocketAddr>) -> Capsule {
    let context = Context { id, peer };
    BindCapsule::Assign(context).to_capsule().unwrap()
}

/// The next capsule of the proxy, `None` once it closed the tunnel.
async fn answer(tunnel: &mut Tunnel) -> Option<BindCapsule> {
    match within(tunnel.recv()).await?.ok()? {
        Event::Capsule(capsule) => Some(BindCapsule::decode(&capsule).unwrap().unwrap()),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn violations_end_the_tunnel() {
    let peer = Some(SocketAddr::new(V4, 53));
    for violation in [
        assign(1, peer),
        assign(2, peer),
        assign(4, None),
        BindCapsule::Ack(3).to_capsule().unwrap(),
        Capsule::datagram(b"\0x".to_vec()),
    ] {
        let mut tunnel = open_raw(on_v4()).await;
        tunnel.send(&assign(2, None)).await.unwrap();
        assert_eq!(answer(&mut tunnel).await, Some(BindCapsule::Ack(2)));
        tunnel.send(&violation).await.unwrap();
        assert_eq!(answer(&mut tunnel).await, None, "{violation:?}");
    }
}

#[tokio::test]
async fn ipv4_mapped_peers_are_refused() {
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    if UdpSocket::bind((v6, 0)).await.is_err() {
        eprintln!("skipped: no IPv6 on this host");
        return;
    }
    let peer = Peer::new().await;
    let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
    let mapped = SocketAddr::new(mapped.into(), peer.addr().port());
    let mut tunnel = open_raw(on_v4().address(v6).unwrap()).await;
    tunnel.send(&assign(2, None)).await.unwrap();
    assert_eq!(answer(&mut tunnel).await, Some(BindCapsule::Ack(2)));
    tunnel.send(&assign(4, Some(mapped))).await.unwrap();
    assert_eq!(answer(&mut tunnel).await, Some(BindCapsule::Close(4)));
    let mut datagram = Vec::new();
    bind::encode_uncompressed(2, mapped, b"x", &mut datagram).unwrap();
    tunnel.send(&Capsule::datagram(datagram)).await.unwrap();
    let nothing = tokio::time::timeout(QUIET, peer.recv()).await;
    assert!(nothing.is_err());
}

#[tokio::test]
async fn both_ip_versions() {
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let Ok(peer) = UdpSocket::bind((v6, 0)).await else {
        eprintln!("skipped: no IPv6 on this host");
        return;
    };
    let peer = Peer(peer);
    let (mut tunnel, _) = open(on_v4().address(v6).unwrap()).await;
    let public = tunnel.public_addresses();
    assert_eq!(public.len(), 2);
    accepted(&mut tunnel, None).await;
    accepted(&mut tunnel, Some(peer.addr())).await;
    tunnel.send(peer.addr(), b"x").await.unwrap();
    assert_eq!(peer.recv().await, (b"x".to_vec(), public[1]));
    peer.send(public[1], b"y").await;
    let event = BoundEvent::Datagram(peer.addr(), b"y".to_vec());
    assert_eq!(next(&mut tunnel).await, event);
}

/// The status and `Proxy-Status` error of a refused tunnel.
fn refusal(error: Error) -> (StatusCode, Option<ErrorType>) {
    let ErrorKind::TunnelRefused(head) = error.into_kind() else {
        panic!("not refused");
    };
    let status = ProxyStatus::from_headers(&head.headers).unwrap();
    let error = status.members().last().and_then(|member| member.error());
    (head.status, error)
}

/// A free port below those that operating systems give to other sockets.
async fn free_port() -> u16 {
    for port in 20_000..30_000 {
        if UdpSocket::bind((V4, port)).await.is_ok() {
            return port;
        }
    }
    panic!("no free port");
}

#[tokio::test]
async fn refusals() {
    // One port, which a tunnel has.
    let port = free_port().await;
    let template = start(Server::builder(), on_v4().ports(port..=port)).await;
    let first = within(Client::new().bind_udp(&template)).await.unwrap();
    assert_eq!(first.public_addresses(), [SocketAddr::new(V4, port)]);
    let second = within(Client::new().bind_udp(&template)).await;
    let limit = Some(ErrorType::ConnectionLimitReached);
    assert_eq!(
        refusal(second.unwrap_err()),
        (StatusCode::SERVICE_UNAVAILABLE, limit)
    );
    // It is free again after the tunnel.
    drop(first);
    within(async {
        while Client::new().bind_udp(&template).await.is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    // An address of another host (RFC 5737).
    let elsewhere = "192.0.2.1".parse().unwrap();
    let template = start(
        Server::builder(),
        BindAddresses::new().address(elsewhere).unwrap(),
    )
    .await;
    let error = within(Client::new().bind_udp(&template)).await.unwrap_err();
    let internal = Some(ErrorType::ProxyInternalError);
    assert_eq!(
        refusal(error),
        (StatusCode::INTERNAL_SERVER_ERROR, internal)
    );

    // Without the extension, `*` is no target.
    let template = start(Server::builder(), BindAddresses::new()).await;
    let error = within(Client::new().bind_udp(&template)).await.unwrap_err();
    assert_eq!(refusal(error), (StatusCode::BAD_REQUEST, None));
}

#[tokio::test]
async fn requests_are_checked() {
    let template = start(Server::builder(), on_v4()).await;
    let authority = template.authority().clone();
    for (path, field, status) in [
        ("udp/%2A/443/", None, StatusCode::BAD_REQUEST),
        ("udp/127.0.0.1/%2A/", None, StatusCode::BAD_REQUEST),
        ("tcp/%2A/%2A/", None, StatusCode::NOT_FOUND),
        (
            "udp/%2A/%2A/",
            Some(HeaderName::EARLY_DATA),
            StatusCode::TOO_EARLY,
        ),
    ] {
        let uri = format!("http://{authority}/.well-known/masque/{path}");
        let mut head = RequestHead::from_uri(Method::GET, uri.parse().unwrap());
        head.headers
            .append(HeaderName::CONNECT_UDP_BIND, header_value());
        if let Some(name) = field {
            head.headers.append(name, HeaderValue::from_static("1"));
        }
        let client = Client::new();
        let tunnel = client.open_tunnel(head, "connect-udp", Default::default());
        let error = within(tunnel).await.unwrap_err();
        assert_eq!(refusal(error).0, status, "{path}");
    }
}

/// A proxy with both extensions: a tunnel has one or the other.
#[cfg(all(target_os = "linux", feature = "connect-udp-ecn-dscp"))]
#[tokio::test]
async fn bound_tunnels_leave_ecn_and_dscp_out() {
    use whitetext::connect_udp::ecn_dscp::Contexts;
    use whitetext::server::EcnDscp;

    let listener = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let path = "/.well-known/masque/udp/{target_host}/{target_port}/";
    let template = Template::parse(&format!("http://{addr}{path}")).unwrap();
    let proxy = UdpProxy::new(template.clone(), not_found as Service)
        .allow(|peer| peer.ip().is_loopback())
        .bind(on_v4())
        .ecn_dscp(EcnDscp::ecn_only());
    tokio::spawn(listener.serve(proxy));
    let peer = Peer::new().await.addr();
    for (target, bound) in [
        (BindScope::Any, true),
        (BindScope::Target(peer.to_string().parse().unwrap()), true),
        (BindScope::Target(peer.to_string().parse().unwrap()), false),
    ] {
        let uri = bind::expand(&template, &target).unwrap();
        let mut head = RequestHead::from_uri(Method::GET, uri);
        let offer = Contexts::client(&[]).field_value();
        head.headers.append(HeaderName::ECN_DSCP_CONTEXT_ID, offer);
        if bound {
            head.headers
                .append(HeaderName::CONNECT_UDP_BIND, header_value());
        }
        let client = Client::new();
        let opened = client.open_tunnel(head, UPGRADE_TOKEN, Config::default());
        let (_tunnel, response) = within(opened).await.unwrap();
        let headers = response.headers;
        assert_eq!(bind::is_signaled(&headers), bound, "{target:?}");
        let marked = headers.contains(HeaderName::ECN_DSCP_CONTEXT_ID);
        assert_eq!(marked, !bound, "{target:?}");
    }
}
