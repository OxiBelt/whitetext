//! Bound UDP tunnels (draft-ietf-masque-connect-udp-listen-16) of the
//! high-level client, over HTTP/1.1 and `h2c`, to proxies made here of the
//! low-level API.

#![cfg(all(feature = "h1", feature = "connect-udp-bind"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use whitetext::capsule::{Accept, Capsule, Config, Event, Tunnel};
use whitetext::client::Client;
use whitetext::connect_udp::bind::{
    self, BindCapsule, BindError, BindScope, Binding, BoundEvent, BoundTunnel, Context,
    ContextEvent, Contexts, MAX_DATAGRAM, Role,
};
use whitetext::connect_udp::{Template, UPGRADE_TOKEN};
use whitetext::server::{Builder, Server};
use whitetext::{
    Body, Error, ErrorKind, HeaderMap, HeaderName, HeaderValue, Request, Response, ResponseHead,
    StatusCode,
};

const LIMIT: Duration = Duration::from_secs(10);
const PUBLIC: &str = "192.0.2.45:54321";

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, future).await.unwrap()
}

/// A server that opens every tunnel, bound or not, and hands it over; and
/// the template of its proxy.
async fn start(builder: Builder, bound: bool) -> (Template, mpsc::Receiver<Tunnel>) {
    let listener = builder.bind("127.0.0.1:0").await.unwrap();
    let template = Template::parse(&format!(
        "http://{}/.well-known/masque/udp/{{target_host}}/{{target_port}}/",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let (tunnels, opened) = mpsc::channel(4);
    let matched = Arc::new(template.clone());
    let service = move |request: Request<Body>| {
        let template = Arc::clone(&matched);
        let tunnels = tunnels.clone();
        async move {
            assert!(bind::is_signaled(&request.head.headers));
            if bind::check_request(&request.head, &template).is_err() {
                let refusal = ResponseHead::new(StatusCode::BAD_REQUEST);
                return Response::new(refusal, Body::empty());
            }
            let config = Config::default().max_value_len(MAX_DATAGRAM);
            let accept = Accept::read(request, UPGRADE_TOKEN).unwrap().config(config);
            let (mut response, upgrade) = accept.accept();
            if bound {
                let headers = response.headers_mut();
                headers.append(HeaderName::CONNECT_UDP_BIND, bind::header_value());
                let public = bind::public_addresses_value(&[addr(PUBLIC)]).unwrap();
                headers.append(HeaderName::PROXY_PUBLIC_ADDRESS, public);
            }
            tokio::spawn(async move {
                let _ = tunnels.send(upgrade.await.unwrap()).await;
            });
            response
        }
    };
    tokio::spawn(listener.serve(service));
    (template, opened)
}

fn proxy_end(tunnel: Tunnel) -> BoundTunnel {
    BoundTunnel::new(tunnel, Contexts::new(Role::Proxy, &BindScope::Any, 8))
}

/// Both ends of a tunnel over HTTP/1.1.
async fn pair() -> (BoundTunnel, BoundTunnel) {
    let (template, mut opened) = start(Server::builder(), true).await;
    let client = within(Client::new().bind_udp(&template)).await.unwrap();
    let proxy = proxy_end(within(opened.recv()).await.unwrap());
    (client, proxy)
}

async fn next(tunnel: &mut BoundTunnel) -> BoundEvent {
    within(tunnel.recv()).await.unwrap().unwrap()
}

fn bind_error(result: Result<impl std::fmt::Debug, Error>) -> BindError {
    match result.unwrap_err().into_kind() {
        ErrorKind::Bind(error) => error,
        other => panic!("{other:?}"),
    }
}

async fn round_trips(mut client: BoundTunnel, mut proxy: BoundTunnel) {
    assert_eq!(client.public_addresses(), [addr(PUBLIC)]);
    let peer = addr("198.51.100.7:50000");
    assert_eq!(
        bind_error(client.send(peer, b"x").await),
        BindError::NoContext
    );
    let all = client.open(None).await.unwrap();
    assert_eq!(
        next(&mut proxy).await,
        BoundEvent::Context(ContextEvent::Opened(all))
    );
    assert_eq!(
        next(&mut client).await,
        BoundEvent::Context(ContextEvent::Accepted(all))
    );
    let one = client.open(Some(peer)).await.unwrap();
    assert_eq!(
        next(&mut proxy).await,
        BoundEvent::Context(ContextEvent::Opened(one))
    );
    let other = addr("198.51.100.8:1");
    for peer in [peer, other] {
        for payload in [&b"hello"[..], b"", &[7; 65_507]] {
            client.send(peer, payload).await.unwrap();
            let event = BoundEvent::Datagram(peer, payload.to_vec());
            assert_eq!(next(&mut proxy).await, event);
            proxy.send(peer, payload).await.unwrap();
        }
    }
    let mut payloads = 0;
    while payloads < 6 {
        match next(&mut client).await {
            BoundEvent::Datagram(..) => payloads += 1,
            event => assert_eq!(event, BoundEvent::Context(ContextEvent::Accepted(one))),
        }
    }
    assert!(client.close(all.id).await.unwrap());
    assert!(!client.close(all.id).await.unwrap());
    let closed = BoundEvent::Context(ContextEvent::Closed(all));
    assert_eq!(next(&mut proxy).await, closed);
    assert_eq!(
        bind_error(proxy.send(other, b"x").await),
        BindError::NoContext
    );
    assert_eq!(proxy.contexts(), [one]);
    client.finish().await.unwrap();
    client.finish().await.unwrap();
    assert!(client.open(None).await.is_err());
    assert!(within(proxy.recv()).await.is_none());
    // The other direction stays open.
    proxy.send(peer, b"last").await.unwrap();
    proxy.finish().await.unwrap();
    let last = BoundEvent::Datagram(peer, b"last".to_vec());
    assert_eq!(next(&mut client).await, last);
    assert!(within(client.recv()).await.is_none());
}

#[tokio::test]
async fn http1_round_trips() {
    let (client, proxy) = pair().await;
    round_trips(client, proxy).await;
}

#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn h2c_round_trips() {
    let (template, mut opened) = start(Server::builder().extended_connect(true), true).await;
    let client = Client::builder().http2_prior_knowledge(true).build();
    for _ in 0..2 {
        let client = within(client.bind_udp(&template)).await.unwrap();
        let proxy = proxy_end(within(opened.recv()).await.unwrap());
        round_trips(client, proxy).await;
    }
}

#[tokio::test]
async fn the_client_answers_the_contexts_of_the_proxy() {
    let (mut client, mut proxy) = pair().await;
    let peer = addr("198.51.100.7:50000");
    client.open(None).await.unwrap();
    next(&mut proxy).await;
    next(&mut client).await;
    client = client.allow(move |of| of == Some(peer));
    let wanted = proxy.open(Some(peer)).await.unwrap();
    let unwanted = proxy.open(Some(addr("198.51.100.8:1"))).await.unwrap();
    // The answers go out although the client only receives.
    for event in [
        ContextEvent::Opened(wanted),
        ContextEvent::Refused(unwanted),
    ] {
        assert_eq!(next(&mut client).await, BoundEvent::Context(event));
    }
    for event in [
        ContextEvent::Accepted(wanted),
        ContextEvent::Closed(unwanted),
    ] {
        assert_eq!(next(&mut proxy).await, BoundEvent::Context(event));
    }
    // The proxy has no IPv6 address.
    let v6 = addr("[2001:db8::1]:1");
    let refused = client.send(v6, b"x").await;
    assert_eq!(bind_error(refused), BindError::AddressFamily);
    let too_long = client.send(peer, &[0; 65_528]).await;
    assert_eq!(bind_error(too_long), BindError::TooLong);
    let no_target = client.send_to_target(b"x").await;
    assert_eq!(bind_error(no_target), BindError::NoContext);
    client.send(peer, b"on").await.unwrap();
    let event = BoundEvent::Datagram(peer, b"on".to_vec());
    assert_eq!(next(&mut proxy).await, event);
}

#[tokio::test]
async fn a_target_is_reached_either_way() {
    let scope = BindScope::Target("target.example:443".parse().unwrap());
    let mut fields = HeaderMap::new();
    // Only one field may go out.
    let more = HeaderValue::from_static("?0");
    fields.append(HeaderName::CONNECT_UDP_BIND, more);
    let http = Client::new();
    let (template, mut opened) = start(Server::builder(), true).await;
    let binding = http.bind_udp_with(&template, &scope, fields.clone());
    let Binding::Bound(mut client) = within(binding).await.unwrap() else {
        panic!("not bound");
    };
    let tunnel = within(opened.recv()).await.unwrap();
    let mut proxy = BoundTunnel::new(tunnel, Contexts::new(Role::Proxy, &scope, 8));
    client.send_to_target(b"x").await.unwrap();
    assert_eq!(next(&mut proxy).await, BoundEvent::Target(b"x".to_vec()));
    proxy.send_to_target(b"y").await.unwrap();
    assert_eq!(next(&mut client).await, BoundEvent::Target(b"y".to_vec()));

    let (template, mut opened) = start(Server::builder(), false).await;
    let binding = http.bind_udp_with(&template, &scope, fields);
    let Binding::Plain(mut client) = within(binding).await.unwrap() else {
        panic!("bound");
    };
    let mut proxy = within(opened.recv()).await.unwrap();
    client.send(b"x").await.unwrap();
    let event = within(proxy.recv()).await.unwrap().unwrap();
    assert_eq!(event, Event::Capsule(Capsule::datagram(vec![0, b'x'])));

    // Without a target, only a bound tunnel will do.
    let error = within(Client::new().bind_udp(&template)).await.unwrap_err();
    assert!(matches!(error.into_kind(), ErrorKind::TunnelRefused(_)));
}

/// What the client makes of `capsules` of its proxy.
async fn receive(capsules: &[Capsule]) -> Vec<Result<BoundEvent, Error>> {
    let (template, mut opened) = start(Server::builder(), true).await;
    let mut client = within(Client::new().bind_udp(&template)).await.unwrap();
    let mut proxy = within(opened.recv()).await.unwrap();
    for capsule in capsules {
        proxy.send(capsule).await.unwrap();
    }
    proxy.finish().await.unwrap();
    let mut events = Vec::new();
    while let Some(event) = within(client.recv()).await {
        events.push(event);
    }
    events
}

#[tokio::test]
async fn violations_fail_the_tunnel() {
    let uncompressed = BindCapsule::Assign(Context { id: 1, peer: None });
    for capsule in [
        uncompressed.to_capsule().unwrap(),
        BindCapsule::Ack(2).to_capsule().unwrap(),
        Capsule::new(bind::COMPRESSION_CLOSE, vec![]),
        Capsule::new(bind::COMPRESSION_CLOSE, vec![1; MAX_DATAGRAM + 1]),
        Capsule::datagram(vec![0, 1]),
        Capsule::datagram(vec![1; MAX_DATAGRAM + 1]),
    ] {
        let events = receive(&[capsule.clone(), Capsule::datagram(vec![2])]).await;
        let [Err(error)] = &events[..] else {
            panic!("{events:?}");
        };
        assert!(matches!(error.kind(), ErrorKind::BindViolation(_)));
    }
}

#[tokio::test]
async fn what_is_unknown_is_dropped() {
    let events = receive(&[
        Capsule::new(0x2f, vec![1]),
        Capsule::new(0x2f, vec![1; MAX_DATAGRAM + 1]),
        Capsule::datagram(vec![]),
        Capsule::datagram(vec![7, 1]),
        BindCapsule::Close(7).to_capsule().unwrap(),
    ])
    .await;
    assert!(events.is_empty(), "{events:?}");
}

#[tokio::test]
async fn a_dropped_tunnel_closes_the_connection() {
    let (client, mut proxy) = pair().await;
    let (sender, receiver) = client.split();
    drop(sender);
    drop(receiver);
    // The connection closes, without a hang.
    while let Some(Ok(_)) = within(proxy.recv()).await {}
}
