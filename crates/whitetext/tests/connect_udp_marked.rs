//! UDP tunnels with ECN and DSCP
//! (draft-ietf-masque-connect-udp-ecn-dscp-02) between the high-level
//! client and proxies made of the low-level API, over HTTP/1.1 and `h2c`.

#![cfg(all(feature = "h1", feature = "connect-udp-ecn-dscp"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::time::Duration;

use whitetext::capsule::{Accept, Capsule, DEFAULT_MAX_VALUE_LEN, Event, Tunnel, varint};
use whitetext::client::Client;
use whitetext::connect_udp::ecn_dscp::{
    CapsuleTypes, ContextAssignment, Contexts, Dscp, Ecn, EcnDscpCapsule, Marking,
};
use whitetext::connect_udp::{
    MAX_UDP_PAYLOAD, MarkedUdpTunnel, Target, Template, UPGRADE_TOKEN, UdpTunnel,
};
use whitetext::server::{Builder, Server};
use whitetext::{Body, ErrorKind, HeaderName, HeaderValue, Request, Response};

const LIMIT: Duration = Duration::from_secs(10);
const TYPES: CapsuleTypes = CapsuleTypes::EXPERIMENTAL;

/// Makes the `ECN-DSCP-Context-ID` field of the response, and the contexts
/// of the proxy, from the request.
type Negotiate = fn(&Request<Body>) -> (Option<HeaderValue>, Option<Contexts>);

/// Serves tunnels, which `run` handles with the contexts of `field`.
async fn serve<F, R>(builder: Builder, field: Negotiate, run: F) -> Template
where
    F: Fn(Tunnel, Option<Contexts>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = ()> + Send + 'static,
{
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let service = move |request: Request<Body>| {
        let run = run.clone();
        async move {
            let (value, contexts) = field(&request);
            let accept = match Accept::read(request, UPGRADE_TOKEN) {
                Ok(accept) => accept,
                Err(refusal) => return refusal,
            };
            let (mut response, upgrade): (Response<Body>, _) = accept.accept();
            if let Some(value) = value {
                let name = HeaderName::ECN_DSCP_CONTEXT_ID;
                response.head.headers.append(name, value);
            }
            tokio::spawn(async move { run(upgrade.await.unwrap(), contexts).await });
            response
        }
    };
    tokio::spawn(server.serve(service));
    let path = "/.well-known/masque/udp/{target_host}/{target_port}/";
    Template::parse(&format!("http://{addr}{path}")).unwrap()
}

fn supported(request: &Request<Body>) -> (Option<HeaderValue>, Option<Contexts>) {
    let contexts = Contexts::proxy(&request.head.headers, &[]).unwrap();
    (Some(contexts.field_value()), Some(contexts))
}

fn unsupported(_: &Request<Body>) -> (Option<HeaderValue>, Option<Contexts>) {
    (None, None)
}

/// Sends every payload back with its marking.
async fn echo(tunnel: Tunnel, contexts: Option<Contexts>) {
    let mut tunnel = MarkedUdpTunnel::new(tunnel, contexts.unwrap());
    while let Some(received) = tunnel.recv().await {
        let (payload, marking) = received.unwrap();
        tunnel.send(&payload, marking).await.unwrap();
    }
    tunnel.finish().await.unwrap();
}

async fn open(client: &Client, template: &Template, dscps: &[Dscp]) -> MarkedUdpTunnel {
    let target: Target = "192.0.2.1:443".parse().unwrap();
    let contexts = Contexts::client(dscps);
    let tunnel = client.connect_udp_marked(template, &target, contexts);
    tunnel.await.unwrap()
}

async fn recv(tunnel: &mut MarkedUdpTunnel) -> Option<(Vec<u8>, Marking)> {
    let received = tokio::time::timeout(LIMIT, tunnel.recv()).await;
    received.expect("a payload in time").map(Result::unwrap)
}

async fn echoes(mut tunnel: MarkedUdpTunnel) {
    assert!(tunnel.is_enabled());
    // DSCPs that neither end assigned before too.
    for tos in 0..=255 {
        let marking = Marking::from_tos(tos);
        tunnel.send(&[tos; 3], marking).await.unwrap();
        assert_eq!(recv(&mut tunnel).await, Some((vec![tos; 3], marking)));
    }
    let marking = Marking::new(Dscp::EF, Ecn::Ce);
    let longest = vec![7; MAX_UDP_PAYLOAD];
    tunnel.send(&longest, marking).await.unwrap();
    assert_eq!(recv(&mut tunnel).await, Some((longest, marking)));
    let too_long = tunnel.send(&vec![7; MAX_UDP_PAYLOAD + 1], marking).await;
    assert!(matches!(
        too_long.unwrap_err().kind(),
        ErrorKind::Datagram(_)
    ));
    tunnel.send(b"", marking).await.unwrap();
    assert_eq!(recv(&mut tunnel).await, Some((vec![], marking)));
    // A closed DSCP is replaced by DSCP 0.
    tunnel.close(Dscp::EF).await.unwrap();
    tunnel.send(b"closed", marking).await.unwrap();
    let replaced = Marking::new(Dscp::DEFAULT, Ecn::Ce);
    let received = recv(&mut tunnel).await;
    assert_eq!(received, Some((b"closed".to_vec(), replaced)));
    tunnel.finish().await.unwrap();
    tunnel.finish().await.unwrap();
    assert_eq!(recv(&mut tunnel).await, None);
    let closed = tunnel.send(b"late", marking).await.unwrap_err();
    assert!(matches!(closed.kind(), ErrorKind::ConnectionClosed));
}

#[tokio::test]
async fn markings_pass_over_http1() {
    let template = serve(Server::builder(), supported, echo).await;
    echoes(open(&Client::new(), &template, &[Dscp::EF]).await).await;
}

#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn markings_pass_over_h2c() {
    let builder = Server::builder().extended_connect(true);
    let template = serve(builder, supported, echo).await;
    let client = Client::builder().http2_prior_knowledge(true).build();
    echoes(open(&client, &template, &[]).await).await;
}

#[tokio::test]
async fn proxies_without_the_extension() {
    let run = |mut tunnel: Tunnel, _| async {
        // Capsules of the extension mean nothing without it.
        for len in [1, DEFAULT_MAX_VALUE_LEN + 1] {
            let capsule = Capsule::new(TYPES.assign(), vec![0; len]);
            tunnel.send(&capsule).await.unwrap();
        }
        let mut tunnel = UdpTunnel::new(tunnel);
        while let Some(Ok(payload)) = tunnel.recv().await {
            tunnel.send(&payload).await.unwrap();
        }
    };
    let template = serve(Server::builder(), unsupported, run).await;
    let mut tunnel = open(&Client::new(), &template, &[Dscp::EF]).await;
    assert!(!tunnel.is_enabled());
    // One marked CE is dropped, not sent as if nothing had happened.
    for ecn in [Ecn::Ce, Ecn::Ect0] {
        let marking = Marking::new(Dscp::EF, ecn);
        tunnel.send(&[ecn.bits()], marking).await.unwrap();
    }
    let received = recv(&mut tunnel).await;
    assert_eq!(received, Some((vec![2], Marking::default())));
}

#[tokio::test]
async fn invalid_answers_of_the_proxy_fail() {
    let field = |_: &Request<Body>| {
        // The Context IDs of the client.
        let value = HeaderValue::from_static("(0 0 2 4 6)");
        (Some(value), None)
    };
    let template = serve(Server::builder(), field, |_, _| async {}).await;
    let target: Target = "192.0.2.1:443".parse().unwrap();
    let contexts = Contexts::client(&[]);
    let client = Client::new();
    let opened = client.connect_udp_marked(&template, &target, contexts);
    let error = opened.await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::EcnDscp(_)), "{error}");
}

/// What a tunnel makes of `capsules` of the proxy.
async fn receive(capsules: Vec<Capsule>) -> whitetext::Error {
    let run = move |mut tunnel: Tunnel, _| {
        let capsules = capsules.clone();
        async move {
            for capsule in &capsules {
                tunnel.send(capsule).await.unwrap();
            }
            // Until the client aborts.
            while let Some(Ok(_)) = tunnel.recv().await {}
        }
    };
    let template = serve(Server::builder(), supported, run).await;
    let mut tunnel = open(&Client::new(), &template, &[]).await;
    let received = tokio::time::timeout(LIMIT, tunnel.recv()).await;
    let error = received.unwrap().unwrap().unwrap_err();
    assert!(tunnel.recv().await.is_none());
    error
}

#[tokio::test]
async fn malformed_capsules_fail() {
    // Unknown contexts and capsules are skipped.
    let unknown = Capsule::datagram(vec![8]);
    let other = Capsule::new(0x2a, vec![0; 100_000]);
    let truncated = Capsule::new(TYPES.assign(), vec![0, 0, 1]);
    let error = receive(vec![unknown, other, truncated]).await;
    assert!(matches!(error.kind(), ErrorKind::EcnDscp(_)), "{error}");
    let too_long = Capsule::new(TYPES.ack(), vec![0; DEFAULT_MAX_VALUE_LEN + 1]);
    let error = receive(vec![too_long]).await;
    assert!(matches!(error.kind(), ErrorKind::EcnDscp(_)), "{error}");
    let mut payload = vec![0; 1 + MAX_UDP_PAYLOAD + 1];
    let error = receive(vec![Capsule::datagram(payload.clone())]).await;
    assert!(matches!(error.kind(), ErrorKind::Datagram(_)), "{error}");
    payload.resize(100_000, 0);
    let error = receive(vec![Capsule::datagram(payload)]).await;
    assert!(matches!(error.kind(), ErrorKind::Datagram(_)), "{error}");
}

#[tokio::test]
async fn assignments_are_confirmed_by_ends_that_only_receive() {
    let run = |mut tunnel: Tunnel, _| async move {
        let new = ContextAssignment::new(Dscp::EF, [101, 103, 105, 107]).unwrap();
        let assign = EcnDscpCapsule::Assign(vec![new]);
        tunnel
            .send(&assign.to_capsule(&TYPES).unwrap())
            .await
            .unwrap();
        let Some(Ok(Event::Capsule(answer))) = tunnel.recv().await else {
            panic!("no answer")
        };
        let answer = EcnDscpCapsule::decode(&answer, &TYPES).unwrap();
        assert_eq!(answer, Some(EcnDscpCapsule::Ack(vec![new])));
        let mut datagram = Vec::new();
        assert!(varint::encode(105, &mut datagram));
        datagram.extend(b"confirmed");
        tunnel.send_datagram(&datagram).await.unwrap();
        tunnel.finish().await.unwrap();
    };
    let template = serve(Server::builder(), supported, run).await;
    let mut tunnel = open(&Client::new(), &template, &[]).await;
    let marking = Marking::new(Dscp::EF, Ecn::Ect0);
    let expected = Some((b"confirmed".to_vec(), marking));
    assert_eq!(recv(&mut tunnel).await, expected);
}

#[tokio::test]
async fn receiving_goes_on_while_sending_waits() {
    // The proxy reads nothing until the client got its payloads, one with
    // a new assignment that the client answers.
    let run = |tunnel, contexts: Option<Contexts>| async move {
        let tunnel = MarkedUdpTunnel::new(tunnel, contexts.unwrap());
        let (mut sender, mut receiver) = tunnel.split();
        let marking = Marking::new(Dscp::EF, Ecn::Ect1);
        for n in 0..200 {
            sender.send(&[n; 60_000], marking).await.unwrap();
        }
        while let Some(received) = receiver.recv().await {
            received.unwrap();
        }
        sender.finish().await.unwrap();
    };
    let template = serve(Server::builder(), supported, run).await;
    let tunnel = open(&Client::new(), &template, &[]).await;
    let (mut sender, mut receiver) = tunnel.split();
    let flood = tokio::spawn(async move {
        for _ in 0..200 {
            sender.send(&[0; 60_000], Marking::default()).await.unwrap();
        }
        sender.finish().await.unwrap();
        // The writer ends with the sending half.
        sender
    });
    let mut count = 0;
    while let Some(received) = tokio::time::timeout(LIMIT, receiver.recv()).await.unwrap() {
        assert_eq!(received.unwrap().0.len(), 60_000);
        count += 1;
    }
    assert_eq!(count, 200);
    flood.await.unwrap();
}

#[tokio::test]
async fn finishing_can_be_cancelled() {
    let template = serve(Server::builder(), supported, echo).await;
    let mut tunnel = open(&Client::new(), &template, &[]).await;
    let marking = Marking::default();
    tunnel.send(b"before", marking).await.unwrap();
    // It is queued, but the writer did not run yet.
    tokio::select! {
        biased;
        _ = tunnel.finish() => panic!("finished at once"),
        () = std::future::ready(()) => {}
    }
    for error in [
        tunnel.send(b"after", marking).await.unwrap_err(),
        tunnel.close(Dscp::EF).await.unwrap_err(),
    ] {
        assert!(matches!(error.kind(), ErrorKind::ConnectionClosed));
    }
    tunnel.finish().await.unwrap();
    let received = recv(&mut tunnel).await;
    assert_eq!(received, Some((b"before".to_vec(), marking)));
    assert_eq!(recv(&mut tunnel).await, None);
}

#[tokio::test]
async fn dropping_the_tunnel_aborts_it() {
    let (ended, end) = tokio::sync::mpsc::unbounded_channel();
    let run = move |tunnel, contexts: Option<Contexts>| {
        let ended = ended.clone();
        async move {
            let mut tunnel = MarkedUdpTunnel::new(tunnel, contexts.unwrap());
            while let Some(Ok(_)) = tunnel.recv().await {}
            let _ = ended.send(());
        }
    };
    let mut end = end;
    let template = serve(Server::builder(), supported, run).await;
    let mut tunnel = open(&Client::new(), &template, &[]).await;
    tunnel.send(b"one", Marking::default()).await.unwrap();
    drop(tunnel);
    let ended = tokio::time::timeout(LIMIT, end.recv()).await;
    assert_eq!(ended.unwrap(), Some(()));
}
