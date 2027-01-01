//! `server::UdpProxy` with ECN and DSCP
//! (draft-ietf-masque-connect-udp-ecn-dscp-02), over HTTP/1.1 and `h2c`, to
//! UDP peers on loopback that read and set the bits of their packets.

#![cfg(all(target_os = "linux", feature = "h1", feature = "connect-udp-ecn-dscp"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::time::Duration;

use nix::sys::socket::{
    ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, setsockopt, sockopt,
};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use whitetext::client::{Builder as ClientBuilder, Client};
use whitetext::connect_udp::ecn_dscp::{CapsuleTypes, Contexts, Dscp, Ecn, Marking};
use whitetext::connect_udp::{MAX_UDP_PAYLOAD, MarkedUdpTunnel, Target, Template};
use whitetext::server::{Builder, EcnDscp, Server, UdpDirection, UdpProxy};
use whitetext::{Body, ErrorKind, Request, Response, ResponseHead, StatusCode};

const LIMIT: Duration = Duration::from_secs(10);

/// A proxy to loopback destinations with `config`, and its template.
async fn start(builder: Builder, config: Option<EcnDscp>) -> Template {
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let path = "/.well-known/masque/udp/{target_host}/{target_port}/";
    let template = Template::parse(&format!("http://{addr}{path}")).unwrap();
    let not_found = |_: Request<Body>| async {
        Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty())
    };
    let proxy = UdpProxy::new(template.clone(), not_found).allow(|addr| addr.ip().is_loopback());
    let proxy = match config {
        Some(config) => proxy.ecn_dscp(config),
        None => proxy,
    };
    tokio::spawn(server.serve(proxy));
    template
}

/// A UDP peer at `ip` that answers each packet with its TOS byte and its
/// payload, in a packet with the TOS byte that the payload starts with.
async fn peer(ip: IpAddr) -> io::Result<SocketAddr> {
    let socket = UdpSocket::bind((ip, 0)).await?;
    let addr = socket.local_addr()?;
    if ip.is_ipv6() {
        setsockopt(&socket, sockopt::Ipv6RecvTClass, &true)?;
    } else {
        setsockopt(&socket, sockopt::IpRecvTos, &true)?;
    }
    tokio::spawn(async move {
        let mut buf = vec![0; 65_536];
        loop {
            let receive = || {
                let mut control = nix::cmsg_space!(i32);
                let mut iov = [IoSliceMut::new(&mut buf)];
                let fd = socket.as_raw_fd();
                let flags = MsgFlags::empty();
                let message = recvmsg::<SockaddrStorage>(fd, &mut iov, Some(&mut control), flags)?;
                let tos = message.cmsgs()?.find_map(|control| match control {
                    ControlMessageOwned::Ipv4Tos(tos) => Some(tos),
                    ControlMessageOwned::Ipv6TClass(class) => u8::try_from(class).ok(),
                    _ => None,
                });
                let from = message.address.unwrap();
                let from = match (from.as_sockaddr_in(), from.as_sockaddr_in6()) {
                    (Some(v4), _) => SocketAddr::from(std::net::SocketAddrV4::from(*v4)),
                    (_, Some(v6)) => SocketAddr::from(std::net::SocketAddrV6::from(*v6)),
                    _ => panic!("no address"),
                };
                Ok((message.bytes, tos.unwrap(), from))
            };
            let Ok((n, tos, from)) = socket.async_io(Interest::READABLE, receive).await else {
                return;
            };
            let answer = u32::from(buf[0]);
            if ip.is_ipv6() {
                socket.set_tclass_v6(answer).unwrap();
            } else {
                socket.set_tos_v4(answer).unwrap();
            }
            let mut reply = vec![tos];
            reply.extend_from_slice(&buf[..n]);
            let _ = socket.send_to(&reply, from).await;
        }
    });
    Ok(addr)
}

async fn open(client: ClientBuilder, template: &Template, target: SocketAddr) -> MarkedUdpTunnel {
    let target: Target = target.to_string().parse().unwrap();
    let contexts = Contexts::client(&[]);
    let client = client.build();
    let tunnel = client.connect_udp_marked(template, &target, contexts);
    tunnel.await.unwrap()
}

/// Sends a packet with `marking` that asks for an answer with `answer`:
/// what the target saw and what came back.
async fn exchange(
    tunnel: &mut MarkedUdpTunnel,
    marking: Marking,
    answer: Marking,
) -> (Marking, Marking) {
    let payload = [answer.tos(), 1, 2, 3];
    tunnel.send(&payload, marking).await.unwrap();
    let received = tokio::time::timeout(LIMIT, tunnel.recv()).await;
    let (reply, received) = received.expect("an answer in time").unwrap().unwrap();
    assert_eq!(reply[1..], payload);
    (Marking::from_tos(reply[0]), received)
}

async fn every_marking_passes(mut tunnel: MarkedUdpTunnel) {
    assert!(tunnel.is_enabled());
    for tos in 0..=255u8 {
        let marking = Marking::from_tos(tos);
        // Others in the other direction.
        let answer = Marking::from_tos(tos.wrapping_mul(7).wrapping_add(3));
        let passed = exchange(&mut tunnel, marking, answer).await;
        assert_eq!(passed, (marking, answer));
    }
    tunnel.finish().await.unwrap();
    let end = tokio::time::timeout(LIMIT, tunnel.recv()).await;
    assert!(end.expect("the end in time").is_none());
}

fn everything() -> EcnDscp {
    EcnDscp::with_dscp(|_, dscp| dscp).dscps(&[Dscp::EF])
}

#[tokio::test]
async fn every_marking_passes_over_http1() {
    let template = start(Server::builder(), Some(everything())).await;
    let target = peer("127.0.0.1".parse().unwrap()).await.unwrap();
    every_marking_passes(open(Client::builder(), &template, target).await).await;
}

#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn every_marking_passes_over_h2c() {
    let builder = Server::builder().extended_connect(true);
    let template = start(builder, Some(everything())).await;
    let target = peer("127.0.0.1".parse().unwrap()).await.unwrap();
    let client = Client::builder().http2_prior_knowledge(true);
    every_marking_passes(open(client, &template, target).await).await;
}

#[tokio::test]
async fn every_marking_passes_to_ipv6_targets() {
    let target = match peer("::1".parse().unwrap()).await {
        Ok(target) => target,
        Err(error) => {
            // The glibc runners of the CI have one, its containers may not.
            let required = cfg!(target_env = "gnu") && std::env::var_os("GITHUB_ACTIONS").is_some();
            assert!(!required, "no IPv6 loopback: {error}");
            eprintln!("skipped: no IPv6 loopback ({error})");
            return;
        }
    };
    let template = start(Server::builder(), Some(everything())).await;
    every_marking_passes(open(Client::builder(), &template, target).await).await;
}

#[tokio::test]
async fn dscps_are_mapped() {
    let target = peer("127.0.0.1".parse().unwrap()).await.unwrap();
    let marking = Marking::new(Dscp::EF, Ecn::Ect1);
    let answer = Marking::new(Dscp::EF, Ecn::Ce);

    let template = start(Server::builder(), Some(EcnDscp::ecn_only())).await;
    let mut tunnel = open(Client::builder(), &template, target).await;
    let passed = exchange(&mut tunnel, marking, answer).await;
    let ecn_only = |marking: Marking| Marking::new(Dscp::DEFAULT, marking.ecn);
    assert_eq!(passed, (ecn_only(marking), ecn_only(answer)));

    let cs1 = Dscp::new(8).unwrap();
    let config = EcnDscp::with_dscp(move |direction, dscp| match direction {
        UdpDirection::ToTarget => cs1,
        UdpDirection::ToClient => dscp,
    });
    let template = start(Server::builder(), Some(config)).await;
    let mut tunnel = open(Client::builder(), &template, target).await;
    let passed = exchange(&mut tunnel, marking, answer).await;
    assert_eq!(passed, (Marking::new(cs1, Ecn::Ect1), answer));
}

#[tokio::test]
async fn the_extension_is_optional() {
    let target = peer("127.0.0.1".parse().unwrap()).await.unwrap();
    let plain = Marking::default();
    let marking = Marking::new(Dscp::EF, Ecn::Ect0);

    // The proxy does not have it.
    let template = start(Server::builder(), None).await;
    let mut tunnel = open(Client::builder(), &template, target).await;
    assert!(!tunnel.is_enabled());
    let passed = exchange(&mut tunnel, marking, marking).await;
    assert_eq!(passed, (plain, plain));

    // The client does not offer it.
    let template = start(Server::builder(), Some(everything())).await;
    let target: Target = target.to_string().parse().unwrap();
    let client = Client::new();
    let mut tunnel = client.connect_udp(&template, &target).await.unwrap();
    tunnel.send(&[marking.tos()]).await.unwrap();
    let received = tokio::time::timeout(LIMIT, tunnel.recv()).await;
    let reply = received.unwrap().unwrap().unwrap();
    assert_eq!(reply, [0, marking.tos()]);
}

#[tokio::test]
async fn capsule_types_can_be_set() {
    let types = CapsuleTypes::new(0x3a, 0x3b, 0x3c).unwrap();
    let config = everything().capsule_types(types);
    let template = start(Server::builder(), Some(config)).await;
    let target = peer("127.0.0.1".parse().unwrap()).await.unwrap();
    let target: Target = target.to_string().parse().unwrap();
    let contexts = Contexts::client(&[]).with_capsule_types(types);
    let client = Client::new();
    let tunnel = client.connect_udp_marked(&template, &target, contexts);
    every_marking_passes(tunnel.await.unwrap()).await;
}

#[tokio::test]
async fn unreachable_targets_close_the_tunnel() {
    let template = start(Server::builder(), Some(everything())).await;
    // A port that was just free.
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = socket.local_addr().unwrap();
    drop(socket);
    let mut tunnel = open(Client::builder(), &template, target).await;
    let marking = Marking::new(Dscp::DEFAULT, Ecn::Ect1);
    tunnel.send(b"anyone?", marking).await.unwrap();
    let end = tokio::time::timeout(LIMIT, tunnel.recv()).await;
    assert!(end.expect("the end in time").is_none());
}

#[tokio::test]
async fn long_payloads() {
    let template = start(Server::builder(), Some(everything())).await;
    let target = peer("127.0.0.1".parse().unwrap()).await.unwrap();
    let mut tunnel = open(Client::builder(), &template, target).await;
    let marking = Marking::new(Dscp::EF, Ecn::Ect1);
    // Too long for IPv4: dropped, and the tunnel goes on.
    let longest = vec![0; MAX_UDP_PAYLOAD];
    tunnel.send(&longest, marking).await.unwrap();
    let passed = exchange(&mut tunnel, marking, marking).await;
    assert_eq!(passed, (marking, marking));
    let too_long = vec![0; MAX_UDP_PAYLOAD + 1];
    let error = tunnel.send(&too_long, marking).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Datagram(_)));
}
