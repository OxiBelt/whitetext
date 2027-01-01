//! The scenario of ECN and DSCP in UDP tunnels (`tests/e2e/proxy.py`,
//! draft-ietf-masque-connect-udp-ecn-dscp-02).
//!
//! The UDP proxy of `proxy-server` ([`crate::proxy`]) takes up the
//! extension with [`config`]. Besides the plain echo, it allows the
//! [`echo`] peer on `127.0.0.1:`[`ECHO_PORT`], which reads the TOS byte of
//! each packet from the kernel and answers as the target of a congested
//! path would.
//!
//! `udp-ecn-client <protocol> <template> <target>` opens a tunnel with the
//! extension, sends one payload per entry of [`MARKINGS`], and prints for
//! each the TOS byte that it sent, the one that the target saw and the one
//! that came back, in hexadecimal, then the HTTP version of the tunnel.

use std::io;
use std::process::ExitCode;
use std::time::Duration;

use tokio::net::UdpSocket;
use whitetext::connect_udp::ecn_dscp::{Contexts, Dscp, Marking};
use whitetext::connect_udp::{MarkedUdpTunnel, Target, Template};
use whitetext::server::{EcnDscp, UdpDirection};

use crate::transport;

/// The port of the marked UDP echo peer on the proxy's loopback.
pub(crate) const ECHO_PORT: u16 = 9002;
/// The TOS bytes that the client sends, in order: EF with ECT(1), which its
/// request assigns; AF41 with ECT(0), which a capsule assigns and the proxy
/// maps; CE without a DSCP; and none, Context ID 0.
const MARKINGS: [u8; 4] = [0xb9, 0x8a, 0x03, 0x00];
/// AF41, the DSCP of the client's side that [`config`] maps.
const AF41: u8 = 34;
/// AF42, what it becomes on the target's side.
const AF42: u8 = 36;
/// How long the client waits for all echoes.
const LIMIT: Duration = Duration::from_secs(10);

/// ECN, EF unchanged, AF41 to AF42 and back; other DSCPs become 0.
pub(crate) fn config() -> EcnDscp {
    EcnDscp::with_dscp(|direction, dscp| {
        let value = match (direction, dscp.value()) {
            (_, ef) if ef == Dscp::EF.value() => ef,
            (UdpDirection::ToTarget, AF41) => AF42,
            (UdpDirection::ToClient, AF42) => AF41,
            _ => return Dscp::DEFAULT,
        };
        Dscp::new(value).unwrap_or(Dscp::DEFAULT)
    })
}

/// Answers each packet with its TOS byte and its payload, in a packet with
/// the same TOS byte, but CE where it was ECT(1), as a router on the way
/// marks it.
#[cfg(target_os = "linux")]
pub(crate) async fn echo(socket: UdpSocket) -> io::Result<()> {
    use std::io::IoSliceMut;
    use std::net::{SocketAddr, SocketAddrV4};
    use std::os::fd::AsRawFd;

    use nix::sys::socket::{
        ControlMessageOwned, MsgFlags, SockaddrIn, recvmsg, setsockopt, sockopt,
    };
    use tokio::io::Interest;
    use whitetext::connect_udp::ecn_dscp::Ecn;

    setsockopt(&socket, sockopt::IpRecvTos, &true)?;
    let mut buf = vec![0; 65536];
    loop {
        let receive = || {
            let mut control = nix::cmsg_space!(i32);
            let mut iov = [IoSliceMut::new(&mut buf)];
            let message = recvmsg::<SockaddrIn>(
                socket.as_raw_fd(),
                &mut iov,
                Some(&mut control),
                MsgFlags::empty(),
            )?;
            let tos = message.cmsgs()?.find_map(|control| match control {
                ControlMessageOwned::Ipv4Tos(tos) => Some(tos),
                _ => None,
            });
            Ok((message.bytes, tos, message.address))
        };
        let received = socket.async_io(Interest::READABLE, receive).await?;
        let (n, Some(tos), Some(from)) = received else {
            return Err(io::Error::other("a packet without TOS byte or address"));
        };
        let mut answer = Marking::from_tos(tos);
        if answer.ecn == Ecn::Ect1 {
            answer.ecn = Ecn::Ce;
        }
        socket.set_tos_v4(u32::from(answer.tos()))?;
        let mut reply = vec![tos];
        reply.extend_from_slice(&buf[..n]);
        let from = SocketAddr::from(SocketAddrV4::from(from));
        socket.send_to(&reply, from).await?;
    }
}

/// The matrix runs on Linux only.
#[cfg(not(target_os = "linux"))]
pub(crate) async fn echo(_socket: UdpSocket) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

/// Runs the client of the scenario.
pub(crate) async fn client(protocol: &str, template: &str, target: &str) -> ExitCode {
    match tokio::time::timeout(LIMIT, exchange(protocol, template, target)).await {
        Err(_) => eprintln!("no echo within {LIMIT:?}"),
        Ok(Err(error)) => eprintln!("{error}"),
        Ok(Ok(lines)) => {
            print!("{lines}{}", transport::version(protocol));
            return ExitCode::SUCCESS;
        }
    }
    ExitCode::FAILURE
}

async fn exchange(protocol: &str, template: &str, target: &str) -> Result<String, String> {
    let template = Template::parse(template).map_err(|error| error.to_string())?;
    let target: Target = target.parse().map_err(|_| "invalid target")?;
    let client = transport::client(protocol)?.build();
    let contexts = Contexts::client(&[Dscp::EF]);
    let mut tunnel = client
        .connect_udp_marked(&template, &target, contexts)
        .await
        .map_err(|error| format!("tunnel refused: {error}"))?;
    if !tunnel.is_enabled() {
        return Err("the proxy did not take up the extension".to_owned());
    }
    let mut lines = String::new();
    for sent in MARKINGS {
        let (seen, received) = ask(&mut tunnel, Marking::from_tos(sent)).await?;
        lines.push_str(&format!("{sent:02x} {seen:02x} {:02x}\n", received.tos()));
    }
    tunnel
        .finish()
        .await
        .map_err(|error| format!("cannot finish: {error}"))?;
    Ok(lines)
}

/// Sends [`crate::BODY`] with `marking`: the TOS byte that the target saw,
/// and the marking of its answer.
async fn ask(tunnel: &mut MarkedUdpTunnel, marking: Marking) -> Result<(u8, Marking), String> {
    tunnel
        .send(crate::BODY.as_bytes(), marking)
        .await
        .map_err(|error| format!("cannot send: {error}"))?;
    let (reply, received) = tunnel
        .recv()
        .await
        .ok_or("the tunnel closed")?
        .map_err(|error| format!("cannot receive: {error}"))?;
    match reply.split_first() {
        Some((seen, payload)) if payload == crate::BODY.as_bytes() => Ok((*seen, received)),
        _ => Err("the payload changed on the way".to_owned()),
    }
}
