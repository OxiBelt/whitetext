//! What the tests of IP tunnels share: clients and servers over TLS,
//! packets and an interface in memory.

#![allow(dead_code)]

use std::io;
use std::net::IpAddr;

use tokio::sync::{Mutex, mpsc};
use whitetext::client::{Builder, Client};
use whitetext::connect_ip::{AssignedAddress, IpPrefix, PacketDevice, Template};
use whitetext::server::{Server, Service};

use crate::tls_support::Pki;

/// A client for each HTTP version that carries tunnels.
pub(crate) fn clients() -> Vec<Client> {
    clients_with(|builder| builder)
}

/// The same with more settings.
pub(crate) fn clients_with(set: impl Fn(Builder) -> Builder) -> Vec<Client> {
    let builder = || set(Client::builder().tls(Pki::new().client_config(&[])));
    vec![
        builder().build(),
        #[cfg(feature = "extended-connect")]
        builder().https_extended_connect(true).build(),
    ]
}

/// Serves `service` over TLS, and returns the port.
pub(crate) async fn start(service: impl Service) -> u16 {
    let server = Server::builder().tls(Pki::new().server_config());
    #[cfg(feature = "extended-connect")]
    let server = server.extended_connect(true);
    let listener = server.bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(listener.serve(service));
    port
}

/// The default template of the server at `port`.
pub(crate) fn template(port: u16) -> Template {
    let template =
        format!("https://127.0.0.1:{port}/.well-known/masque/ip/{{target}}/{{ipproto}}/");
    Template::parse(&template).unwrap()
}

pub(crate) fn addr(s: &str) -> IpAddr {
    s.parse().unwrap()
}

pub(crate) fn prefix(s: &str) -> IpPrefix {
    let (address, len) = s.split_once('/').unwrap();
    IpPrefix::new(addr(address), len.parse().unwrap()).unwrap()
}

pub(crate) fn assigned(request_id: u64, s: &str) -> AssignedAddress {
    AssignedAddress {
        request_id,
        prefix: prefix(s),
    }
}

/// An IP packet with hop limit 64, and don't-fragment over IPv4. The IPv4
/// header checksum is left out.
pub(crate) fn packet(source: &str, destination: &str, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match (addr(source), addr(destination)) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let len = u16::try_from(20 + payload.len()).unwrap();
            out.extend_from_slice(&[0x45, 0]);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&[0, 0, 0x40, 0, 64, protocol, 0, 0]);
            out.extend_from_slice(&from.octets());
            out.extend_from_slice(&to.octets());
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            out.extend_from_slice(&[0x60, 0, 0, 0]);
            out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
            out.extend_from_slice(&[protocol, 64]);
            out.extend_from_slice(&from.octets());
            out.extend_from_slice(&to.octets());
        }
        _ => panic!("mixed versions"),
    }
    out.extend_from_slice(payload);
    out
}

/// The type of the ICMP message `packet`.
pub(crate) fn icmp_type(packet: &[u8]) -> u8 {
    match packet[0] >> 4 {
        4 => {
            assert_eq!(packet[9], 1);
            packet[20]
        }
        _ => {
            assert_eq!(packet[6], 58);
            packet[40]
        }
    }
}

/// An interface in memory.
pub(crate) struct Memory {
    incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
    outgoing: mpsc::Sender<Vec<u8>>,
}

impl Memory {
    /// The interface, what puts packets into it (dropping it closes the
    /// interface) and what takes them out.
    pub(crate) fn new() -> (Self, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        let (into, incoming) = mpsc::channel(64);
        let (outgoing, out) = mpsc::channel(64);
        let device = Self {
            incoming: Mutex::new(incoming),
            outgoing,
        };
        (device, into, out)
    }
}

impl PacketDevice for Memory {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(packet) = self.incoming.lock().await.recv().await else {
            return Ok(0);
        };
        buf[..packet.len()].copy_from_slice(&packet);
        Ok(packet.len())
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.outgoing
            .try_send(packet.to_vec())
            .map_err(|_| io::ErrorKind::WouldBlock.into())
    }
}
