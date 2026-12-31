//! What the tests of Ethernet tunnels share: clients and servers over TLS,
//! frames and an interface in memory.

#![allow(dead_code)]

use std::io;
use std::sync::Mutex as StdMutex;
use std::time::Duration;

use tokio::sync::{Mutex, mpsc};
use whitetext::client::Client;
use whitetext::connect_ethernet::{DropReason, FrameDevice, MacAddr, Template};
use whitetext::server::{Server, Service};

use crate::tls_support::Pki;

const LIMIT: Duration = Duration::from_secs(20);

pub(crate) async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(LIMIT, future).await.unwrap()
}

/// A client for each HTTP version that carries tunnels.
pub(crate) fn clients() -> Vec<Client> {
    let builder = || Client::builder().tls(Pki::new().client_config(&[]));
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

/// The template of the server at `port` at the well-known location.
pub(crate) fn template(port: u16) -> Template {
    let template = format!("https://127.0.0.1:{port}/.well-known/masque/ethernet/");
    Template::parse(&template).unwrap()
}

/// The address of host `n`.
pub(crate) fn host(n: u8) -> MacAddr {
    MacAddr::new([2, 0, 0, 0, 0, n])
}

/// An IPv4 frame between hosts.
pub(crate) fn frame(source: MacAddr, destination: MacAddr, payload: &[u8]) -> Vec<u8> {
    let addresses = [destination.octets(), source.octets()].concat();
    [&addresses[..], &[8, 0], payload].concat()
}

/// An interface in memory.
pub(crate) struct Memory {
    incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
    outgoing: mpsc::Sender<Vec<u8>>,
    pub(crate) dropped: StdMutex<Vec<DropReason>>,
}

impl Memory {
    /// The interface, what puts frames into it (dropping it closes the
    /// interface) and what takes them out.
    pub(crate) fn new() -> (Self, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        let (into, incoming) = mpsc::channel(64);
        let (outgoing, out) = mpsc::channel(64);
        let device = Self {
            incoming: Mutex::new(incoming),
            outgoing,
            dropped: StdMutex::default(),
        };
        (device, into, out)
    }
}

impl FrameDevice for Memory {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(frame) = self.incoming.lock().await.recv().await else {
            return Ok(0);
        };
        buf[..frame.len()].copy_from_slice(&frame);
        Ok(frame.len())
    }

    async fn send(&self, frame: &[u8]) -> io::Result<()> {
        self.outgoing
            .try_send(frame.to_vec())
            .map_err(|_| io::ErrorKind::WouldBlock.into())
    }

    fn dropped(&self, reason: DropReason) {
        self.dropped.lock().unwrap().push(reason);
    }
}
