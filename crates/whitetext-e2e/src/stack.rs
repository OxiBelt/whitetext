//! A network interface in another container, for the IP and the Ethernet
//! proxying scenarios (`tests/e2e/tunnels.py`, `tests/e2e/ethernet.py`).
//!
//! whitetext opens no network interface, so each end's packets come from
//! and go to a container with one (`tests/e2e/peer/ip_stack.py`,
//! `tests/e2e/peer/ethernet_stack.py`), joined to this peer by UDP
//! datagrams. The first byte of a datagram says what it has: `d` a packet
//! or frame, `s` the addresses for the interface, `w` that it has them, `r`
//! the results of its checks, which end the tunnel.

use std::io;
use std::sync::Mutex;
use std::time::Duration;

use tokio::net::UdpSocket;
use whitetext::connect_ethernet::FrameDevice;
use whitetext::connect_ip::PacketDevice;

/// How often a message is repeated until its answer.
const REPEAT: Duration = Duration::from_millis(200);

/// The interface.
pub(crate) struct Stack {
    socket: UdpSocket,
    /// The results of its checks, once it sent them.
    results: Mutex<Option<String>>,
}

impl Stack {
    /// The interface of the container at `address`, once its name
    /// resolves.
    pub(crate) async fn connect(address: &str) -> io::Result<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.connect(address).await?;
        Ok(Self {
            socket,
            results: Mutex::new(None),
        })
    }

    /// Gives the interface the addresses of `addresses`, separated by
    /// spaces.
    pub(crate) async fn set_up(&self, addresses: &str) {
        let message = format!("s{addresses}");
        let mut buf = [0; 2048];
        loop {
            // It may not listen yet.
            let _ = self.socket.send(message.as_bytes()).await;
            let answer = tokio::time::timeout(REPEAT, self.socket.recv(&mut buf)).await;
            match answer {
                Ok(Ok(n)) if n > 0 && buf[0] == b'w' => return,
                Ok(Err(_)) => tokio::time::sleep(REPEAT).await,
                _ => {}
            }
        }
    }

    /// The results of its checks, unless the tunnel ended before them.
    pub(crate) fn results(&self) -> Option<String> {
        self.results.lock().ok().and_then(|mut slot| slot.take())
    }

    /// The next packet, or 0 once the results came.
    async fn receive(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.socket.recv(buf).await {
                Ok(n) if n > 1 && buf[0] == b'd' => {
                    buf.copy_within(1..n, 0);
                    return Ok(n - 1);
                }
                Ok(n) if n > 0 && buf[0] == b'r' => {
                    let results = String::from_utf8_lossy(&buf[1..n]).into_owned();
                    if let Ok(mut slot) = self.results.lock() {
                        *slot = Some(results);
                    }
                    return Ok(0);
                }
                Ok(_) => {}
                // The container is not there yet, or no longer.
                Err(_) => tokio::time::sleep(REPEAT).await,
            }
        }
    }

    async fn deliver(&self, packet: &[u8]) -> io::Result<()> {
        let message = [b"d", packet].concat();
        self.socket.send(&message).await.map(drop)
    }
}

impl PacketDevice for Stack {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.receive(buf).await
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.deliver(packet).await
    }
}

impl FrameDevice for Stack {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.receive(buf).await
    }

    async fn send(&self, frame: &[u8]) -> io::Result<()> {
        self.deliver(frame).await
    }
}
