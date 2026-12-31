//! Joining a tunnel to a packet device.

use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{Notify, mpsc};
use tokio::time::{Instant, sleep_until};
use whitetext_core::connect_ip::{
    AssignedAddress, RequestedAddress, echo_reply, icmp_error, parse_packet,
};

use super::{IpEvent, IpSender, IpTunnel, PacketDevice};
use crate::capsule::Capsule;
use crate::error::{Error, ErrorKind};

/// Room for any IP packet.
pub(crate) const MAX_PACKET: usize = 65_535;
/// How many messages of this end wait to be written.
pub(crate) const CONTROL_QUEUE: usize = 16;
/// How long a tunnel that is ending waits for what it is writing, before
/// it is aborted instead, and then for the peer's end.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
/// How many ICMP errors go to the peer at once, and how often another may
/// (RFC 4443 §2.4 (f)).
const ICMP_BURST: u32 = 10;
const ICMP_INTERVAL: Duration = Duration::from_millis(100);

impl IpTunnel {
    /// Carries packets between the tunnel and `device` until either ends,
    /// such as for a VPN client whose device is a TUN interface.
    ///
    /// `on_event` sees every change of addresses and routes, with which
    /// the application sets up its interface and routing table. What came
    /// before this call it has seen as events of [`recv`](Self::recv), and
    /// [`link`](Self::link) has it. Requests of the peer for addresses are
    /// refused: assign them before.
    ///
    /// Packets of the device that the tunnel does not take
    /// ([`send`](Self::send)) are dropped. The hop limit stays, as the
    /// device's network stack takes one off when it forwards a packet.
    /// Packets of the peer that do not pass are answered with ICMP errors
    /// at a limited rate, if this end was assigned an address of that IP
    /// version, and echo requests to `ff02::1` with an echo reply (§7.2).
    ///
    /// Returns once the peer ended the tunnel or the device was closed
    /// ([`PacketDevice::recv`] gave 0), after ending the tunnel too, or
    /// with the error of the device or the tunnel. Dropping the future
    /// aborts the tunnel.
    pub async fn relay<D: PacketDevice>(
        self,
        device: D,
        mut on_event: impl FnMut(&IpEvent) + Send,
    ) -> Result<(), Error> {
        let (sender, mut receiver) = self.split();
        let (control, queue) = mpsc::channel(CONTROL_QUEUE);
        let mut limit = RateLimit::new();
        // Drops the message when too many wait.
        let reply = |packet| {
            let _ = control.try_send(Outgoing::Packet(packet));
        };
        let reader = async {
            while let Some(event) = receiver.recv().await {
                let event = event?;
                match &event {
                    IpEvent::Packet(packet) => {
                        if to_link(packet) {
                            let own = receiver.own_address(packet);
                            if let Some(echo) = own.and_then(|own| echo_reply(packet, own)) {
                                reply(echo);
                            }
                        } else {
                            // An error drops the packet.
                            let _ = device.send(packet).await;
                        }
                    }
                    IpEvent::Rejected(packet, rejection) => {
                        if let Some(own) = receiver.own_address(packet)
                            && let Some(error) = rejection.icmp()
                            && let Some(message) = icmp_error(error, own, packet)
                            && limit.allow()
                        {
                            reply(message);
                        }
                    }
                    IpEvent::AddressRequest(requests) => {
                        let mut answer = receiver.peer_addresses();
                        let refusal = |r: &RequestedAddress| {
                            AssignedAddress::refusal(r.request_id, &r.prefix)
                        };
                        answer.extend(requests.iter().map(refusal));
                        let answer = Outgoing::Capsule(receiver.assign(&answer)?);
                        let _ = control.send(answer).await;
                    }
                    IpEvent::Addresses(_) | IpEvent::Routes(_) => on_event(&event),
                }
            }
            Ok(())
        };
        let end = End {
            activity: &Activity::new(),
            idle: None,
            closed: std::future::pending(),
        };
        run(sender, &device, queue, reader, end).await
    }
}

/// Whether a packet that passed the checks of a tunnel is for the nodes of
/// the link, and never forwarded (§7.2).
pub(crate) fn to_link(packet: &[u8]) -> bool {
    parse_packet(packet).is_ok_and(|info| match info.destination {
        IpAddr::V4(_) => false,
        IpAddr::V6(to) => {
            to.is_unicast_link_local() || to.is_multicast() && to.octets()[1] & 0x0f <= 2
        }
    })
}

/// What this end sends besides the packets of its device.
#[derive(Debug)]
pub(crate) enum Outgoing {
    /// An ICMP message of this end.
    Packet(Vec<u8>),
    /// A capsule that the link of the tunnel made.
    Capsule(Capsule),
}

/// What ends a tunnel besides its two ends.
pub(crate) struct End<'a, F> {
    /// The times of the tunnel's packets.
    pub(crate) activity: &'a Activity,
    /// How long it may go without one.
    pub(crate) idle: Option<Duration>,
    /// Completes when the tunnel has to end, whether or not the peer reads
    /// what it is sent.
    pub(crate) closed: F,
}

/// Runs a tunnel: `reader`, which handles what arrives, and a writer that
/// sends the messages of `control` and the packets of `device`. Ends when
/// `reader` does, `device` closes, or `end` says. The tunnel is then
/// finished, once what is being written is, or aborted after an error.
pub(crate) async fn run<D: PacketDevice>(
    mut sender: IpSender,
    device: &D,
    mut control: mpsc::Receiver<Outgoing>,
    reader: impl Future<Output = Result<(), Error>>,
    end: End<'_, impl Future<Output = ()>>,
) -> Result<(), Error> {
    let End {
        activity,
        idle,
        closed,
    } = end;
    let stop = Notify::new();
    let writer = async {
        let mut buf = vec![0; MAX_PACKET];
        loop {
            // The branches wait for something to send and are cancel safe;
            // sending is not, so it happens outside of the `select`.
            let next = tokio::select! {
                biased;
                () = stop.notified() => break,
                Some(message) = control.recv() => Next::Message(message),
                () = sender.unacknowledged() => Next::Acknowledge,
                read = device.recv(&mut buf) => Next::Packet(read?),
            };
            match next {
                Next::Message(Outgoing::Packet(packet)) => {
                    unless_refused(sender.send_unchecked(&packet).await)?;
                }
                Next::Message(Outgoing::Capsule(capsule)) => sender.send_capsule(&capsule).await?,
                Next::Acknowledge => sender.acknowledge().await?,
                Next::Packet(0) => break,
                Next::Packet(len) => {
                    activity.touch();
                    unless_refused(sender.send(&buf[..len.min(MAX_PACKET)]).await)?;
                    activity.touch();
                }
            }
        }
        sender.finish().await
    };
    tokio::pin!(writer, reader);
    let ended = tokio::select! {
        written = &mut writer => return close(written, reader).await,
        read = &mut reader => {
            read?;
            true
        }
        () = activity.expire(idle) => false,
        () = closed => false,
    };
    stop.notify_one();
    let written = tokio::time::timeout(CLOSE_TIMEOUT, writer)
        .await
        .unwrap_or(Err(ErrorKind::ConnectionClosed.into()));
    if ended {
        return written;
    }
    close(written, reader).await
}

/// Once this end finished its direction, waits for the peer to finish the
/// other, for a while: dropping the tunnel before would reset an HTTP/2
/// stream. What goes wrong then no longer matters.
async fn close(
    written: Result<(), Error>,
    reader: impl Future<Output = Result<(), Error>>,
) -> Result<(), Error> {
    written?;
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, reader).await;
    Ok(())
}

/// Goes on when only this packet was not sent.
fn unless_refused(sent: Result<(), Error>) -> Result<(), Error> {
    match sent {
        Err(error) if matches!(error.kind(), ErrorKind::IpPacket(_)) => Ok(()),
        #[cfg(feature = "datagram-compression")]
        Err(error) if matches!(error.kind(), ErrorKind::PacketTooLong(_)) => Ok(()),
        sent => sent,
    }
}

enum Next {
    Message(Outgoing),
    /// The acknowledgements of contexts.
    Acknowledge,
    Packet(usize),
}

/// When a tunnel last carried a packet.
#[derive(Debug)]
pub(crate) struct Activity {
    start: Instant,
    /// Milliseconds after `start`.
    last: AtomicU64,
}

impl Activity {
    pub(crate) fn new() -> Self {
        Self {
            start: Instant::now(),
            last: AtomicU64::new(0),
        }
    }

    /// A packet passed now.
    pub(crate) fn touch(&self) {
        let elapsed = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last.store(elapsed, Ordering::Relaxed);
    }

    /// Completes once no packet passed for `idle`; never without it.
    async fn expire(&self, idle: Option<Duration>) {
        let Some(idle) = idle else {
            return std::future::pending().await;
        };
        loop {
            let since = Duration::from_millis(self.last.load(Ordering::Relaxed));
            // A deadline past what `Instant` holds never comes.
            let at = self.start.checked_add(since);
            let Some(at) = at.and_then(|t| t.checked_add(idle)) else {
                return std::future::pending().await;
            };
            if Instant::now() >= at {
                return;
            }
            sleep_until(at).await;
        }
    }
}

/// Limits the ICMP errors that one end sends (RFC 4443 §2.4 (f)): a token
/// bucket.
#[derive(Debug)]
pub(crate) struct RateLimit {
    tokens: u32,
    refilled: Instant,
}

impl RateLimit {
    pub(crate) fn new() -> Self {
        Self {
            tokens: ICMP_BURST,
            refilled: Instant::now(),
        }
    }

    /// Whether one more may be sent now, which counts it.
    pub(crate) fn allow(&mut self) -> bool {
        let intervals = self.refilled.elapsed().as_millis() / ICMP_INTERVAL.as_millis();
        if intervals > 0 {
            let gained = u32::try_from(intervals).unwrap_or(u32::MAX);
            self.tokens = self.tokens.saturating_add(gained).min(ICMP_BURST);
            self.refilled = Instant::now();
        }
        let allowed = self.tokens > 0;
        self.tokens = self.tokens.saturating_sub(1);
        allowed
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use tokio::sync::oneshot;
    use whitetext_core::connect_ip::Role;

    use super::*;
    use crate::capsule::{Config, Tunnel};
    use crate::tunnel::Transport;

    /// A device without packets.
    struct Silent;

    impl PacketDevice for Silent {
        async fn recv(&self, _: &mut [u8]) -> io::Result<usize> {
            std::future::pending().await
        }

        async fn send(&self, _: &[u8]) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn tunnels_end_though_the_peer_reads_nothing() {
        let (ours, _theirs) = tokio::io::duplex(16);
        let transport = Transport::Io(Box::new(ours), Vec::new());
        let tunnel = Tunnel::new(transport, Config::default());
        let (sender, _receiver) = IpTunnel::new(tunnel, Role::Proxy).split();
        let (control, queue) = mpsc::channel(1);
        let packet = Outgoing::Packet(vec![0; 1000]);
        control.try_send(packet).unwrap();
        let (close, closed) = oneshot::channel::<()>();
        let end = End {
            activity: &Activity::new(),
            idle: None,
            closed: async { drop(closed.await) },
        };
        let start = Instant::now();
        let after = Duration::from_secs(60);
        let (ended, ()) = tokio::join!(
            run(sender, &Silent, queue, std::future::pending(), end),
            async {
                tokio::time::sleep(after).await;
                drop(close);
            }
        );
        assert!(matches!(
            ended.unwrap_err().kind(),
            ErrorKind::ConnectionClosed
        ));
        assert_eq!(start.elapsed(), after + CLOSE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn icmp_errors_have_a_limit() {
        let mut limit = RateLimit::new();
        let allowed = |limit: &mut RateLimit| (0..100).filter(|_| limit.allow()).count();
        assert_eq!(allowed(&mut limit), 10);
        tokio::time::advance(ICMP_INTERVAL * 3).await;
        assert_eq!(allowed(&mut limit), 3);
        tokio::time::advance(Duration::from_secs(3600)).await;
        assert_eq!(allowed(&mut limit), 10);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_tunnels_expire() {
        let idle = Duration::from_secs(60);
        let activity = Activity::new();
        let start = Instant::now();
        tokio::join!(activity.expire(Some(idle)), async {
            tokio::time::sleep(Duration::from_secs(45)).await;
            activity.touch();
        });
        assert_eq!(start.elapsed(), Duration::from_secs(105));
        let never = tokio::time::timeout(idle * 1000, activity.expire(None));
        assert!(never.await.is_err());
        let never = tokio::time::timeout(idle * 1000, activity.expire(Some(Duration::MAX)));
        assert!(never.await.is_err());
    }
}
