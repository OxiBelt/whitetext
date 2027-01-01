//! UDP tunnels that keep the ECN and DSCP bits of the packets
//! (draft-ietf-masque-connect-udp-ecn-dscp-02).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use whitetext_core::connect_udp::ecn_dscp::{CapsuleTypes, Contexts, Dscp, Marking};
use whitetext_core::{HeaderName, RequestHead, Response};

use super::socket::MarkedSocket;
use super::{End, FLUSH_TIMEOUT, MAX_PAYLOAD, is_fatal};
use crate::activity::Activity;
use crate::body::Body;
use crate::capsule::{Accept, Upgrade};
use crate::connect_udp::MarkedUdpTunnel;

/// Where a packet goes whose DSCP an [`EcnDscp`] maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UdpDirection {
    /// From the client to the target: the proxy sends the packet.
    ToTarget,
    /// From the target to the client: the proxy received the packet, and
    /// the client learns the DSCP that it is mapped to.
    ToClient,
}

type Remark = Arc<dyn Fn(UdpDirection, Dscp) -> Dscp + Send + Sync>;

/// How a [`UdpProxy`](super::UdpProxy) carries the ECN and DSCP bits of its
/// UDP packets (draft-ietf-masque-connect-udp-ecn-dscp-02), for
/// [`UdpProxy::ecn_dscp`](super::UdpProxy::ecn_dscp).
///
/// The ECN field always passes unchanged. DSCPs mean something within one
/// network only, and the two sides of a proxy are often two networks, so the
/// proxy has to say what becomes of them (§5.2): [`ecn_only`](Self::ecn_only)
/// drops them, [`with_dscp`](Self::with_dscp) maps them.
#[derive(Clone)]
pub struct EcnDscp {
    remark: Remark,
    dscps: Vec<Dscp>,
    types: CapsuleTypes,
}

impl fmt::Debug for EcnDscp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcnDscp")
            .field("dscps", &self.dscps)
            .field("types", &self.types)
            .finish_non_exhaustive()
    }
}

impl EcnDscp {
    /// Carries ECN only: every packet has DSCP 0 on the other side.
    pub fn ecn_only() -> Self {
        Self::with_dscp(|_, _| Dscp::DEFAULT)
    }

    /// Carries ECN, and maps DSCPs with `remark`.
    ///
    /// A client may ask for any DSCP. Return only those that the network of
    /// the proxy is to give clients: some get a better service at the cost
    /// of others, or are for the control of the network itself (CS6 and
    /// CS7).
    ///
    /// ```
    /// use whitetext::connect_udp::ecn_dscp::Dscp;
    /// use whitetext::server::{UdpDirection, EcnDscp};
    ///
    /// let real_time = EcnDscp::with_dscp(|_, dscp| match dscp {
    ///     Dscp::EF => dscp,
    ///     _ => Dscp::DEFAULT,
    /// })
    /// .dscps(&[Dscp::EF]);
    /// ```
    pub fn with_dscp(remark: impl Fn(UdpDirection, Dscp) -> Dscp + Send + Sync + 'static) -> Self {
        Self {
            remark: Arc::new(remark),
            dscps: Vec::new(),
            types: CapsuleTypes::default(),
        }
    }

    /// The DSCPs, besides 0, that the proxy assigns Context IDs to in its
    /// response. Others get theirs when they are first used.
    pub fn dscps(mut self, dscps: &[Dscp]) -> Self {
        self.dscps = dscps.to_vec();
        self
    }

    /// The types of the capsules of the extension, which must be those of
    /// the clients. The draft has no numbers for them yet; the default is
    /// [`CapsuleTypes::EXPERIMENTAL`].
    pub fn capsule_types(mut self, types: CapsuleTypes) -> Self {
        self.types = types;
        self
    }

    /// Takes up the extension for the tunnel to the target of `socket`.
    /// Gives the socket back if the request `head` does not offer it, or if
    /// the socket cannot tell the markings.
    pub(super) fn negotiate(
        self,
        head: &RequestHead,
        socket: UdpSocket,
    ) -> Result<MarkedRelay, UdpSocket> {
        let Some(contexts) = Contexts::proxy(&head.headers, &self.dscps) else {
            return Err(socket);
        };
        Ok(MarkedRelay {
            socket: MarkedSocket::new(socket)?,
            contexts: contexts.with_capsule_types(self.types),
            config: self,
        })
    }

    fn remark(&self, direction: UdpDirection, marking: Marking) -> Marking {
        Marking::new((self.remark)(direction, marking.dscp), marking.ecn)
    }
}

/// A tunnel with the extension.
pub(super) struct MarkedRelay {
    socket: MarkedSocket,
    contexts: Contexts,
    config: EcnDscp,
}

impl MarkedRelay {
    /// Accepts the tunnel with the response that it returns, and starts the
    /// relay.
    pub(super) fn start(self, accept: Accept, idle: Option<Duration>) -> Response<Body> {
        let (mut response, upgrade) = accept.accept();
        let field = self.contexts.field_value();
        let headers = response.headers_mut();
        headers.append(HeaderName::ECN_DSCP_CONTEXT_ID, field);
        tokio::spawn(relay(upgrade, self, idle));
        response
    }
}

/// Relays UDP payloads with their markings between the tunnel and the
/// socket, each direction on its own, until either ends or the tunnel is
/// idle for `idle`.
async fn relay(upgrade: Upgrade, relay: MarkedRelay, idle: Option<Duration>) {
    let MarkedRelay {
        socket,
        contexts,
        config,
    } = relay;
    let Ok(tunnel) = upgrade.await else {
        return;
    };
    let (mut sender, mut receiver) = MarkedUdpTunnel::new(tunnel, contexts).split();
    let activity = Activity::new();
    let outgoing = async {
        loop {
            let (payload, marking) = match receiver.recv().await {
                Some(Ok(received)) => received,
                // The client ended its stream.
                None => return End::Finish,
                // A malformed stream: abort it (RFC 9298 §5).
                Some(Err(_)) => return End::Abort,
            };
            activity.touch();
            let marking = config.remark(UdpDirection::ToTarget, marking);
            if let Err(error) = socket.send(&payload, marking).await
                && is_fatal(&error)
            {
                return End::Finish;
            }
        }
    };
    let incoming = async {
        let mut buf = vec![0; MAX_PAYLOAD];
        loop {
            match socket.recv(&mut buf).await {
                Ok((n, marking)) => {
                    activity.touch();
                    let marking = config.remark(UdpDirection::ToClient, marking);
                    if sender.send(&buf[..n], marking).await.is_err() {
                        return End::Abort;
                    }
                    activity.touch();
                }
                Err(error) if is_fatal(&error) => return End::Finish,
                Err(_) => {}
            }
        }
    };
    let end = tokio::select! {
        end = outgoing => end,
        end = incoming => end,
        () = activity.expire(idle) => End::Finish,
    };
    // Dropping the tunnel unfinished aborts it, also in the middle of a
    // capsule.
    if end == End::Finish {
        let _ = tokio::time::timeout(FLUSH_TIMEOUT, sender.finish()).await;
    }
}
