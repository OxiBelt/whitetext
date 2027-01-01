//! The DNS and PREF64 configuration that a network has for its clients
//! (draft-ietf-masque-connect-ip-dns-07).

use std::convert::Infallible;

use tokio::sync::{mpsc, watch};
use whitetext_core::connect_ip::{
    DnsConfiguration, InvalidIpCapsule, IpCapsule, Nat64Prefix, Scope, ScopeTarget,
};

use super::{Attachment, IpNetwork, IpNetworkBuilder};
use crate::capsule::{Capsule, DEFAULT_MAX_VALUE_LEN};
use crate::connect_ip::driver::Outgoing;

/// The capsules for the clients; `None` before there was any to send.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Names {
    dns: Option<Capsule>,
    nat64: Option<Capsule>,
}

impl Names {
    fn set_dns(&mut self, configurations: Vec<DnsConfiguration>) -> Result<(), InvalidIpCapsule> {
        self.dns = Some(capsule(&IpCapsule::DnsAssign(configurations))?);
        Ok(())
    }

    fn set_nat64(&mut self, prefixes: Vec<Nat64Prefix>) -> Result<(), InvalidIpCapsule> {
        self.nat64 = Some(capsule(&IpCapsule::Pref64(prefixes))?);
        Ok(())
    }
}

/// The capsule, if it is not so long that it would end the tunnels of
/// clients, at least of those with the limit of this crate.
fn capsule(capsule: &IpCapsule) -> Result<Capsule, InvalidIpCapsule> {
    let capsule = capsule.to_capsule()?;
    if capsule.value.len() > DEFAULT_MAX_VALUE_LEN {
        return Err(InvalidIpCapsule::TOO_LONG);
    }
    Ok(capsule)
}

impl IpNetworkBuilder {
    /// The DNS configurations for the clients
    /// (draft-ietf-masque-connect-ip-dns-07), none by default. Each client
    /// gets them after its routes, unless it asked for a single host or a
    /// name, or for one IP protocol: the draft is not for such tunnels, only
    /// for those that join a client to a network. Whether a client uses them
    /// is up to it.
    ///
    /// A client reaches a nameserver through the tunnel only if its
    /// addresses are in the routes that the client gets: those of the
    /// [`routes`](Self::routes) that are in the scope that it asked for and
    /// of an IP version that it has an address of. Otherwise its queries go
    /// outside of the tunnel, where others see them (§5 of the draft), if it
    /// does not check that.
    ///
    /// Fails if a configuration is not valid, such as one without a
    /// nameserver, or if all together are over
    /// [`DEFAULT_MAX_VALUE_LEN`] bytes long, which would end the tunnels of
    /// clients.
    pub fn dns(
        mut self,
        configurations: impl IntoIterator<Item = DnsConfiguration>,
    ) -> Result<Self, InvalidIpCapsule> {
        self.names.set_dns(configurations.into_iter().collect())?;
        Ok(self)
    }

    /// The prefixes of the NAT64 translators that clients may use, none by
    /// default, which go to the same clients as [`dns`](Self::dns). They
    /// should be in the [`routes`](Self::routes).
    ///
    /// Fails if there are too many, as [`dns`](Self::dns) does.
    pub fn nat64(
        mut self,
        prefixes: impl IntoIterator<Item = Nat64Prefix>,
    ) -> Result<Self, InvalidIpCapsule> {
        self.names.set_nat64(prefixes.into_iter().collect())?;
        Ok(self)
    }
}

impl IpNetwork {
    /// Replaces the [DNS configurations](IpNetworkBuilder::dns), also for
    /// the clients whose tunnels are open. None withdraws the earlier ones.
    ///
    /// Fails, changing nothing, where [`IpNetworkBuilder::dns`] does.
    pub fn set_dns(
        &self,
        configurations: impl IntoIterator<Item = DnsConfiguration>,
    ) -> Result<(), InvalidIpCapsule> {
        let mut new = Names::default();
        new.set_dns(configurations.into_iter().collect())?;
        self.shared.names.send_modify(|names| names.dns = new.dns);
        Ok(())
    }

    /// Replaces the [NAT64 prefixes](IpNetworkBuilder::nat64), also for the
    /// clients whose tunnels are open. None withdraws the earlier ones.
    ///
    /// Fails, changing nothing, where [`IpNetworkBuilder::nat64`] does.
    pub fn set_nat64(
        &self,
        prefixes: impl IntoIterator<Item = Nat64Prefix>,
    ) -> Result<(), InvalidIpCapsule> {
        let mut new = Names::default();
        new.set_nat64(prefixes.into_iter().collect())?;
        let set = |names: &mut Names| names.nat64 = new.nat64;
        self.shared.names.send_modify(set);
        Ok(())
    }
}

/// Whether a tunnel for `scope` joins a client to a network, and is not one
/// for a flow of packets (RFC 9484 §8.1 to §8.3).
pub(super) fn is_for_network(scope: &Scope) -> bool {
    let target = match &scope.target {
        ScopeTarget::Any => true,
        ScopeTarget::Prefix(prefix) => !prefix.is_host(),
        ScopeTarget::Name(_) => false,
    };
    target && scope.ipproto.is_none()
}

impl Attachment {
    /// Sends the client the configurations of the network, and again when
    /// they change. Never completes. The client has to have its routes by
    /// then (§5 of the draft).
    pub(crate) async fn announce_names(&self, control: &mpsc::Sender<Outgoing>) -> Infallible {
        if self.for_network {
            let names = self.network.shared.names.subscribe();
            announce(names, control).await;
        }
        std::future::pending().await
    }
}

async fn announce(mut names: watch::Receiver<Names>, control: &mpsc::Sender<Outgoing>) {
    let mut sent = Names::default();
    loop {
        let current = names.borrow_and_update().clone();
        for (new, old) in [(&current.dns, &sent.dns), (&current.nat64, &sent.nat64)] {
            if let Some(capsule) = new
                && new != old
                // Nothing to withdraw.
                && (old.is_some() || !capsule.value.is_empty())
            {
                let _ = control.send(Outgoing::Capsule(capsule.clone())).await;
            }
        }
        sent = current;
        if names.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_for_networks() {
        let network = |target: ScopeTarget, ipproto| is_for_network(&Scope { target, ipproto });
        let prefix = |s: &str, len| {
            let prefix = whitetext_core::connect_ip::IpPrefix::new(s.parse().unwrap(), len);
            ScopeTarget::Prefix(prefix.unwrap())
        };
        assert!(network(ScopeTarget::Any, None));
        assert!(network(prefix("192.0.2.0", 24), None));
        assert!(!network(ScopeTarget::Any, Some(6)));
        assert!(!network(prefix("192.0.2.1", 32), None));
        assert!(!network(prefix("2001:db8::1", 128), None));
        assert!(!network(ScopeTarget::Name("a.example".into()), None));
    }

    /// What would end the tunnels of clients is refused.
    #[test]
    fn long_configurations_are_refused() {
        let mut names = Names::default();
        let prefixes = |len| vec![Nat64Prefix::WELL_KNOWN; len];
        let most = DEFAULT_MAX_VALUE_LEN / 13;
        names.set_nat64(prefixes(most)).unwrap();
        let before = names.clone();
        let error = names.set_nat64(prefixes(most + 1)).unwrap_err();
        assert_eq!(error, InvalidIpCapsule::TOO_LONG);
        let address = "192.0.2.1".parse().unwrap();
        let nameserver = whitetext_core::connect_ip::Nameserver::unencrypted([address]);
        let configuration = DnsConfiguration {
            nameservers: vec![nameserver; DEFAULT_MAX_VALUE_LEN / 8],
            ..DnsConfiguration::default()
        };
        let error = names.set_dns(vec![configuration]).unwrap_err();
        assert_eq!(error, InvalidIpCapsule::TOO_LONG);
        assert_eq!(names, before);
    }

    /// A client that reads nothing gets what its queue held, then the last
    /// configuration, and none in between.
    #[tokio::test]
    async fn waiting_clients_get_the_last_configuration() {
        let names = watch::Sender::new(Names::default());
        let (control, mut queue) = mpsc::channel(1);
        let capsule = |byte| Capsule::new(1, vec![byte]);
        let set = |byte| names.send_modify(|names| names.dns = Some(capsule(byte)));
        let announcing = tokio::spawn({
            let names = names.subscribe();
            async move { announce(names, &control).await }
        });
        for byte in 1..100 {
            set(byte);
            tokio::task::yield_now().await;
        }
        let mut seen = Vec::new();
        while seen.last() != Some(&99) {
            match queue.recv().await {
                Some(Outgoing::Capsule(capsule)) => seen.extend(capsule.value),
                other => panic!("{other:?}"),
            }
        }
        assert!(seen.len() <= 3, "{seen:?}");
        drop(names);
        announcing.await.unwrap();
    }
}
