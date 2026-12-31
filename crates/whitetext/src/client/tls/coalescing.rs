//! HTTP/2 connections that several origins share (RFC 9113 §9.1.1), and what
//! the `ORIGIN` frame of a server says about it (RFC 8336).
//!
//! A connection is authoritative for another origin if its certificate is
//! valid for the host, and if the host has the address that it goes to. A
//! server that sends an `ORIGIN` frame limits the connection to the origins
//! it lists, and one that answers 421 takes it away from an origin.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use browntls::client::verify_server_name;
#[cfg(feature = "origin-frame")]
use browntls::pki_types::ServerName;
use browntls::server::ParsedCertificate;
use tokio::time::Instant;
use whitetext_core::{Response, StatusCode};
#[cfg(feature = "origin-frame")]
use whitetext_h2::origin::OriginSet;

use super::{TlsIo, server_name};
use crate::body::Body;
use crate::client::h2::Live;
#[cfg(feature = "origin-frame")]
use crate::client::h2::{Map, lock};
use crate::client::pool::Key;
use crate::client::{Builder, Client, Inner};
use crate::error::{Error, ErrorKind};
#[cfg(feature = "secondary-certificates")]
use crate::tls::SecondaryVerifier;
use crate::tls::TlsInfo;

/// How many origins the client remembers the shared connection of. The
/// others look for it with each request.
const MAX_KEPT: usize = 1024;

/// When `https` origins share an HTTP/2 connection
/// ([`Builder::coalescing`]).
///
/// The connection must always present a certificate that is valid for the
/// host of each origin, in the handshake or, with
/// `Builder::secondary_certificates` (feature `secondary-certificates`),
/// after it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Coalescing {
    /// Never: each origin has a connection of its own.
    #[default]
    Off,
    /// When the host of the origin resolves to the address that the
    /// connection goes to, and the origin has the same port (RFC 9113
    /// §9.1.1), or, with the feature `origin-frame`, one that the server
    /// listed.
    SameAddress,
    /// Also when the server listed the origin in an `ORIGIN` frame, without
    /// asking the DNS (RFC 8336 §2.4).
    ///
    /// Whoever has a certificate for a host can then answer its requests
    /// without control of its name or network, as soon as the client talks
    /// to any server of theirs. So the TLS configuration should make sure
    /// that certificates are legitimate and not revoked (§4), beyond what
    /// it does for connections to the host itself.
    #[cfg(feature = "origin-frame")]
    OriginSet,
}

impl Builder {
    /// Whether requests for an `https` origin may go out on an HTTP/2
    /// connection that was opened for another one ([`Coalescing`], default
    /// off).
    ///
    /// With the feature `origin-frame`, a connection whose server sent an
    /// `ORIGIN` frame (RFC 8336) is used for the origins listed only, and
    /// closed once another connection covers all of them. A request that
    /// gets a 421 (Misdirected Request) on a shared connection is sent
    /// again on one of its own if its body is in memory and at most 64 KiB,
    /// whatever its method, and later requests for the origin stay off the
    /// shared connection. Tunnels and WebSocket connections share it if they
    /// are extended `CONNECT` requests. Connections to alternative services
    /// (RFC 7838) are not shared, but heed the `ORIGIN` frame.
    ///
    /// The certificate of the handshake was verified for the first origin, and
    /// only its names are compared for the others. So leave this off if the
    /// verifier of the TLS configuration treats hosts differently, such as one
    /// that pins certificates. It has no effect if the TLS configuration has
    /// client certificates, which one origin may ask for and another not.
    pub fn coalescing(mut self, coalescing: Coalescing) -> Self {
        self.config.coalescing = coalescing;
        self
    }
}

/// Which origins a connection can be used for.
#[derive(Debug)]
pub(in crate::client) struct Reach {
    /// What it was opened for.
    own: Key,
    remote: SocketAddr,
    tls: Arc<TlsInfo>,
    /// What checks the secondary certificates of the server, if it may send
    /// them.
    #[cfg(feature = "secondary-certificates")]
    pub(super) verifier: Option<SecondaryVerifier>,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
pub(super) struct State {
    /// The Origin Set, once the server sent an `ORIGIN` frame.
    #[cfg(feature = "origin-frame")]
    set: Option<OriginSet>,
    /// The origins that got a 421.
    misdirected: BTreeSet<String>,
    #[cfg(feature = "secondary-certificates")]
    pub(super) proven: super::secondary::Proven,
}

impl State {
    /// Whether the server listed `origin`; `None` if it lists none.
    fn lists(&self, origin: &str) -> Option<bool> {
        #[cfg(feature = "origin-frame")]
        return self.set.as_ref()?.contains(origin);
        #[cfg(not(feature = "origin-frame"))]
        {
            let _ = origin;
            None
        }
    }
}

/// Whether a connection can be used for an origin that it was not opened
/// for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Admitted {
    No,
    /// If its host has the address of the connection.
    AtAddress,
    Yes,
}

impl Reach {
    /// What the connection was opened for.
    pub(in crate::client) fn own(&self) -> &Key {
        &self.own
    }

    pub(super) fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the connection is still for `key`, which it was used for
    /// before. A server cannot take the origin away that the client
    /// connected to by an `ORIGIN` frame, since that is always listed
    /// (§2.3), but this can happen to an alternative service.
    pub(in crate::client) fn allows(&self, key: &Key) -> bool {
        let origin = listed_origin(key);
        let state = self.state();
        if state.misdirected.contains(&origin) {
            return false;
        }
        let direct = *key == self.own && !key.is_alternative();
        direct || state.lists(&origin) != Some(false)
    }

    /// Whether the connection can be used for `key` too. Alternative
    /// services share nothing: a connection to the origin is not one to its
    /// alternative, and a request that the alternative did not take must
    /// not come back to it by way of the origin.
    fn admits(&self, key: &Key, coalescing: Coalescing) -> Admitted {
        if self.own.is_alternative() || key.is_alternative() {
            return Admitted::No;
        }
        let origin = listed_origin(key);
        let listed = {
            let state = self.state();
            if state.misdirected.contains(&origin) {
                return Admitted::No;
            }
            state.lists(&origin)
        };
        let admitted = match (coalescing, listed) {
            (Coalescing::Off, _) | (_, Some(false)) => Admitted::No,
            (_, None) if key.address().1 != self.remote.port() => Admitted::No,
            #[cfg(feature = "origin-frame")]
            (Coalescing::OriginSet, Some(true)) => Admitted::Yes,
            _ => Admitted::AtAddress,
        };
        if admitted == Admitted::No || !self.is_certified_for(key) {
            return Admitted::No;
        }
        admitted
    }

    /// Whether a certificate of the server is valid for the host of `key`.
    fn is_certified_for(&self, key: &Key) -> bool {
        let Ok(name) = server_name(key) else {
            return false;
        };
        let certified = self.tls.peer_certificates().first().is_some_and(|c| {
            ParsedCertificate::try_from(c).is_ok_and(|c| verify_server_name(&c, &name).is_ok())
        });
        #[cfg(feature = "secondary-certificates")]
        let certified = certified || self.is_proven_for(&name);
        certified
    }

    /// Notes that the origin of `key` got a 421 on the connection.
    fn misdirect(&self, key: &Key) {
        let origin = listed_origin(key);
        let mut state = self.state();
        #[cfg(feature = "origin-frame")]
        if let Some(set) = &mut state.set {
            set.misdirected(&origin);
        }
        state.misdirected.insert(origin);
    }
}

#[cfg(feature = "origin-frame")]
impl Reach {
    /// Takes over the Origin Set of the connection, which changed.
    pub(in crate::client) fn update(&self, set: &OriginSet) {
        let mut set = set.clone();
        let mut state = self.state();
        for origin in &state.misdirected {
            set.misdirected(origin);
        }
        state.set = Some(set);
    }

    /// After a change of the Origin Set or of the certificates, moves the
    /// origins of connections whose set is a proper subset of another one's
    /// to that one, so that they take no new requests and close (§2.4).
    pub(in crate::client) fn replace(&self, map: &Mutex<Map>) {
        let mut others: Vec<Live> = Vec::new();
        let mut this = None;
        for live in lock(map).values() {
            let Some(reach) = &live.reach else { continue };
            if std::ptr::eq(&**reach, self) {
                this = Some(live.clone());
            } else if !others.iter().any(|o| same(o, reach)) {
                others.push(live.clone());
            }
        }
        // Without an entry, the connection takes no requests any more.
        let Some(this) = this else { return };
        // Checking a certificate takes longer than the lock should.
        for other in others {
            let Some(reach) = &other.reach else { continue };
            let (old, new) = if self.is_covered_by(reach) {
                (&this, &other)
            } else if reach.is_covered_by(self) {
                (&other, &this)
            } else {
                continue;
            };
            if take_over(&mut lock(map), old, new) && same(old, self) {
                return;
            }
        }
    }

    /// Whether `other` can take the place of this connection: its Origin
    /// Set has all origins of this one and more, and it could be used for
    /// what this one was opened for.
    fn is_covered_by(&self, other: &Self) -> bool {
        let set = self.state().set.clone();
        let subset = match (&set, &other.state().set) {
            (Some(set), Some(larger)) => set.is_proper_subset_of(larger),
            _ => false,
        };
        // The host of this one had the address of this one.
        subset
            && match other.admits(&self.own, Coalescing::SameAddress) {
                Admitted::No => false,
                _ => self.remote.ip() == other.remote.ip(),
            }
    }
}

#[cfg(feature = "origin-frame")]
fn same(live: &Live, reach: &Reach) -> bool {
    let own = live.reach.as_deref();
    own.is_some_and(|own| std::ptr::eq(own, reach))
}

/// Makes `new` the connection for what `old` was opened for, and for none
/// of the others that `old` had, unless one of the two takes no requests any
/// more. Tells whether it did.
#[cfg(feature = "origin-frame")]
fn take_over(map: &mut Map, old: &Live, new: &Live) -> bool {
    let (Some(from), Some(to)) = (&old.reach, &new.reach) else {
        return false;
    };
    let is_used = |reach| map.values().any(|live| same(live, reach));
    if !is_used(from) || !is_used(to) {
        return false;
    }
    map.retain(|_, live| !same(live, from));
    map.insert(from.own.clone(), new.clone());
    true
}

/// The origin of `key` as a server lists it: the host as the server name
/// or the address of the connection has it, so without a final dot and in
/// the usual form of an address.
fn listed_origin(key: &Key) -> String {
    let host = match key.host.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => key.host.strip_suffix('.').unwrap_or(&key.host).to_owned(),
    };
    Key::new(key.secure, host, key.port).origin()
}

impl Inner {
    /// What the new connection `io` to `key` can be used for, if origins
    /// share connections, with `config` as
    /// [`prepare_sharing`](Self::prepare_sharing) makes it.
    pub(super) fn reach(
        &self,
        key: &Key,
        io: &TlsIo,
        config: &mut whitetext_h2::Config,
    ) -> Option<Arc<Reach>> {
        let remote = io.remote().ok()?;
        self.prepare_sharing(key, remote, config).then(|| {
            Arc::new(Reach {
                own: key.clone(),
                remote,
                tls: Arc::clone(io.info()),
                #[cfg(feature = "secondary-certificates")]
                verifier: self.tls.as_ref().and_then(|tls| tls.secondary.clone()),
                state: Mutex::default(),
            })
        })
    }

    /// Whether origins share connections. If they do, puts the initial
    /// origin (RFC 8336 §2.3) of one to `key`, which goes to `remote`, in
    /// `config`, and lets the server send secondary certificates if the
    /// client can check them.
    pub(super) fn prepare_sharing(
        &self,
        key: &Key,
        remote: SocketAddr,
        config: &mut whitetext_h2::Config,
    ) -> bool {
        let Some(tls) = &self.tls else {
            return false;
        };
        let certs = &tls.connector.config().client_auth_cert_resolver;
        if self.config.coalescing == Coalescing::Off || certs.has_certs() {
            return false;
        }
        // Alternative services share nothing.
        #[cfg(feature = "secondary-certificates")]
        if tls.secondary.is_some() && !key.is_alternative() {
            super::secondary::enable(config);
        }
        #[cfg(feature = "origin-frame")]
        {
            // The server name that was sent, if one was.
            let host = match server_name(key) {
                Ok(ServerName::DnsName(name)) if self.sends_server_name() => {
                    name.as_ref().to_owned()
                }
                _ => remote.ip().to_string(),
            };
            config.initial_origin = Some(Key::new(true, host, remote.port()).origin());
        }
        #[cfg(not(feature = "origin-frame"))]
        let _ = (key, remote, config);
        true
    }
}

impl Client {
    /// The connection of another origin that requests for `key` can go out
    /// on, if there is one; it is `key`'s connection from then on. Fails
    /// when the host is not looked up by `deadline`; what was found is left
    /// in `found` for a new connection.
    pub(super) async fn coalesce(
        &self,
        key: &Key,
        deadline: Option<Instant>,
        found: &mut Vec<SocketAddr>,
    ) -> Result<Option<Live>, Error> {
        let coalescing = self.inner.config.coalescing;
        if coalescing == Coalescing::Off {
            return Ok(None);
        }
        let mut candidates = self.candidates(key, coalescing);
        if candidates.is_empty() {
            return Ok(None);
        }
        let live = match candidates.iter().position(|(_, a)| *a == Admitted::Yes) {
            Some(i) => candidates.swap_remove(i).0,
            None => {
                let addresses = tokio::net::lookup_host(key.address());
                let addresses = match deadline {
                    Some(deadline) => tokio::time::timeout_at(deadline, addresses)
                        .await
                        .map_err(|_| ErrorKind::Timeout)?,
                    None => addresses.await,
                };
                // Connecting tells what is wrong.
                let Ok(addresses) = addresses else {
                    return Ok(None);
                };
                *found = addresses.collect();
                let at = |(live, _): &(Live, Admitted)| {
                    let reach = live.reach.as_ref();
                    reach.is_some_and(|r| found.iter().any(|a| a.ip() == r.remote.ip()))
                };
                match candidates.into_iter().find(at) {
                    Some((live, _)) => live,
                    None => return Ok(None),
                }
            }
        };
        Ok(self.join(key, live))
    }

    /// The connections that may be used for `key`.
    fn candidates(&self, key: &Key, coalescing: Coalescing) -> Vec<(Live, Admitted)> {
        // Checking a certificate takes longer than the lock should.
        let connections: Vec<Live> = {
            let map = self.inner.h2.lock();
            let own = |(key, live): &(&Key, &Live)| !live.is_shared_by(key);
            map.iter()
                .filter(own)
                .map(|(_, live)| live.clone())
                .collect()
        };
        connections
            .into_iter()
            .filter_map(|live| {
                let admitted = live.reach.as_ref()?.admits(key, coalescing);
                (admitted != Admitted::No && !live.is_closed()).then_some((live, admitted))
            })
            .collect()
    }

    /// Makes `live` the connection to `key`, unless there is one by now.
    fn join(&self, key: &Key, live: Live) -> Option<Live> {
        let mut map = self.inner.h2.lock();
        if let Some(current) = map.get(key).filter(|current| current.takes(key)) {
            return Some(current.clone());
        }
        // It may have changed while the host was looked up.
        if !live.takes(key) {
            return None;
        }
        if map.len() >= MAX_KEPT {
            map.retain(|_, live| !live.is_closed());
        }
        if map.len() < MAX_KEPT {
            map.insert(key.clone(), live.clone());
        }
        Some(live)
    }

    /// Whether `response`, to a request for `key` on `live`, says that the
    /// connection is not for its origin; the connection is not used for it
    /// again then. Tells whether another connection may help: the one that
    /// was opened for the origin was the best there is.
    pub(super) fn is_misdirected(&self, key: &Key, live: &Live, response: &Response<Body>) -> bool {
        let Some(reach) = &live.reach else {
            return false;
        };
        if response.status() != StatusCode::MISDIRECTED_REQUEST {
            return false;
        }
        let shared = live.is_shared_by(key);
        // The origin set of a connection loses the origin (RFC 8336 §2.3).
        // Without a set, the origin keeps the connection it asked for.
        if shared || reach.state().lists(&listed_origin(key)).is_some() {
            reach.misdirect(key);
            self.inner.h2.forget(key, live);
        }
        shared
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_are_compared_as_servers_list_them() {
        let origin = |host: &str, port| listed_origin(&Key::new(true, host.into(), port));
        assert_eq!(origin("a.example", 443), "https://a.example");
        assert_eq!(origin("a.example.", 8443), "https://a.example:8443");
        assert_eq!(origin("192.0.2.1", 443), "https://192.0.2.1");
        assert_eq!(origin("2001:DB8:0::1", 8443), "https://[2001:db8::1]:8443");
    }
}
