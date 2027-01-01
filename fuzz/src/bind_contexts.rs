//! `bind_contexts`: the Context IDs of bound UDP tunnels and their messages
//! (draft-ietf-masque-connect-udp-listen-16 §3, §4, §5).
//!
//! The first byte picks one of three programs:
//!
//! - A client and a proxy [`Contexts`] open and close contexts and send
//!   datagrams, which arrive in order but as late as the program likes.
//!   Neither may ever find that the other broke the rules, no datagram may
//!   reach another peer than it was for, and once everything arrived both
//!   have the same contexts open.
//! - One end takes whatever capsules and datagrams come. It stays within
//!   its limit, with one context for each peer, until a violation.
//! - Field lines of `Proxy-Public-Address` and `Connect-UDP-Bind`.

use std::collections::{BTreeSet, VecDeque};
use std::net::SocketAddr;

use whitetext_core::capsule::{Capsule, varint};
use whitetext_core::connect_udp::MAX_UDP_PAYLOAD;
use whitetext_core::connect_udp::bind::{
    BindCapsule, BindError, BindScope, ContextEvent, Contexts, Datagram, Role, is_signaled,
    public_addresses, public_addresses_value,
};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue};

use crate::input::Input;

/// How many operations a program has at most.
const OPS: usize = 256;
/// The limit of the ends' contexts.
const LIMIT: usize = 5;

/// The `bind_contexts` fuzz target.
pub fn bind_contexts(data: &[u8]) {
    let mut input = Input::new(data);
    match input.choose(3) {
        0 => two_ends(&mut input),
        1 => one_end(&mut input),
        _ => fields(&mut input),
    }
}

/// One of a few peers, or none.
fn peer(input: &mut Input<'_>) -> Option<SocketAddr> {
    let choice = input.byte() % 8;
    let port = 1000 + u16::from(choice);
    match choice {
        0 => None,
        1..=4 => Some(SocketAddr::from(([192, 0, 2, choice], port))),
        _ => Some(SocketAddr::from((
            [0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(choice)],
            port,
        ))),
    }
}

/// The target that some tunnels have besides.
fn target() -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 1], 1001))
}

/// The same capsule after it was written and read.
fn transferred(capsule: BindCapsule) -> BindCapsule {
    let mut written = Vec::new();
    capsule.to_capsule().unwrap().encode(&mut written).unwrap();
    let mut decoder = whitetext_core::capsule::Decoder::new(64);
    decoder.push(&written);
    let Some(whitetext_core::capsule::Event::Capsule(read)) = decoder.next() else {
        panic!("not a capsule");
    };
    let read = BindCapsule::decode(&read).unwrap().unwrap();
    assert_eq!(read, capsule);
    read
}

/// What is on its way to an end.
enum Message {
    Capsule(BindCapsule),
    /// A datagram, with the peer and payload that it is for.
    Datagram(Vec<u8>, SocketAddr, Vec<u8>),
}

struct End {
    contexts: Contexts,
    /// What the other end sent, oldest first.
    arriving: VecDeque<Message>,
}

impl End {
    fn new(role: Role, scope: &BindScope) -> Self {
        Self {
            contexts: Contexts::new(role, scope, LIMIT),
            arriving: VecDeque::new(),
        }
    }

    /// Takes the oldest message; the answers go to `other`.
    fn deliver(&mut self, other: &mut Self, allow: bool) {
        match self.arriving.pop_front() {
            None => {}
            Some(Message::Capsule(capsule)) => {
                let received = self.contexts.receive(&transferred(capsule), |_| allow);
                let received = received.expect("no violation");
                assert!(received.replies.len() <= 2);
                if let Some(ContextEvent::Opened(context)) = received.event {
                    assert_eq!(self.contexts.context(context.peer), Some(context));
                }
                let replies = received.replies.into_iter().map(Message::Capsule);
                other.arriving.extend(replies);
            }
            Some(Message::Datagram(datagram, peer, payload)) => {
                match self.contexts.decode(&datagram).expect("no violation") {
                    // Its context is closed by now.
                    None => {}
                    Some(Datagram::Target(read)) => {
                        assert_eq!((target(), read), (peer, &payload[..]));
                    }
                    Some(Datagram::Peer(from, read)) => {
                        assert_eq!((from, read), (peer, &payload[..]));
                    }
                }
            }
        }
        check(&self.contexts);
    }

    /// Sends `payload` for `peer` to `other`, if there is a way.
    fn send(&self, other: &mut Self, peer: SocketAddr, payload: &[u8]) -> bool {
        let mut datagram = Vec::new();
        let sent = self.contexts.encode(peer, payload, &mut datagram);
        assert_eq!(self.contexts.check(peer, payload), sent);
        match sent {
            Ok(()) => {
                let message = Message::Datagram(datagram, peer, payload.to_vec());
                other.arriving.push_back(message);
            }
            Err(error) => assert_eq!((error, datagram.len()), (BindError::NoContext, 0)),
        }
        sent.is_ok()
    }
}

/// An end is within its limit, with one context for each peer.
fn check(contexts: &Contexts) {
    assert!(contexts.len() <= LIMIT);
    let peers: BTreeSet<_> = contexts.iter().map(|context| context.peer).collect();
    assert_eq!(peers.len(), contexts.len());
    for context in contexts.iter() {
        assert_ne!(context.id, 0);
        assert_eq!(contexts.context(context.peer), Some(context));
    }
}

fn two_ends(input: &mut Input<'_>) {
    let scope = if input.bool() {
        BindScope::Target(target().to_string().parse().unwrap())
    } else {
        BindScope::Any
    };
    let mut client = End::new(Role::Client, &scope);
    let mut proxy = End::new(Role::Proxy, &scope);
    for _ in 0..OPS {
        if input.is_empty() {
            break;
        }
        let op = input.byte();
        let (from, to) = if op & 0x80 == 0 {
            (&mut client, &mut proxy)
        } else {
            (&mut proxy, &mut client)
        };
        match op & 7 {
            0 | 1 => {
                let peer = peer(input);
                let open = from.contexts.context(peer);
                match from.contexts.open(peer) {
                    Ok((context, capsule)) => {
                        assert_eq!((open, context.peer), (None, peer));
                        assert_eq!(capsule, BindCapsule::Assign(context));
                        to.arriving.push_back(Message::Capsule(capsule));
                    }
                    Err(BindError::AlreadyOpen) => assert!(open.is_some()),
                    Err(BindError::ClientOnly) => {
                        assert_eq!(from.contexts.role(), Role::Proxy);
                        assert!(peer.is_none() || from.contexts.context(None).is_none());
                    }
                    Err(error) => {
                        assert_eq!(error, BindError::TooManyContexts);
                        assert_eq!(from.contexts.len(), LIMIT);
                    }
                }
                check(&from.contexts);
            }
            2 => {
                let nth = input.choose(LIMIT);
                let context = from.contexts.iter().nth(nth);
                if let Some(context) = context {
                    let capsule = from.contexts.close(context.id).unwrap();
                    to.arriving.push_back(Message::Capsule(capsule));
                    assert_eq!(from.contexts.context(context.peer), None);
                    assert_eq!(from.contexts.close(context.id), None);
                }
            }
            3 | 4 => {
                if let Some(peer) = peer(input) {
                    from.send(to, peer, input.short_field());
                }
            }
            _ => to.deliver(from, op & 0x40 == 0),
        }
    }
    while !(client.arriving.is_empty() && proxy.arriving.is_empty()) {
        client.deliver(&mut proxy, true);
        proxy.deliver(&mut client, true);
    }
    // Both agree, so that whatever is sent arrives.
    let open = |end: &End| end.contexts.iter().collect::<Vec<_>>();
    assert_eq!(open(&client), open(&proxy));
    for choice in 1..8 {
        let peer = peer(&mut Input::new(&[choice])).unwrap();
        for (from, to) in [(&client, &proxy), (&proxy, &client)] {
            let mut datagram = Vec::new();
            if from.contexts.encode(peer, b"x", &mut datagram).is_ok() {
                let read = to.contexts.decode(&datagram).unwrap().unwrap();
                match read {
                    Datagram::Peer(of, b"x") => assert_eq!(of, peer),
                    Datagram::Target(b"x") => assert_eq!(target(), peer),
                    read => panic!("{read:?}"),
                }
            }
        }
    }
}

fn one_end(input: &mut Input<'_>) {
    let role = if input.bool() {
        Role::Client
    } else {
        Role::Proxy
    };
    let mut contexts = Contexts::new(role, &BindScope::Any, LIMIT);
    if input.bool() {
        contexts.set_public_addresses(vec![target()]);
    }
    for _ in 0..OPS {
        if input.is_empty() {
            break;
        }
        let op = input.byte();
        match op & 3 {
            0 => {
                let _ = contexts.open(peer(input));
            }
            1 => {
                let datagram = input.short_field();
                let Ok(read) = contexts.decode(datagram) else {
                    assert_eq!(varint::decode(datagram).unwrap().0, 0);
                    return;
                };
                if let Some(Datagram::Peer(peer, payload)) = read {
                    assert!(datagram.ends_with(payload));
                    assert!(payload.len() <= MAX_UDP_PAYLOAD);
                    let known = contexts.context(Some(peer)).or(contexts.context(None));
                    assert!(known.is_some());
                }
            }
            _ => {
                let kind = 0x10 + u64::from(op >> 4);
                let capsule = Capsule::new(kind, input.short_field().to_vec());
                let Ok(decoded) = BindCapsule::decode(&capsule) else {
                    return;
                };
                let Some(decoded) = decoded else {
                    assert!(!(0x11..=0x13).contains(&kind));
                    continue;
                };
                assert_eq!(transferred(decoded), decoded);
                let before = contexts.len();
                let allow = op & 4 == 0;
                let Ok(received) = contexts.receive(&decoded, |_| allow) else {
                    // It is left as it was.
                    assert_eq!(contexts.len(), before);
                    return;
                };
                assert!(received.replies.len() <= 2);
                if let Some(ContextEvent::Opened(context)) = received.event {
                    assert!(allow);
                    // An end without IPv6 takes no such peer.
                    let v4 = context.peer.is_none_or(|peer| peer.is_ipv4());
                    assert!(v4 || contexts.public_addresses().is_empty());
                }
            }
        }
        check(&contexts);
    }
}

fn fields(input: &mut Input<'_>) {
    let mut headers = HeaderMap::new();
    let lines = 1 + input.choose(3);
    for name in [
        HeaderName::PROXY_PUBLIC_ADDRESS,
        HeaderName::CONNECT_UDP_BIND,
    ] {
        for _ in 0..lines {
            if let Ok(value) = HeaderValue::from_bytes(input.short_field()) {
                headers.append(name.clone(), value);
            }
        }
    }
    if is_signaled(&headers) {
        assert_eq!(headers.get_all(HeaderName::CONNECT_UDP_BIND).count(), 1);
    }
    let Some(addresses) = public_addresses(&headers) else {
        return;
    };
    let Some(value) = public_addresses_value(&addresses) else {
        assert!(addresses.is_empty());
        return;
    };
    let mut again = HeaderMap::new();
    again.append(HeaderName::PROXY_PUBLIC_ADDRESS, value);
    assert_eq!(public_addresses(&again), Some(addresses));
}
