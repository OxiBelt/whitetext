use alloc::vec;
use alloc::vec::Vec;

use super::contexts::{BindError, ContextEvent, Contexts, Datagram, Role};
use super::tests::addr;
use super::*;

fn pair(scope: &BindScope) -> (Contexts, Contexts) {
    (
        Contexts::new(Role::Client, scope, 8),
        Contexts::new(Role::Proxy, scope, 8),
    )
}

/// Hands `capsule` to `to`, and the answers back and forth until none is
/// left; the first event.
fn deliver(capsule: BindCapsule, from: &mut Contexts, to: &mut Contexts) -> Option<ContextEvent> {
    let received = to.receive(&capsule, |_| true).unwrap();
    for reply in received.replies {
        deliver(reply, to, from);
    }
    received.event
}

fn open(from: &mut Contexts, to: &mut Contexts, peer: Option<SocketAddr>) -> Context {
    let (context, capsule) = from.open(peer).unwrap();
    assert_eq!(
        deliver(capsule, from, to),
        Some(ContextEvent::Opened(context))
    );
    context
}

fn encoded(from: &Contexts, peer: SocketAddr) -> Result<Vec<u8>, BindError> {
    let mut out = Vec::new();
    from.encode(peer, b"x", &mut out).map(|()| out)
}

#[test]
fn the_example_of_the_draft() {
    let (mut client, mut proxy) = pair(&BindScope::Any);
    let (a, b) = (addr("192.0.2.42:50000"), addr("203.0.113.11:60000"));
    // Without a context, the proxy drops everything.
    assert_eq!(encoded(&proxy, a), Err(BindError::NoContext));
    assert_eq!(proxy.check(a, b"x"), Err(BindError::NoContext));

    let all = open(&mut client, &mut proxy, None);
    assert_eq!(all, Context { id: 2, peer: None });
    for peer in [a, b] {
        for (from, to) in [(&proxy, &client), (&client, &proxy)] {
            let datagram = encoded(from, peer).unwrap();
            assert_eq!(datagram[..2], [2, 4]);
            let read = to.decode(&datagram).unwrap();
            assert_eq!(read, Some(Datagram::Peer(peer, b"x")));
        }
    }

    let one = open(&mut client, &mut proxy, Some(b));
    assert_eq!(one.id, 4);
    for (from, to) in [(&proxy, &client), (&client, &proxy)] {
        assert_eq!(encoded(from, b).unwrap(), [4, b'x']);
        let read = to.decode(&[4, b'x']).unwrap();
        assert_eq!(read, Some(Datagram::Peer(b, b"x")));
    }

    let close = client.close(all.id).unwrap();
    assert_eq!(close, BindCapsule::Close(2));
    let closed = deliver(close, &mut client, &mut proxy);
    assert_eq!(closed, Some(ContextEvent::Closed(all)));
    assert_eq!(encoded(&proxy, a), Err(BindError::NoContext));
    assert_eq!(encoded(&proxy, b).unwrap(), [4, b'x']);
    assert_eq!(client.close(all.id), None);
    // Datagrams of the closed context that were on their way are dropped.
    let late = [2, 4, 192, 0, 2, 42, 0xc3, 0x50];
    assert_eq!(client.decode(&late), Ok(None));
    assert_eq!(proxy.iter().collect::<Vec<_>>(), [one]);
    // The uncompressed context may open again, under another ID.
    assert_eq!(open(&mut client, &mut proxy, None).id, 6);
}

#[test]
fn a_proxy_opens_contexts_only_along_the_uncompressed_one() {
    let (mut client, mut proxy) = pair(&BindScope::Any);
    let peer = addr("[2001:db8::1]:443");
    assert_eq!(proxy.open(None), Err(BindError::ClientOnly));
    assert_eq!(proxy.open(Some(peer)), Err(BindError::ClientOnly));
    let all = open(&mut client, &mut proxy, None);
    let context = open(&mut proxy, &mut client, Some(peer));
    assert_eq!(context.id, 1);
    assert_eq!(encoded(&client, peer).unwrap(), [1, b'x']);

    // A context that the proxy opens before it learns that the client
    // closed the uncompressed one is refused.
    let close = client.close(all.id).unwrap();
    let (late, capsule) = proxy.open(Some(addr("192.0.2.1:1"))).unwrap();
    let event = deliver(capsule, &mut proxy, &mut client);
    assert_eq!(event, Some(ContextEvent::Refused(late)));
    deliver(close, &mut client, &mut proxy);
    assert_eq!(
        proxy.open(Some(late.peer.unwrap())).unwrap_err(),
        BindError::ClientOnly
    );
    // The earlier one stays.
    assert_eq!(proxy.iter().collect::<Vec<_>>(), [context]);
    assert_eq!(client.iter().collect::<Vec<_>>(), [context]);
}

#[test]
fn of_two_contexts_for_a_peer_the_client_s_stays() {
    let (mut client, mut proxy) = pair(&BindScope::Any);
    open(&mut client, &mut proxy, None);
    let peer = addr("192.0.2.1:1");
    let (ours, from_client) = client.open(Some(peer)).unwrap();
    let (theirs, from_proxy) = proxy.open(Some(peer)).unwrap();

    let at_proxy = proxy.receive(&from_client, |_| true).unwrap();
    assert_eq!(at_proxy.event, Some(ContextEvent::Opened(ours)));
    assert_eq!(
        at_proxy.replies,
        [BindCapsule::Close(theirs.id), BindCapsule::Ack(ours.id)]
    );
    let at_client = client.receive(&from_proxy, |_| true).unwrap();
    assert_eq!(at_client.event, Some(ContextEvent::Refused(theirs)));
    assert_eq!(at_client.replies, [BindCapsule::Close(theirs.id)]);
    for reply in at_proxy.replies {
        deliver(reply, &mut proxy, &mut client);
    }
    for reply in at_client.replies {
        assert_eq!(deliver(reply, &mut client, &mut proxy), None);
    }
    for end in [&client, &proxy] {
        assert_eq!(end.context(Some(peer)), Some(ours));
        assert_eq!(end.len(), 2);
    }
}

#[test]
fn registrations_are_refused() {
    let peer = addr("192.0.2.1:1");
    let mut proxy = Contexts::new(Role::Proxy, &BindScope::Any, 1);
    let assign = |id, peer| BindCapsule::Assign(Context { id, peer });
    let refused = proxy.receive(&assign(2, Some(peer)), |p| p != Some(peer));
    let refused = refused.unwrap();
    assert_eq!(refused.replies, [BindCapsule::Close(2)]);
    assert!(proxy.is_empty());
    // The limit counts before the application is asked.
    proxy.receive(&assign(4, None), |_| true).unwrap();
    let over = proxy.receive(&assign(6, Some(peer)), |_| panic!()).unwrap();
    assert_eq!(over.replies, [BindCapsule::Close(6)]);
    assert_eq!(proxy.open(Some(peer)), Err(BindError::TooManyContexts));

    let mut client = Contexts::new(Role::Client, &BindScope::Any, 1);
    let (context, _) = client.open(Some(peer)).unwrap();
    assert_eq!(client.open(Some(peer)), Err(BindError::AlreadyOpen));
    assert_eq!(client.open(None), Err(BindError::TooManyContexts));
    let closed = client.receive(&BindCapsule::Close(context.id), |_| true);
    assert_eq!(closed.unwrap().event, Some(ContextEvent::Closed(context)));
    assert_eq!(client.open(Some(peer)).unwrap().0.id, 4);
}

#[test]
fn violations_abort_the_stream() {
    let peer = Some(addr("192.0.2.1:1"));
    let other = Some(addr("192.0.2.2:1"));
    let assign = |id, peer| BindCapsule::Assign(Context { id, peer });
    for (role, capsules) in [
        // Used again, open or closed.
        (Role::Proxy, vec![assign(2, peer), assign(2, other)]),
        (
            Role::Proxy,
            vec![assign(2, peer), BindCapsule::Close(2), assign(2, peer)],
        ),
        // Two contexts for one peer, two uncompressed ones.
        (Role::Proxy, vec![assign(2, peer), assign(4, peer)]),
        (Role::Proxy, vec![assign(2, None), assign(4, None)]),
        // Not the sender's to allocate.
        (Role::Proxy, vec![assign(1, peer)]),
        (Role::Client, vec![assign(2, peer)]),
        (Role::Proxy, vec![assign(0, peer)]),
        (Role::Client, vec![assign(1, None)]),
        // Never registered.
        (Role::Client, vec![BindCapsule::Ack(2)]),
        (Role::Client, vec![BindCapsule::Ack(1)]),
        (Role::Proxy, vec![BindCapsule::Ack(0)]),
        (Role::Proxy, vec![BindCapsule::Close(0)]),
    ] {
        let mut end = Contexts::new(role, &BindScope::Any, 8);
        let (last, first) = capsules.split_last().unwrap();
        for capsule in first {
            end.receive(capsule, |_| true).unwrap();
        }
        assert!(end.receive(last, |_| true).is_err(), "{capsules:?}");
    }
}

#[test]
fn late_answers_are_no_violations() {
    let mut client = Contexts::new(Role::Client, &BindScope::Any, 8);
    let (context, _) = client.open(None).unwrap();
    client.close(context.id).unwrap();
    for capsule in [
        BindCapsule::Ack(context.id),
        BindCapsule::Close(context.id),
        BindCapsule::Close(77),
    ] {
        let received = client.receive(&capsule, |_| true).unwrap();
        assert_eq!((received.event, received.replies.len()), (None, 0));
    }
}

#[test]
fn context_id_0() {
    let (client, _) = pair(&BindScope::Any);
    assert!(client.decode(&[0, 1]).is_err());
    let mut out = Vec::new();
    let refused = client.encode_to_target(b"x", &mut out);
    assert_eq!(refused, Err(BindError::NoContext));

    let scope = BindScope::Target("target.example:443".parse().unwrap());
    let (mut client, mut proxy) = pair(&scope);
    let target = addr("192.0.2.9:443");
    assert!(proxy.check(target, b"x").is_err());
    proxy.resolve_target(target);
    // Even while only the target may send.
    assert_eq!(encoded(&proxy, target).unwrap(), [0, b'x']);
    assert_eq!(client.decode(&[0, b'x']), Ok(Some(Datagram::Target(b"x"))));
    client.encode_to_target(b"x", &mut out).unwrap();
    assert_eq!(out, [0, b'x']);
    open(&mut client, &mut proxy, None);
    assert_eq!(encoded(&proxy, target).unwrap(), [0, b'x']);
    let own = open(&mut client, &mut proxy, Some(target));
    assert_eq!(encoded(&proxy, target).unwrap()[0], 4);
    assert_eq!(own.id, 4);

    let mut long = vec![0; 1 + crate::connect_udp::MAX_UDP_PAYLOAD];
    assert!(client.decode(&long).unwrap().is_some());
    long.push(0);
    assert!(client.decode(&long).is_err());
}

#[test]
fn unaccepted_contexts_are_the_last_choice() {
    let (mut client, mut proxy) = pair(&BindScope::Any);
    let peer = addr("192.0.2.1:1");
    client.open(Some(peer)).unwrap();
    assert_eq!(encoded(&client, peer).unwrap(), [2, b'x']);
    let (all, assign) = client.open(None).unwrap();
    deliver(assign, &mut client, &mut proxy);
    assert_eq!(u64::from(encoded(&client, peer).unwrap()[0]), all.id);
    let ack = client.receive(&BindCapsule::Ack(2), |_| true).unwrap();
    let context = Context {
        id: 2,
        peer: Some(peer),
    };
    assert_eq!(ack.event, Some(ContextEvent::Accepted(context)));
    assert_eq!(encoded(&client, peer).unwrap(), [2, b'x']);
}

#[test]
fn odd_datagrams_are_dropped() {
    let (mut client, mut proxy) = pair(&BindScope::Any);
    let peer = addr("192.0.2.1:1");
    open(&mut client, &mut proxy, None);
    open(&mut client, &mut proxy, Some(peer));
    let mut long = vec![4];
    long.resize(2 + crate::connect_udp::MAX_UDP_PAYLOAD, 0);
    for datagram in [&[][..], &[0x40], &[2], &[2, 4, 1], &[2, 0], &[8, 1], &long] {
        assert_eq!(proxy.decode(datagram), Ok(None), "{:?}", datagram.first());
    }
    let mut out = Vec::new();
    let refused = client.encode(peer, &long[1..], &mut out);
    assert_eq!((refused, out.len()), (Err(BindError::TooLong), 0));
}

#[test]
fn context_ids_in_any_order() {
    let mut proxy = Contexts::new(Role::Proxy, &BindScope::Any, 0);
    let assign = |id| BindCapsule::Assign(Context { id, peer: None });
    let ids = [10, 2, 6, 4, 8, (1 << 62) - 2, 12];
    for id in ids {
        proxy.receive(&assign(id), |_| true).unwrap();
    }
    for id in ids {
        assert!(proxy.receive(&assign(id), |_| true).is_err(), "{id}");
    }
    proxy.receive(&assign(14), |_| true).unwrap();
    // Scattered IDs do not take ever more memory: the lowest are forgotten.
    for id in 0..2000 {
        proxy.receive(&assign(100 + id * 4), |_| true).unwrap();
    }
    assert!(proxy.receive(&assign(100 + 1999 * 4), |_| true).is_err());
    assert!(proxy.receive(&assign(2), |_| true).is_ok());
}

#[test]
fn peers_need_an_address_of_the_proxy() {
    let (mut client, mut proxy) = pair(&BindScope::Any);
    let public = vec![addr("192.0.2.45:54321")];
    let (v4, v6) = (addr("192.0.2.1:1"), addr("[2001:db8::1]:1"));
    let early = client.open(Some(v6)).unwrap();
    client.set_public_addresses(public.clone());
    proxy.set_public_addresses(public.clone());
    assert_eq!(client.public_addresses(), public);
    open(&mut client, &mut proxy, None);
    assert_eq!(client.open(Some(v6)), Err(BindError::AddressFamily));
    assert_eq!(encoded(&client, v6), Err(BindError::AddressFamily));
    assert_eq!(client.check(v4, b"x"), Ok(()));
    let refused = proxy.receive(&early.1, |_| true).unwrap();
    assert_eq!(refused.event, Some(ContextEvent::Refused(early.0)));
}
