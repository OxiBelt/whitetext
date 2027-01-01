use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;

use super::bounds::{Expansion, UsedIds};
use super::packet_tests::draft_packet;
use super::tests::ipv6_template;
use super::*;
use crate::capsule::Capsule;

const NOW: Duration = Duration::ZERO;
const ALL: Capabilities = Capabilities {
    max_templates: 4,
    max_template_segments: 2,
    derived: DerivedFields::IP,
    checksum: true,
    mtu: Some(1500),
};

/// A client and a proxy that take all of [`ALL`].
fn ends(layout: Layout) -> (Contexts, Contexts) {
    (
        Contexts::client(layout, ALL, ALL),
        Contexts::proxy(layout, ALL, ALL),
    )
}

fn template(bytes: &[u8]) -> Definition {
    let segment = StaticSegment::new(0, bytes.to_vec());
    Definition::Template(Template::new(vec![segment]).unwrap())
}

fn derived(field: DerivedField) -> Definition {
    Definition::Derived(field_set(field))
}

fn field_set(field: DerivedField) -> DerivedFields {
    DerivedFields::from([field])
}

const OFFLOAD: ChecksumOffload = ChecksumOffload {
    field_offset: 56,
    start_offset: 40,
};

fn assign(context_id: u64, next_context_id: u64, definition: Definition) -> Capsule {
    let capsule = ContextCapsule::Assign {
        context_id,
        next_context_id,
        definition,
    };
    capsule.to_capsule().unwrap()
}

fn close(kind: ContextKind, context_id: u64) -> Capsule {
    let capsule = ContextCapsule::Close { kind, context_id };
    capsule.to_capsule().unwrap()
}

fn ack(kind: ContextKind, context_id: u64) -> Capsule {
    let capsule = ContextCapsule::Ack { kind, context_id };
    capsule.to_capsule().unwrap()
}

/// Defines a context at both ends.
fn install(from: &mut Contexts, to: &mut Contexts, next: u64, definition: Definition) -> u64 {
    let (id, capsule) = from.assign(next, definition).unwrap();
    assert!(!from.is_acknowledged(id));
    let received = to.receive(&capsule, NOW).unwrap();
    let Some(Received::Assigned {
        context_id,
        acknowledgement,
    }) = received
    else {
        panic!("{received:?}");
    };
    assert_eq!(context_id, id);
    let received = from.receive(&acknowledgement, NOW).unwrap();
    assert_eq!(received, Some(Received::Acknowledged { context_id: id }));
    assert!(from.is_acknowledged(id));
    id
}

fn pass(from: &Contexts, to: &mut Contexts, id: u64, packet: &[u8]) -> usize {
    let datagram = from.compress(id, packet).unwrap();
    let (context_id, len) = crate::capsule::varint::decode(&datagram).unwrap();
    assert_eq!(context_id, id);
    let (terminal, received) = to.decompress(id, &datagram[len..], NOW).unwrap();
    assert_eq!((terminal, &*received), (0, packet));
    datagram.len()
}

#[test]
fn draft_example() {
    // §7.1, whose capsules define the contexts 2, 4 and 6.
    let (mut client, mut proxy) = ends(Layout::Ip);
    let checksum = Definition::Checksum(OFFLOAD);
    assert_eq!(install(&mut client, &mut proxy, 0, checksum), 2);
    let length = derived(DerivedField::Ipv6PayloadLength);
    assert_eq!(install(&mut client, &mut proxy, 2, length), 4);
    let head = Definition::Template(ipv6_template());
    assert_eq!(install(&mut client, &mut proxy, 4, head), 6);
    let packet = draft_packet();
    assert_eq!(pass(&client, &mut proxy, 6, &packet), packet.len() - 50 + 1);
    assert_eq!(pass(&client, &mut proxy, 4, &packet), packet.len() - 2 + 1);
    assert_eq!(pass(&client, &mut proxy, 2, &packet), packet.len() + 1);

    // With the checksum left to the network interfaces of both hosts.
    let mut partial = packet.clone();
    OFFLOAD.begin(Layout::Ip, &mut partial).unwrap();
    let datagram = client.compress_partial(6, &partial).unwrap();
    assert_eq!(datagram, client.compress(6, &packet).unwrap());
    let (terminal, received, offload) = proxy.decompress_partial(6, &datagram[1..], NOW).unwrap();
    assert_eq!((terminal, offload), (0, Some(OFFLOAD)));
    assert_eq!(*received, partial);

    // The proxy has contexts of its own, with odd IDs.
    let length = derived(DerivedField::Ipv6PayloadLength);
    let id = install(&mut proxy, &mut client, 0, length);
    assert_eq!(id, 1);
    pass(&proxy, &mut client, id, &packet);
    assert!(client.compress_partial(4, &packet).is_ok());
    assert!(proxy.compress_partial(1, &packet).is_err(), "no offload");
}

#[test]
fn packets_that_do_not_fit() {
    let (mut client, mut proxy) = ends(Layout::Ip);
    let id = install(
        &mut client,
        &mut proxy,
        0,
        Definition::Template(ipv6_template()),
    );
    assert!(
        client.compress(id, &draft_packet()).is_err(),
        "has a length"
    );
    assert!(client.compress(id + 2, &[]).is_err(), "no such context");
    let id = install(&mut client, &mut proxy, 0, template(b"abc"));
    // The limits of the peer hold for the packet, not for the datagram.
    let mut packet = b"abc".to_vec();
    packet.resize(1500, 0);
    pass(&client, &mut proxy, id, &packet);
    packet.push(0);
    assert!(client.compress(id, &packet).is_err());
    let too_long = Err(Undeliverable::TooLong);
    assert_eq!(proxy.decompress(id, &packet[3..], NOW), too_long);
    assert_eq!(proxy.decompress(0, &packet, NOW), too_long);
    assert!(proxy.decompress(0, &packet[1..], NOW).is_ok());
    // Derived fields count too.
    let length = install(
        &mut client,
        &mut proxy,
        0,
        derived(DerivedField::Ipv4TotalLength),
    );
    let mut image = vec![0; 1499];
    image[0] = 0x45;
    assert_eq!(proxy.decompress(length, &image, NOW), too_long);
    image.pop();
    assert!(proxy.decompress(length, &image, NOW).is_ok());
    let unprocessable = Err(Undeliverable::Unprocessable);
    assert_eq!(proxy.decompress(length, &[0x45; 4], NOW), unprocessable);
}

#[test]
fn what_the_peer_does_not_take() {
    let none = Capabilities::default();
    let mut contexts = Contexts::client(Layout::Ip, ALL, none);
    let length = derived(DerivedField::Ipv4TotalLength);
    for definition in [
        template(b"a"),
        length.clone(),
        Definition::Checksum(OFFLOAD),
    ] {
        let refused = contexts.assign(0, definition);
        assert_eq!(refused, Err(AssignError::Unsupported));
    }
    let (mut client, mut proxy) = ends(Layout::Ip);
    let fcs = derived(DerivedField::EthernetFcs);
    assert_eq!(client.assign(0, fcs.clone()), Err(AssignError::Unsupported));
    let segments = (0..3).map(|i| StaticSegment::new(i * 2, vec![0]));
    let three = Definition::Template(Template::new(segments.collect()).unwrap());
    let far = StaticSegment::new(1500, vec![0]);
    let far = Definition::Template(Template::new(vec![far]).unwrap());
    for definition in [three.clone(), far.clone()] {
        let refused = client.assign(0, definition);
        assert_eq!(refused, Err(AssignError::TemplateTooLarge));
    }
    assert_eq!(client.assign(2, length), Err(AssignError::UnknownContext));
    // A peer that does so all the same is refused.
    for definition in [fcs, three, far] {
        assert!(proxy.receive(&assign(2, 0, definition), NOW).is_err());
    }
    let mut proxy = Contexts::proxy(Layout::Ip, none, ALL);
    let checksum = Definition::Checksum(OFFLOAD);
    for definition in [template(b"a"), checksum] {
        assert!(proxy.receive(&assign(2, 0, definition), NOW).is_err());
    }
}

#[test]
fn chains_have_one_context_of_a_kind() {
    let (mut client, mut proxy) = ends(Layout::Ip);
    let length = || derived(DerivedField::Ipv4TotalLength);
    let tcp = derived(DerivedField::Ipv4TcpChecksum);
    let first = install(&mut client, &mut proxy, 0, template(b"E"));
    let second = install(&mut client, &mut proxy, first, length());
    let third = install(
        &mut client,
        &mut proxy,
        second,
        Definition::Checksum(OFFLOAD),
    );
    let alone = install(&mut client, &mut proxy, 0, Definition::Checksum(OFFLOAD));
    for (next, definition) in [
        (second, template(b"b")),
        (second, length()),
        (third, Definition::Checksum(OFFLOAD)),
        // Derived and offloaded (§4.4.1.1).
        (alone, tcp.clone()),
    ] {
        let refused = client.assign(next, definition.clone());
        assert!(matches!(refused, Err(AssignError::Invalid(_))));
        let capsule = assign(100, next, definition);
        assert!(proxy.clone().receive(&capsule, NOW).is_err());
    }
    let derives = install(&mut client, &mut proxy, 0, tcp);
    assert!(
        client
            .assign(derives, Definition::Checksum(OFFLOAD))
            .is_err()
    );
}

#[test]
fn context_ids_are_used_once() {
    let (_, proxy) = ends(Layout::Opaque);
    let receive = |capsules: &[Capsule]| {
        let mut proxy = proxy.clone();
        let mut results = capsules.iter().map(|c| proxy.receive(c, NOW));
        let last = results.next_back().unwrap();
        last.is_ok() && results.all(|r| r.is_ok())
    };
    let new = |id, next| assign(id, next, template(b"a"));
    use ContextKind::{Derived, Template};
    assert!(receive(&[new(8, 0), new(2, 0)]), "in any order");
    assert!(!receive(&[new(0, 0)]));
    assert!(!receive(&[new(3, 0)]), "an ID of the proxy");
    assert!(!receive(&[new(2, 4)]), "a forward reference");
    assert!(!receive(&[new(2, 2)]), "itself");
    // One after the other, since the last is read first above.
    let mut proxy = proxy.clone();
    proxy.receive(&new(2, 0), NOW).unwrap();
    assert!(proxy.receive(&new(2, 0), NOW).is_err(), "in use");
    assert!(proxy.receive(&close(Derived, 2), NOW).is_err());
    let closed = proxy.receive(&close(Template, 2), NOW).unwrap();
    let context_ids = vec![2];
    assert_eq!(closed, Some(Received::Closed { context_ids }));
    assert!(proxy.receive(&new(2, 0), NOW).is_err(), "closed");
    let length = assign(4, 2, derived(DerivedField::Ipv4TotalLength));
    assert!(
        proxy.receive(&length, NOW).is_err(),
        "leads to a closed one"
    );
    // Closing it again is no error, unlike closing what never was.
    let again = proxy.receive(&close(Template, 2), NOW).unwrap();
    let context_ids = vec![];
    assert_eq!(again, Some(Received::Closed { context_ids }));
    for id in [0, 1, 6] {
        assert!(proxy.receive(&close(Template, id), NOW).is_err(), "{id}");
        assert!(proxy.receive(&ack(Template, id), NOW).is_err(), "{id}");
    }
    assert!(proxy.receive(&ack(Template, 2), NOW).is_err());
    assert_eq!(proxy.receive(&Capsule::new(0, vec![]), NOW), Ok(None));
}

#[test]
fn closing_takes_the_contexts_before_it() {
    let (mut client, mut proxy) = ends(Layout::Ip);
    let packet = draft_packet();
    let length = || derived(DerivedField::Ipv6PayloadLength);
    let root = install(&mut client, &mut proxy, 0, length());
    let child = install(&mut client, &mut proxy, root, template(&packet[..4]));
    let other = install(&mut client, &mut proxy, 0, length());
    let datagram = client.compress(child, &packet).unwrap();
    let capsule = client.close(root).unwrap();
    assert_eq!(capsule, close(ContextKind::Derived, root));
    assert!(!client.is_open(root) && !client.is_open(child));
    assert!(client.is_open(other) && client.close(child).is_none());
    assert!(client.compress(child, &packet).is_err());
    let context_ids = vec![root, child];
    let closed = Received::Closed { context_ids };
    assert_eq!(proxy.receive(&capsule, NOW), Ok(Some(closed)));
    // A datagram that is late still arrives, for a while (§4.1.3).
    let soon = Duration::from_millis(4999);
    let late = proxy.decompress(child, &datagram[1..], soon).unwrap();
    assert_eq!(*late.1, packet);
    let later = Duration::from_secs(5);
    let late = proxy.decompress(child, &datagram[1..], later);
    assert_eq!(late, Err(Undeliverable::UnknownContext));
    // The template counts no more.
    for byte in 0..4 {
        install(&mut client, &mut proxy, 0, template(&[byte]));
    }
    let refused = client.assign(0, template(b"a"));
    assert_eq!(refused, Err(AssignError::LimitReached));
    let fifth = assign(100, 0, template(b"a"));
    assert!(proxy.receive(&fifth, NOW).is_err());
}

#[test]
fn the_peer_may_close_contexts_of_this_end() {
    let (mut client, mut proxy) = ends(Layout::Opaque);
    let id = install(&mut client, &mut proxy, 0, template(b"a"));
    let context_ids = vec![id];
    let closed = client.receive(&close(ContextKind::Template, id), NOW);
    assert_eq!(closed, Ok(Some(Received::Closed { context_ids })));
    assert!(!client.is_open(id) && client.close(id).is_none());
    // Neither end can close the tunnel's own context, or what leads there.
    let id = install(&mut client, &mut proxy, 0, template(b"a"));
    let theirs = install(&mut proxy, &mut client, 0, template(b"a"));
    let all = close(ContextKind::Template, 0);
    assert!(client.receive(&all, NOW).is_err() && proxy.receive(&all, NOW).is_err());
    assert!(client.is_open(id) && proxy.is_open(theirs));
    // One closed before the acknowledgement came.
    let (id, _) = client.assign(0, template(b"a")).unwrap();
    client.close(id).unwrap();
    assert_eq!(client.unacknowledged(), 1);
    let derived = ack(ContextKind::Derived, id);
    assert!(client.receive(&derived, NOW).is_err());
    client
        .receive(&ack(ContextKind::Template, id), NOW)
        .unwrap();
    assert_eq!(client.unacknowledged(), 0);
    assert!(!client.is_acknowledged(id));
}

#[test]
fn acknowledgements_count_for_the_whole_chain() {
    let (mut client, _) = ends(Layout::Ip);
    let length = derived(DerivedField::Ipv6PayloadLength);
    let (root, _) = client.assign(0, length).unwrap();
    let (child, _) = client.assign(root, template(b"a")).unwrap();
    client
        .receive(&ack(ContextKind::Template, child), NOW)
        .unwrap();
    assert!(!client.is_acknowledged(child));
    client
        .receive(&ack(ContextKind::Derived, root), NOW)
        .unwrap();
    assert!(client.is_acknowledged(child) && client.is_acknowledged(root));
}

#[test]
fn chains_that_end_at_other_extensions() {
    let (mut client, mut proxy) = ends(Layout::Opaque);
    let id = client.allocate_external().unwrap();
    assert_eq!(id, 2);
    proxy.open_external(id).unwrap();
    assert!(proxy.open_external(id).is_err(), "used");
    assert!(proxy.open_external(1).is_err(), "an ID of the proxy");
    let (own, capsule) = client.assign(id, template(b"ab")).unwrap();
    proxy.receive(&capsule, NOW).unwrap();
    let datagram = client.compress(own, b"abc").unwrap();
    let (terminal, packet) = proxy.decompress(own, &datagram[1..], NOW).unwrap();
    assert_eq!((terminal, &*packet), (id, &b"abc"[..]));
    let (terminal, packet) = proxy.decompress(id, b"x", NOW).unwrap();
    assert_eq!((terminal, &*packet), (id, &b"x"[..]));
    // Neither end may use or close it with the capsules of this one.
    assert!(
        proxy
            .receive(&close(ContextKind::Template, id), NOW)
            .is_err()
    );
    assert!(proxy.receive(&assign(id, 0, template(b"a")), NOW).is_err());
    assert!(
        client
            .receive(&ack(ContextKind::Template, id), NOW)
            .is_err()
    );

    assert_eq!(client.close_external(id, NOW), [own]);
    assert!(client.close_external(id, NOW).is_empty());
    assert!(!client.is_open(own));
    let refused = client.assign(id, template(b"a"));
    assert_eq!(refused, Err(AssignError::UnknownContext));
    // The proxy closes it while a capsule that leads there is on its way:
    // that is no error, but the context is closed from the start.
    assert!(proxy.close_external(id, NOW).is_empty());
    let late = assign(6, id, template(b"a"));
    assert!(proxy.receive(&late, NOW).is_ok());
    assert!(proxy.decompress(6, b"b", NOW).is_ok());
    // So is one that leads there through a context that closed with it.
    let late = assign(8, 6, derived(DerivedField::Ipv4TotalLength));
    assert!(proxy.receive(&late, NOW).is_ok());
    assert!(proxy.receive(&assign(10, 4, template(b"a")), NOW).is_err());
    let later = Duration::from_secs(5);
    for id in [2, 4, 6, 8] {
        let gone = proxy.decompress(id, b"b", later);
        assert_eq!(gone, Err(Undeliverable::UnknownContext), "{id}");
    }
}

#[test]
fn contexts_without_templates_have_a_bound() {
    let mut proxy = Contexts::proxy(Layout::Ip, ALL, ALL);
    let mut client = Contexts::client(Layout::Ip, ALL, ALL);
    let length = || derived(DerivedField::Ipv4TotalLength);
    for _ in 0..64 + 2 * 4 {
        install(&mut client, &mut proxy, 0, length());
    }
    assert_eq!(client.assign(0, length()), Err(AssignError::LimitReached));
    assert!(proxy.receive(&assign(1000, 0, length()), NOW).is_err());
}

#[test]
fn closed_contexts_have_a_bound() {
    let (mut client, mut proxy) = ends(Layout::Opaque);
    let mut ids = Vec::new();
    for i in 0..100 {
        let id = install(&mut client, &mut proxy, 0, template(b"a"));
        let now = Duration::from_millis(i);
        proxy.receive(&client.close(id).unwrap(), now).unwrap();
        ids.push(id);
    }
    let now = Duration::from_millis(100);
    let known = ids
        .iter()
        .filter(|id| proxy.decompress(**id, b"", now).is_ok());
    assert_eq!(known.count(), 64);
    assert!(proxy.decompress(ids[99], b"", now).is_ok(), "the last one");
}

#[test]
fn closing_many_contexts_keeps_the_last() {
    let takes = Capabilities {
        max_templates: 1000,
        ..ALL
    };
    let mut client = Contexts::client(Layout::Ip, ALL, takes);
    let mut proxy = Contexts::proxy(Layout::Ip, takes, ALL);
    let length = derived(DerivedField::Ipv4TotalLength);
    let root = install(&mut client, &mut proxy, 0, length);
    let ids = (0..1000).map(|_| install(&mut client, &mut proxy, root, template(b"a")));
    let ids: Vec<_> = ids.collect();
    proxy.receive(&client.close(root).unwrap(), NOW).unwrap();
    let known = |id: &&u64| {
        let result = proxy.clone().decompress(**id, b"", NOW);
        result != Err(Undeliverable::UnknownContext)
    };
    assert_eq!(ids.iter().filter(known).count(), 64);
    assert!(ids[1000 - 64..].iter().all(|id| known(&id)));
}

#[test]
fn templates_have_a_bound_together() {
    let takes = Capabilities {
        max_templates: 64,
        ..Capabilities::default()
    };
    let mut client = Contexts::client(Layout::Opaque, takes, takes);
    let mut proxy = Contexts::proxy(Layout::Opaque, takes, takes);
    let large = || template(&[0; 60_000]);
    let ids: Vec<_> = (0..4)
        .map(|_| install(&mut client, &mut proxy, 0, large()))
        .collect();
    assert_eq!(client.assign(0, large()), Err(AssignError::LimitReached));
    assert!(proxy.clone().receive(&assign(10, 0, large()), NOW).is_err());
    // Closed ones make room.
    for (closed, id) in ids.iter().enumerate() {
        proxy.receive(&client.close(*id).unwrap(), NOW).unwrap();
        install(&mut client, &mut proxy, 0, large());
        let old = proxy.decompress(*id, b"", NOW);
        assert_eq!(old, Err(Undeliverable::UnknownContext), "{closed}");
    }
    // Segments count too.
    let segments = (0..9000).map(|i| StaticSegment::new(2 * i, vec![0]));
    let segments = Template::new(segments.collect()).unwrap();
    let segments = Definition::Template(segments);
    assert!(proxy.receive(&assign(18, 0, segments), NOW).is_err());
}

#[test]
fn templates_do_not_amplify_floods() {
    let takes = Capabilities {
        max_templates: 1,
        ..Capabilities::default()
    };
    let mut proxy = Contexts::proxy(Layout::Opaque, takes, takes);
    let large = assign(2, 0, template(&[0; 60_000]));
    proxy.receive(&large, NOW).unwrap();
    let mut passed = |now| {
        let datagrams = 0..1000;
        let passed = datagrams.filter(|_| proxy.decompress(2, b"", now).is_ok());
        passed.count()
    };
    assert_eq!(passed(NOW), 17);
    assert_eq!(passed(NOW), 0);
    assert_eq!(passed(Duration::from_millis(500)), 9);
    assert_eq!(passed(Duration::from_secs(9)), 17);
    // Headers do not count, nor what is no more than the payload.
    const FREE: usize = Expansion::FREE;
    let mut limit = Expansion::new();
    assert!((0..100_000).all(|_| limit.allow(0, FREE, NOW)));
    assert!((0..100_000).all(|_| limit.allow(100, 100 + FREE, NOW)));
    let rate = usize::try_from(Expansion::RATE).unwrap();
    assert!(limit.allow(0, rate + FREE, NOW));
    assert!(!limit.allow(0, FREE + 1, NOW));
}

#[test]
fn used_ids_are_ranges() {
    let mut used = UsedIds::default();
    for id in [10, 14, 12, 2, 4, 0, 8, 6] {
        assert!(!used.contains(id));
        assert!(used.insert(id), "{id}");
        assert!(used.contains(id) && !used.insert(id), "{id}");
    }
    assert!((0..=14).step_by(2).all(|id| used.contains(id)));
    assert!(!used.contains(16));
    // Of many gaps, the lowest close.
    for i in 0..5000 {
        assert!(used.insert(100 + i * 4), "{i}");
    }
    assert!(!used.insert(16) && !used.insert(102));
    assert!(!used.contains(100 + 3977 * 4 + 2));
    assert!(used.insert(100 + 4998 * 4 + 2));
}
