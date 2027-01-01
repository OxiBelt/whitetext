use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::capsule::{Capsule, DATAGRAM};
use crate::connect_udp::{DatagramError, MAX_UDP_PAYLOAD};

const TYPES: CapsuleTypes = CapsuleTypes::EXPERIMENTAL;

fn dscp(value: u8) -> Dscp {
    Dscp::new(value).unwrap()
}

fn assignment(code_point: u8, context_ids: [u64; 4]) -> ContextAssignment {
    ContextAssignment::new(dscp(code_point), context_ids).unwrap()
}

fn fields(lines: &[&str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for line in lines {
        let value = HeaderValue::from_bytes(line.as_bytes()).unwrap();
        headers.append(HeaderName::ECN_DSCP_CONTEXT_ID, value);
    }
    headers
}

fn assign(assignments: &[ContextAssignment]) -> Capsule {
    let capsule = EcnDscpCapsule::Assign(assignments.to_vec());
    capsule.to_capsule(&TYPES).unwrap()
}

fn close(id: u64) -> Capsule {
    EcnDscpCapsule::Close(id).to_capsule(&TYPES).unwrap()
}

fn decode(capsule: &Capsule) -> EcnDscpCapsule {
    EcnDscpCapsule::decode(capsule, &TYPES).unwrap().unwrap()
}

/// A client and a proxy that both support the extension.
fn pair(client: &[Dscp], proxy: &[Dscp]) -> (Contexts, Contexts) {
    let mut client = Contexts::client(client);
    let mut request = HeaderMap::new();
    request.append(HeaderName::ECN_DSCP_CONTEXT_ID, client.field_value());
    let proxy = Contexts::proxy(&request, proxy).unwrap();
    let mut response = HeaderMap::new();
    response.append(HeaderName::ECN_DSCP_CONTEXT_ID, proxy.field_value());
    client.accept(&response).unwrap();
    (client, proxy)
}

/// Sends `marking` from one end to the other: what arrives, or `None` if
/// the payload was dropped. Answers go back.
fn send(from: &mut Contexts, to: &mut Contexts, marking: Marking) -> Option<Marking> {
    let outgoing = from.outgoing(marking);
    if let Some(capsule) = &outgoing.assign {
        for answer in to.receive(capsule).unwrap() {
            assert_eq!(from.receive(&answer).unwrap(), []);
        }
    }
    let id = outgoing.context_id?;
    Some(to.incoming(id).unwrap())
}

#[test]
fn markings_are_the_tos_byte() {
    for tos in 0..=255 {
        let marking = Marking::from_tos(tos);
        assert_eq!(marking.tos(), tos);
        assert_eq!(marking.dscp.value(), tos >> 2);
        assert_eq!(marking.ecn.bits(), tos & 3);
    }
    assert_eq!(Marking::from_tos(0), Marking::default());
    assert_eq!(Marking::new(Dscp::EF, Ecn::Ect0).tos(), 0xba);
    // RFC 3168 §5.
    assert_eq!(Ecn::ALL.map(Ecn::bits), [0b00, 0b01, 0b10, 0b11]);
    assert_eq!(Dscp::new(63).map(Dscp::value), Some(63));
    assert_eq!(Dscp::new(64), None);
}

#[test]
fn assignments_are_checked() {
    let default = Dscp::DEFAULT;
    for (code_point, ids) in [
        (default, [0, 2, 4, 6]),
        (default, [8, 2, 4, 6]),
        (Dscp::EF, [8, 10, 12, 14]),
        (Dscp::EF, [1, 3, 5, varint::MAX]),
    ] {
        let assignment = ContextAssignment::new(code_point, ids).unwrap();
        assert_eq!(assignment.context_ids(), ids);
        assert_eq!(Ecn::ALL.map(|ecn| assignment.context_id(ecn)), ids);
    }
    for (code_point, ids) in [
        (Dscp::EF, [0, 2, 4, 6]),
        (default, [2, 0, 4, 6]),
        (default, [2, 4, 6, 0]),
        (default, [0, 2, 4, 2]),
        (default, [0, 2, 4, varint::MAX + 1]),
    ] {
        assert!(ContextAssignment::new(code_point, ids).is_err(), "{ids:?}");
    }
}

#[test]
fn the_field_of_the_draft() {
    // Figure 2, with the separators of RFC 9651.
    let expected = vec![assignment(46, [8, 10, 12, 14]), assignment(0, [0, 2, 4, 6])];
    let text = "(46 8 10 12 14), (0 0 2 4 6)";
    let parsed = parse_field(&fields(&[text])).unwrap();
    assert_eq!(parsed.as_ref(), Some(&expected));
    assert_eq!(field_value(&expected).unwrap(), text);
    // Several lines are one List, and parameters are ignored.
    let lines = ["(46 8 10;a 12 14);b=2", "(0 0 2 4 6)"];
    assert_eq!(parse_field(&fields(&lines)).unwrap(), Some(expected));
    // Support without assignments.
    assert_eq!(parse_field(&fields(&[""])).unwrap(), Some(vec![]));
    assert_eq!(field_value(&[]).unwrap(), "");
    assert_eq!(parse_field(&HeaderMap::new()).unwrap(), None);
}

#[test]
fn invalid_fields() {
    for value in [
        // As the draft writes it, which is not a List of RFC 9651.
        "(46,8,10,12,14), (0,0,2,4,6)",
        "0 0 2 4 6",
        "1",
        "()",
        "(0 0 2 4)",
        "(0 0 2 4 6 8)",
        "(0 0 2 4 6.0)",
        "(0 0 2 4 \"6\")",
        "(0 0 2 4 -6)",
        "(-1 0 2 4 6)",
        "(64 8 10 12 14)",
        "(256 8 10 12 14)",
        "(46 0 2 4 6)",
        "(0 0 2 2 6)",
        "(0 0 2 4 6), (46 6 8 10 12)",
        "(0 0 2 4 6), (0 0 8 10 12)",
        "(0 0 2 4 1000000000000000)",
    ] {
        assert!(parse_field(&fields(&[value])).is_err(), "{value}");
        // A proxy ignores the field.
        assert!(Contexts::proxy(&fields(&[value]), &[]).is_none());
        // A client must not go on.
        assert!(Contexts::client(&[]).accept(&fields(&[value])).is_err());
    }
    let too_large = assignment(0, [0, 2, 4, MAX_INTEGER as u64 + 1]);
    assert!(field_value(&[too_large]).is_err());
    let mut many: Vec<_> = (0..65u64)
        .map(|n| assignment(46, [8 * n + 2, 8 * n + 4, 8 * n + 6, 8 * n + 8]))
        .collect();
    assert_eq!(field_value(&many), Err(InvalidEcnDscp::TOO_MANY));
    many.pop();
    let value = field_value(&many).unwrap();
    let headers = fields(&[value.to_str().unwrap()]);
    assert_eq!(parse_field(&headers).unwrap(), Some(many));
}

#[test]
fn capsules() {
    let assignments = vec![
        assignment(46, [8, 10, 12, 0x4000]),
        assignment(0, [0, 2, 4, 6]),
    ];
    let value = vec![0xb8, 8, 10, 12, 0x80, 0, 0x40, 0, 0, 0, 2, 4, 6];
    for (capsule, capsule_type) in [
        (EcnDscpCapsule::Assign(assignments.clone()), TYPES.assign()),
        (EcnDscpCapsule::Ack(assignments), TYPES.ack()),
    ] {
        let encoded = capsule.to_capsule(&TYPES).unwrap();
        assert_eq!(encoded, Capsule::new(capsule_type, value.clone()));
        assert_eq!(decode(&encoded), capsule);
        // The reserved bits do not matter.
        let mut reserved = encoded.clone();
        reserved.value[0] |= 3;
        assert_eq!(decode(&reserved), capsule);
        // Cut short, but for the end of the first assignment and nothing.
        for len in (1..value.len()).filter(|&len| len != 8) {
            let cut = Capsule::new(capsule_type, value[..len].to_vec());
            assert!(EcnDscpCapsule::decode(&cut, &TYPES).is_err(), "{len}");
        }
    }
    assert_eq!(close(10), Capsule::new(TYPES.close(), vec![10]));
    assert_eq!(decode(&close(10)), EcnDscpCapsule::Close(10));
    for (capsule_type, value) in [
        (TYPES.close(), &[][..]),
        (TYPES.close(), &[0]),
        (TYPES.close(), &[2, 4]),
        (TYPES.close(), &[0x40]),
        // A Context ID twice, in one assignment and in two.
        (TYPES.assign(), &[0, 0, 2, 4, 4]),
        (TYPES.assign(), &[0, 0, 2, 4, 6, 4, 6, 8, 10, 12]),
        // Context ID 0 with a DSCP.
        (TYPES.ack(), &[4, 0, 2, 4, 6]),
    ] {
        let capsule = Capsule::new(capsule_type, value.to_vec());
        assert!(EcnDscpCapsule::decode(&capsule, &TYPES).is_err());
    }
    assert!(EcnDscpCapsule::Close(0).to_capsule(&TYPES).is_err());
    let too_large = EcnDscpCapsule::Close(varint::MAX + 1);
    assert!(too_large.to_capsule(&TYPES).is_err());
    let datagram = Capsule::datagram(vec![2]);
    assert_eq!(EcnDscpCapsule::decode(&datagram, &TYPES), Ok(None));
}

#[test]
fn capsule_types() {
    let types = CapsuleTypes::new(0x10, 0x11, 0x12).unwrap();
    assert!([0x10, 0x11, 0x12].iter().all(|&t| types.contains(t)));
    assert!(!types.contains(DATAGRAM));
    for (a, b, c) in [(1, 1, 2), (1, 2, 1), (2, 1, 1), (0, 1, 2), (1, 2, 1 << 62)] {
        assert_eq!(CapsuleTypes::new(a, b, c), None);
    }
    let default = CapsuleTypes::default();
    let same = CapsuleTypes::new(default.assign(), default.ack(), default.close());
    assert_eq!(same, Some(default));
    // Capsules of other types are not for the contexts.
    let mut client = Contexts::client(&[]).with_capsule_types(types);
    client.accept(&fields(&[""])).unwrap();
    let unknown = assign(&[assignment(0, [0, 1, 3, 5])]);
    assert_eq!(client.receive(&unknown), Ok(vec![]));
    assert_eq!(client.incoming(1), None);
}

#[test]
fn every_marking_passes_both_ways() {
    let (mut client, mut proxy) = pair(&[], &[Dscp::EF]);
    assert_eq!(client.field_value(), "(0 0 2 4 6)");
    assert_eq!(proxy.field_value(), "(0 0 1 3 5), (46 7 9 11 13)");
    for tos in 0..=255 {
        let marking = Marking::from_tos(tos);
        assert_eq!(send(&mut client, &mut proxy, marking), Some(marking));
        assert_eq!(send(&mut proxy, &mut client, marking), Some(marking));
    }
}

#[test]
fn datagrams() {
    let (mut client, proxy) = pair(&[], &[]);
    let ect1 = Marking::new(Dscp::DEFAULT, Ecn::Ect1);
    let outgoing = client.outgoing(ect1);
    let mut datagram = Vec::new();
    assert_eq!(
        outgoing.encode_datagram(b"payload", &mut datagram),
        Ok(true)
    );
    assert_eq!(datagram, b"\x02payload");
    let decoded = proxy.decode_datagram(&datagram);
    assert_eq!(decoded, Ok(Some((&b"payload"[..], ect1))));
    let plain = Marking::default();
    assert_eq!(proxy.decode_datagram(&[0]), Ok(Some((&[][..], plain))));
    // Without a Context ID or with an unknown one.
    for dropped in [&[][..], &[0x40], &[8, 1]] {
        assert_eq!(proxy.decode_datagram(dropped), Ok(None));
    }
    let mut longest = vec![4; 1 + MAX_UDP_PAYLOAD];
    assert!(proxy.decode_datagram(&longest).unwrap().is_some());
    longest.push(4);
    let too_long = Err(DatagramError::TooLong);
    assert_eq!(proxy.decode_datagram(&longest), too_long);
    longest[0] = 8;
    assert_eq!(proxy.decode_datagram(&longest), Ok(None));
    datagram.clear();
    let encoded = outgoing.encode_datagram(&longest[1..], &mut datagram);
    assert_eq!(encoded, Err(DatagramError::TooLong));
    let dropped = Outgoing {
        assign: None,
        context_id: None,
    };
    assert_eq!(
        dropped.encode_datagram(b"payload", &mut datagram),
        Ok(false)
    );
    assert!(datagram.is_empty());
}

#[test]
fn ends_send_with_what_the_peer_assigned() {
    // The proxy assigned Context IDs to EF, usable in either direction.
    let (mut client, mut proxy) = pair(&[], &[Dscp::EF]);
    let ef = Marking::new(Dscp::EF, Ecn::Ect1);
    let expected = Outgoing {
        assign: None,
        context_id: Some(9),
    };
    assert_eq!(client.outgoing(ef), expected);
    // So are those of a capsule of the client.
    let cs1 = Marking::new(dscp(8), Ecn::Ce);
    let outgoing = client.outgoing(cs1);
    assert_eq!(outgoing.context_id, Some(14));
    let answers = proxy.receive(&outgoing.assign.unwrap()).unwrap();
    let new = assignment(8, [8, 10, 12, 14]);
    assert_eq!(answers.len(), 1);
    assert_eq!(decode(&answers[0]), EcnDscpCapsule::Ack(vec![new]));
    assert_eq!(proxy.outgoing(cs1).context_id, Some(14));
    // Those of the request are for the other direction.
    let (_, mut proxy) = pair(&[Dscp::EF], &[]);
    let outgoing = proxy.outgoing(ef);
    assert_eq!(outgoing.context_id, Some(9));
    assert!(outgoing.assign.is_some());
}

#[test]
fn without_the_extension() {
    assert!(Contexts::proxy(&HeaderMap::new(), &[]).is_none());
    let mut client = Contexts::client(&[Dscp::EF]);
    client.accept(&HeaderMap::new()).unwrap();
    assert!(!client.is_enabled());
    for tos in 0..=255 {
        let marking = Marking::from_tos(tos);
        let outgoing = client.outgoing(marking);
        assert_eq!(outgoing.assign, None);
        // A lost CE would hide the congestion.
        let context_id = (marking.ecn != Ecn::Ce).then_some(0);
        assert_eq!(outgoing.context_id, context_id);
    }
    // The capsules mean nothing then, whatever they hold.
    let late = assign(&[assignment(0, [0, 1, 3, 5])]);
    for capsule in [late, close(7), Capsule::new(TYPES.assign(), vec![1])] {
        assert_eq!(client.receive(&capsule), Ok(vec![]));
    }
    assert!(!client.is_enabled());
    assert_eq!(client.incoming(1), None);
    assert_eq!(client.close(Dscp::EF), vec![]);
    // Support without assignments (§4.2).
    let mut client = Contexts::client(&[]);
    client.accept(&fields(&[""])).unwrap();
    assert!(client.is_enabled());
    let proxy = Contexts::proxy(&fields(&[""]), &[]).unwrap();
    assert!(proxy.is_enabled());
    assert_eq!(proxy.incoming(2), None);
}

#[test]
fn context_ids_are_not_reused() {
    let (mut client, mut proxy) = pair(&[], &[]);
    for ids in [
        // The client's, open.
        [8, 10, 12, 2],
        // Of the proxy's parity.
        [8, 10, 12, 7],
    ] {
        let mut proxy = proxy.clone();
        assert!(proxy.receive(&assign(&[assignment(8, ids)])).is_err());
        // Nothing of it counts.
        assert_eq!(proxy.incoming(8), None);
    }
    let closed = client.close(Dscp::DEFAULT);
    assert_eq!(closed.len(), 6);
    for capsule in &closed {
        assert_eq!(proxy.receive(capsule).unwrap(), []);
        // Both ends may close at once.
        assert_eq!(proxy.receive(capsule).unwrap(), []);
    }
    for id in 1..=6 {
        assert_eq!((client.incoming(id), proxy.incoming(id)), (None, None));
    }
    assert!(
        proxy
            .receive(&assign(&[assignment(0, [0, 2, 8, 10])]))
            .is_err()
    );
    // No assignments follow, and Context ID 0 stays.
    for end in [&mut client, &mut proxy] {
        for ecn in Ecn::ALL {
            let outgoing = end.outgoing(Marking::new(Dscp::DEFAULT, ecn));
            assert_eq!(outgoing.assign, None);
            assert_eq!(outgoing.context_id, (ecn != Ecn::Ce).then_some(0));
        }
        assert_eq!(end.incoming(0), Some(Marking::default()));
    }
    assert!(client.close(Dscp::DEFAULT).is_empty());
}

#[test]
fn a_closed_dscp_falls_back_to_dscp_0() {
    let (mut client, mut proxy) = pair(&[Dscp::EF], &[]);
    // The proxy refuses one of 46's Context IDs, 8, 10, 12 and 14.
    assert_eq!(client.receive(&close(10)).unwrap(), []);
    let ect1 = client.outgoing(Marking::new(Dscp::EF, Ecn::Ect1));
    assert_eq!((ect1.assign, ect1.context_id), (None, Some(2)));
    // The others stay.
    let ect0 = Marking::new(Dscp::EF, Ecn::Ect0);
    assert_eq!(client.outgoing(ect0).context_id, Some(12));
    // When the peer closes its own, this end assigns some.
    let theirs = assign(&[assignment(8, [16, 18, 20, 22])]);
    proxy.receive(&theirs).unwrap();
    let marking = Marking::new(dscp(8), Ecn::Ce);
    assert_eq!(proxy.outgoing(marking).context_id, Some(22));
    proxy.receive(&close(22)).unwrap();
    let outgoing = proxy.outgoing(marking);
    assert_eq!(outgoing.context_id, Some(13));
    assert!(outgoing.assign.is_some());
}

#[test]
fn a_dscp_closed_by_this_end_stays_closed() {
    let (mut client, mut proxy) = pair(&[], &[]);
    // Neither end has Context IDs for it yet.
    assert_eq!(proxy.close(Dscp::EF), vec![]);
    let marking = Marking::new(Dscp::EF, Ecn::Ce);
    let outgoing = client.outgoing(marking);
    let answers = proxy.receive(&outgoing.assign.unwrap()).unwrap();
    let expected: Vec<_> = [8, 10, 12, 14].map(EcnDscpCapsule::Close).to_vec();
    assert_eq!(answers.iter().map(decode).collect::<Vec<_>>(), expected);
    assert_eq!(proxy.incoming(outgoing.context_id.unwrap()), None);
    for answer in &answers {
        assert_eq!(client.receive(answer), Ok(vec![]));
    }
    // Both ends send it with DSCP 0 from now on.
    for (end, id) in [(&mut client, 6), (&mut proxy, 5)] {
        let outgoing = end.outgoing(marking);
        assert_eq!((outgoing.assign, outgoing.context_id), (None, Some(id)));
    }
    // Other DSCPs are not affected.
    let other = Marking::new(dscp(8), Ecn::Ce);
    assert_eq!(send(&mut client, &mut proxy, other), Some(other));
}

#[test]
fn invalid_answers() {
    let (mut client, _) = pair(&[], &[]);
    let ack = |a| {
        let capsule = EcnDscpCapsule::Ack(vec![a]);
        capsule.to_capsule(&TYPES).unwrap()
    };
    assert_eq!(
        client.receive(&ack(assignment(0, [0, 2, 4, 6]))),
        Ok(vec![])
    );
    for wrong in [assignment(0, [0, 2, 4, 8]), assignment(0, [0, 1, 3, 5])] {
        assert!(client.receive(&ack(wrong)).is_err());
    }
    assert!(client.receive(&close(8)).is_err());
    assert!(client.receive(&close(7)).is_err());
    // Nothing to confirm, so nothing to answer.
    assert_eq!(client.receive(&assign(&[])), Ok(vec![]));
}

#[test]
fn peers_have_limits() {
    let (_, mut proxy) = pair(&[], &[]);
    let nth = |n: u64| assignment(46, [8 * n, 8 * n + 2, 8 * n + 4, 8 * n + 6]);
    let answers = |proxy: &mut Contexts, n| proxy.receive(&assign(&[nth(n)]));
    // 63 assignments with the three Context IDs of the request.
    for n in 1..=63 {
        let answer = answers(&mut proxy, n).unwrap();
        assert_eq!(decode(&answer[0]), EcnDscpCapsule::Ack(vec![nth(n)]));
    }
    let refused = answers(&mut proxy, 64).unwrap();
    let ids = nth(64).context_ids();
    let expected: Vec<_> = ids.map(EcnDscpCapsule::Close).to_vec();
    assert_eq!(refused.iter().map(decode).collect::<Vec<_>>(), expected);
    assert_eq!(proxy.incoming(ids[0]), None);
    assert!(proxy.receive(&assign(&[nth(64)])).is_err());
    // One capsule cannot hold more than a tunnel may ever assign.
    let flood = Capsule::new(TYPES.assign(), [0, 1, 2, 3, 4].repeat(4096 / 3 + 1));
    let decoded = EcnDscpCapsule::decode(&flood, &TYPES);
    assert_eq!(decoded, Err(InvalidEcnDscp::TOO_MANY));
    // Closing makes room, but not without end.
    let mut last = 1;
    let error = loop {
        for id in nth(last).context_ids() {
            proxy.receive(&close(id)).unwrap();
        }
        last = last.max(64) + 1;
        match answers(&mut proxy, last) {
            Ok(answer) => assert_eq!(answer.len(), 1),
            Err(error) => break error,
        }
    };
    assert_eq!(error, InvalidEcnDscp::TOO_MANY);
    assert_eq!(last, 1024);
}
