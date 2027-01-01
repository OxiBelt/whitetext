//! `udp_ecn_dscp`: ECN and DSCP in UDP tunnels
//! (draft-ietf-masque-connect-udp-ecn-dscp-02).
//!
//! The first byte selects what the rest is:
//!
//! - an `ECN-DSCP-Context-ID` field in up to three lines: what parses writes
//!   a value that parses equal, and names no Context ID twice;
//! - a capsule: what decodes encodes to a capsule that decodes equal;
//! - a program for one end whose peer sends any fields and capsules: what the
//!   end sends keeps the ECN value or is not marked CE;
//! - a program for two ends whose messages arrive late: neither ever refuses
//!   the other's, and a payload arrives with the marking that its sender
//!   gave it, unless the receiver closed its DSCP.

use std::collections::VecDeque;

use whitetext_core::capsule::Capsule;
use whitetext_core::connect_udp::ecn_dscp::{
    CapsuleTypes, Contexts, Dscp, Ecn, EcnDscpCapsule, Marking, field_value, parse_field,
};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue};

use crate::input::Input;

const TYPES: CapsuleTypes = CapsuleTypes::EXPERIMENTAL;
/// How many operations a program has at most.
const OPS: usize = 512;

/// The `udp_ecn_dscp` fuzz target.
pub fn udp_ecn_dscp(data: &[u8]) {
    let mut input = Input::new(data);
    match input.choose(4) {
        0 => field(&mut input),
        1 => capsule(&any_capsule(&mut input)),
        2 => hostile_peer(&mut input),
        _ => two_ends(&mut input),
    }
}

fn headers(input: &mut Input<'_>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for _ in 0..input.choose(4) {
        if let Ok(value) = HeaderValue::from_bytes(input.short_field()) {
            headers.append(HeaderName::ECN_DSCP_CONTEXT_ID, value);
        }
    }
    headers
}

fn headers_of(value: HeaderValue) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.append(HeaderName::ECN_DSCP_CONTEXT_ID, value);
    headers
}

fn field(input: &mut Input<'_>) {
    let Ok(Some(assignments)) = parse_field(&headers(input)) else {
        return;
    };
    let mut ids: Vec<u64> = assignments.iter().flat_map(|a| a.context_ids()).collect();
    let count = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), count);
    let value = field_value(&assignments).unwrap();
    assert_eq!(parse_field(&headers_of(value)), Ok(Some(assignments)));
}

fn any_capsule(input: &mut Input<'_>) -> Capsule {
    let types = [TYPES.assign(), TYPES.ack(), TYPES.close(), 0x2a];
    let capsule_type = *input.pick(&types);
    Capsule::new(capsule_type, input.short_field().to_vec())
}

fn capsule(capsule: &Capsule) {
    let Ok(Some(decoded)) = EcnDscpCapsule::decode(capsule, &TYPES) else {
        return;
    };
    let encoded = decoded.to_capsule(&TYPES).unwrap();
    assert_eq!(encoded.capsule_type, capsule.capsule_type);
    // Shorter if a variable-length integer was longer than needed.
    assert!(encoded.value.len() <= capsule.value.len());
    assert_eq!(EcnDscpCapsule::decode(&encoded, &TYPES), Ok(Some(decoded)));
}

fn dscp(input: &mut Input<'_>) -> Dscp {
    Marking::from_tos(input.byte()).dscp
}

fn dscps(input: &mut Input<'_>) -> Vec<Dscp> {
    (0..input.choose(4)).map(|_| dscp(input)).collect()
}

/// What `end` sends a payload marked `marking` with: the assignment that
/// goes first, and the Context ID with what it stands for.
fn send(end: &mut Contexts, marking: Marking) -> (Option<Capsule>, Option<(u64, Marking)>) {
    let outgoing = end.outgoing(marking);
    assert!(outgoing.assign.is_none() || outgoing.context_id.is_some());
    let Some(id) = outgoing.context_id else {
        // Only a mark of congestion must not get lost.
        assert_eq!(marking.ecn, Ecn::Ce);
        return (None, None);
    };
    let sent = end.incoming(id).unwrap();
    if sent.ecn != marking.ecn {
        assert_eq!((id, sent), (0, Marking::default()));
        assert_ne!(marking.ecn, Ecn::Ce);
    }
    assert!(sent.dscp == marking.dscp || sent.dscp == Dscp::DEFAULT);
    // The next one goes the same way, without another assignment.
    let again = end.outgoing(marking);
    assert_eq!((again.assign, again.context_id), (None, Some(id)));
    (outgoing.assign, Some((id, sent)))
}

fn hostile_peer(input: &mut Input<'_>) {
    let is_proxy = input.bool();
    let own = dscps(input);
    let peer = headers(input);
    let mut end = if is_proxy {
        let Some(proxy) = Contexts::proxy(&peer, &own) else {
            return;
        };
        proxy
    } else {
        let mut client = Contexts::client(&own);
        if client.accept(&peer).is_err() {
            return;
        }
        client
    };
    for _ in 0..OPS {
        if input.is_empty() {
            break;
        }
        match input.choose(4) {
            0 => {
                let marking = Marking::from_tos(input.byte());
                let (assign, _) = send(&mut end, marking);
                assert!(assign.is_none() || end.is_enabled());
            }
            1 => {
                let dscp = dscp(input);
                end.close(dscp);
                let (assign, sent) = send(&mut end, Marking::new(dscp, Ecn::Ect1));
                assert_eq!(assign, None);
                assert!(sent.is_some_and(|(id, m)| id == 0 || m.dscp == Dscp::DEFAULT));
            }
            _ => {
                let capsule = any_capsule(input);
                let Ok(answers) = end.receive(&capsule) else {
                    return;
                };
                for answer in answers {
                    match EcnDscpCapsule::decode(&answer, &TYPES) {
                        Ok(Some(EcnDscpCapsule::Ack(confirmed))) => {
                            let ids = confirmed.iter().flat_map(|a| a.context_ids());
                            assert!(ids.into_iter().all(|id| end.incoming(id).is_some()));
                        }
                        Ok(Some(EcnDscpCapsule::Close(id))) => {
                            assert_eq!(end.incoming(id), None);
                        }
                        other => panic!("answered with {other:?}"),
                    }
                }
            }
        }
        assert_eq!(end.incoming(0), Some(Marking::default()));
    }
}

/// What is on its way to an end.
enum Message {
    Capsule(Capsule),
    Payload(u64, Marking),
}

/// One end, what is on its way to it, and the DSCPs that it closed.
struct End {
    contexts: Contexts,
    arriving: VecDeque<Message>,
    closed: Vec<Dscp>,
}

impl End {
    fn new(contexts: Contexts) -> Self {
        Self {
            contexts,
            arriving: VecDeque::new(),
            closed: Vec::new(),
        }
    }

    /// Takes the next message, whose answers go to `peer`.
    fn deliver(&mut self, peer: &mut Self) {
        match self.arriving.pop_front() {
            None => {}
            Some(Message::Capsule(capsule)) => {
                let answers = self.contexts.receive(&capsule).unwrap();
                peer.arriving
                    .extend(answers.into_iter().map(Message::Capsule));
            }
            Some(Message::Payload(id, sent)) => match self.contexts.incoming(id) {
                Some(marking) => {
                    assert_eq!(marking, sent);
                    assert!(id == 0 || !self.closed.contains(&sent.dscp));
                }
                None => assert!(self.closed.contains(&sent.dscp)),
            },
        }
    }
}

fn two_ends(input: &mut Input<'_>) {
    let mut client = Contexts::client(&dscps(input));
    let request = headers_of(client.field_value());
    let proxy = Contexts::proxy(&request, &dscps(input)).unwrap();
    client.accept(&headers_of(proxy.field_value())).unwrap();
    let mut ends = [End::new(client), End::new(proxy)];
    for _ in 0..OPS {
        if input.is_empty() {
            break;
        }
        let operation = input.choose(8);
        let [client, proxy] = &mut ends;
        let (end, peer) = if operation % 2 == 0 {
            (client, proxy)
        } else {
            (proxy, client)
        };
        match operation / 2 {
            0 | 1 => {
                let marking = Marking::from_tos(input.byte());
                let (assign, sent) = send(&mut end.contexts, marking);
                // What this end closed stays closed.
                assert!(sent.is_none_or(|(id, m)| id == 0 || !end.closed.contains(&m.dscp)));
                peer.arriving.extend(assign.map(Message::Capsule));
                peer.arriving
                    .extend(sent.map(|(id, marking)| Message::Payload(id, marking)));
            }
            2 => end.deliver(peer),
            _ => {
                let dscp = dscp(input);
                end.closed.push(dscp);
                let capsules = end.contexts.close(dscp);
                peer.arriving
                    .extend(capsules.into_iter().map(Message::Capsule));
            }
        }
    }
    let [client, proxy] = &mut ends;
    while !client.arriving.is_empty() || !proxy.arriving.is_empty() {
        client.deliver(proxy);
        proxy.deliver(client);
    }
    // Both know the same Context IDs now.
    for id in 0..=512 {
        assert_eq!(client.contexts.incoming(id), proxy.contexts.incoming(id));
    }
}
