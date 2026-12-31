use super::{Begin, Ledger, Limits, Ticket};
use core::time::Duration;

type Small = Ledger<&'static str, u32, &'static str, &'static str>;

const HOUR: Duration = Duration::from_secs(3600);

fn at(hours: u32) -> Duration {
    HOUR * hours
}

fn small() -> Small {
    Ledger::new(Limits {
        lifetime: HOUR * 24,
        max_keys: 4,
        max_client_keys: 3,
        max_bytes: 100,
        max_client_bytes: 60,
        max_in_progress: 10,
        max_client_in_progress: 10,
    })
}

fn first(
    ledger: &mut Small,
    client: &'static str,
    key: u32,
    now: Duration,
) -> Ticket<&'static str, u32> {
    match ledger.begin(client, key, "body", now) {
        Begin::First(ticket) => ticket,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_request_is_processed_once() {
    let mut ledger = small();
    let ticket = first(&mut ledger, "ann", 1, at(0));
    assert_eq!(ledger.begin("ann", 1, "body", at(0)), Begin::InProgress);
    assert!(ledger.complete(ticket, "created", 7, at(1)));
    assert_eq!(
        ledger.begin("ann", 1, "body", at(2)),
        Begin::Completed(Some(&"created"))
    );
    assert_eq!((ledger.len(), ledger.bytes()), (1, 7));
}

#[test]
fn a_key_is_not_for_another_request() {
    let mut ledger = small();
    let ticket = first(&mut ledger, "ann", 1, at(0));
    // Before the first request is done, too: waiting would not help.
    assert_eq!(ledger.begin("ann", 1, "other", at(0)), Begin::Reused);
    ledger.complete(ticket, "created", 7, at(0));
    assert_eq!(ledger.begin("ann", 1, "other", at(0)), Begin::Reused);
    // Requests with other keys are other requests, whatever they contain,
    // and so are those of other clients (§2.4, §5).
    let _ = first(&mut ledger, "ann", 2, at(0));
    let _ = first(&mut ledger, "bob", 1, at(0));
}

#[test]
fn a_request_without_effect_can_be_repeated() {
    let mut ledger = small();
    let ticket = first(&mut ledger, "ann", 1, at(0));
    ledger.abandon(ticket);
    assert!(ledger.is_empty());
    let Begin::First(ticket) = ledger.begin("ann", 1, "corrected", at(0)) else {
        panic!("the key is free");
    };
    ledger.complete(ticket, "created", 7, at(0));
}

#[test]
fn keys_expire_after_their_requests_are_done() {
    let mut ledger = small();
    let slow = first(&mut ledger, "ann", 1, at(0));
    let ticket = first(&mut ledger, "ann", 2, at(0));
    ledger.complete(ticket, "created", 7, at(1));
    assert!(matches!(
        ledger.begin("ann", 2, "body", at(25) - Duration::from_nanos(1)),
        Begin::Completed(_)
    ));
    ledger.expire(at(25));
    assert_eq!((ledger.len(), ledger.bytes()), (1, 0));
    // A request that takes long keeps its key.
    assert_eq!(ledger.begin("ann", 1, "body", at(100)), Begin::InProgress);
    ledger.complete(slow, "created", 7, at(100));
    assert!(matches!(
        ledger.begin("ann", 1, "body", at(123)),
        Begin::Completed(_)
    ));
    let _ = first(&mut ledger, "ann", 1, at(124));
}

#[test]
fn a_clock_that_goes_back_changes_nothing() {
    let mut ledger = small();
    let one = first(&mut ledger, "ann", 1, at(10));
    let two = first(&mut ledger, "ann", 2, at(10));
    ledger.complete(one, "a", 1, at(10));
    ledger.complete(two, "b", 1, at(5));
    ledger.expire(at(34));
    assert!(ledger.is_empty());
}

#[test]
fn no_key_gives_way_to_a_new_one() {
    let mut ledger = small();
    for key in 1..=3 {
        let ticket = first(&mut ledger, "ann", key, at(key));
        ledger.complete(ticket, "created", 7, at(key));
    }
    assert_eq!(
        ledger.begin("ann", 4, "body", at(5)),
        Begin::Full {
            client: true,
            retry_after: Some(at(20)),
        }
    );
    // Known keys are still answered, and others have room left.
    assert!(matches!(
        ledger.begin("ann", 1, "body", at(5)),
        Begin::Completed(_)
    ));
    let ticket = first(&mut ledger, "bob", 1, at(5));
    assert_eq!(
        ledger.begin("cyd", 1, "body", at(5)),
        Begin::Full {
            client: false,
            retry_after: Some(at(20)),
        }
    );
    ledger.abandon(ticket);
    let _ = first(&mut ledger, "cyd", 1, at(5));
    let _ = first(&mut ledger, "ann", 4, at(25));
}

#[test]
fn nobody_knows_when_a_request_in_progress_ends() {
    let mut ledger = small();
    let _tickets = [1, 2, 3].map(|key| first(&mut ledger, "ann", key, at(0)));
    assert_eq!(
        ledger.begin("ann", 4, "body", at(0)),
        Begin::Full {
            client: true,
            retry_after: None,
        }
    );
}

#[test]
fn a_response_without_room_leaves_its_key() {
    let mut ledger = small();
    let ticket = first(&mut ledger, "ann", 1, at(0));
    assert!(ledger.complete(ticket, "large", 50, at(0)));
    // Too much for the client.
    let ticket = first(&mut ledger, "ann", 2, at(0));
    assert!(!ledger.complete(ticket, "large", 11, at(0)));
    assert_eq!(
        ledger.begin("ann", 2, "body", at(1)),
        Begin::Completed(None)
    );
    // Too much for all.
    let ticket = first(&mut ledger, "bob", 1, at(0));
    assert!(!ledger.complete(ticket, "large", 51, at(0)));
    assert_eq!(ledger.bytes(), 50);
    ledger.expire(at(48));
    assert_eq!((ledger.len(), ledger.bytes()), (0, 0));
}

#[test]
fn no_room_for_anything() {
    let mut ledger = Small::new(Limits {
        max_client_keys: 0,
        ..Limits::default()
    });
    assert!(matches!(
        ledger.begin("ann", 1, "body", at(0)),
        Begin::Full { .. }
    ));
}

#[test]
fn requests_in_progress_have_limits() {
    let mut ledger = Small::new(Limits {
        max_client_in_progress: 1,
        max_in_progress: 2,
        ..Limits::default()
    });
    let full = |client| Begin::Full {
        client,
        retry_after: None,
    };
    let ann = first(&mut ledger, "ann", 1, at(0));
    assert_eq!(ledger.begin("ann", 2, "body", at(0)), full(true));
    // A retry needs no room.
    assert_eq!(ledger.begin("ann", 1, "body", at(0)), Begin::InProgress);
    let bob = first(&mut ledger, "bob", 1, at(0));
    assert_eq!(ledger.begin("cat", 1, "body", at(0)), full(false));
    // Both ways to end make room, and the key stays after the first one.
    ledger.complete(ann, "created", 7, at(0));
    let _ = first(&mut ledger, "ann", 2, at(0));
    assert_eq!(ledger.begin("cat", 1, "body", at(0)), full(false));
    ledger.abandon(bob);
    let _ = first(&mut ledger, "cat", 1, at(0));
}

#[test]
fn limits_without_clients() {
    let limits = Limits::default().shared();
    assert_eq!(limits.max_client_keys, limits.max_keys);
    assert_eq!(limits.max_client_bytes, limits.max_bytes);
    assert_eq!(limits.max_client_in_progress, limits.max_in_progress);
}
