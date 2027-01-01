//! `idempotency`: the `Idempotency-Key` field, the keys that a resource has
//! seen and the retries of a client
//! (draft-ietf-httpapi-idempotency-key-header-09,
//! `whitetext_core::idempotency`).
//!
//! The first byte selects one of the three. Field: the rest is up to three
//! field lines. Ledger: the rest is a program for a small ledger, whose steps
//! begin, complete or abandon requests of three clients or let time pass,
//! and after each the ledger must agree with a separate model, which looks
//! at every key rather than keep an order. Retries: a policy, then responses
//! and failures.

use core::time::Duration;

use whitetext_core::date::HttpDate;
use whitetext_core::idempotency::{
    Begin, IdempotencyKey, Ledger, Limits, Retries, RetryPolicy, Ticket,
};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue, ResponseHead, StatusCode};

use crate::input::Input;

/// The `idempotency` fuzz target.
pub fn idempotency(data: &[u8]) {
    let mut input = Input::new(data);
    match input.choose(3) {
        0 => field(&mut input),
        1 => ledger(&mut input),
        _ => retries(&mut input),
    }
}

/// What parses is a key that is written and read back; a key of any
/// printable text is, too; and a field is never taken for an absent one.
fn field(input: &mut Input<'_>) {
    let mut headers = HeaderMap::new();
    for _ in 0..input.choose(4) {
        if let Ok(value) = HeaderValue::from_bytes(input.short_field()) {
            headers.append(HeaderName::IDEMPOTENCY_KEY, value);
        }
    }
    let present = headers.contains(HeaderName::IDEMPOTENCY_KEY);
    match IdempotencyKey::from_headers(&headers) {
        Ok(Some(key)) => {
            assert!(present);
            round_trip(&key);
        }
        Ok(None) => assert!(!present),
        Err(_) => assert!(present),
    }

    let text = String::from_utf8_lossy(input.short_field()).into_owned();
    let printable = text.chars().all(|c| matches!(c, ' '..='~'));
    match IdempotencyKey::new(text.clone()) {
        Ok(key) => {
            assert!(printable);
            assert_eq!(key.as_str(), text);
            round_trip(&key);
        }
        Err(_) => assert!(!printable),
    }

    let key = IdempotencyKey::from_random(input.array());
    assert!(key.is_uuid());
    assert_eq!(key.as_str().as_bytes()[14], b'4');
    assert!(matches!(
        key.as_str().as_bytes()[19],
        b'8' | b'9' | b'a' | b'b'
    ));
    round_trip(&key);
}

fn round_trip(key: &IdempotencyKey) {
    let mut headers = HeaderMap::new();
    // Replaced, not joined.
    headers.append(HeaderName::IDEMPOTENCY_KEY, HeaderValue::from_static("x"));
    key.apply(&mut headers);
    assert_eq!(headers.len(), 1);
    assert_eq!(
        IdempotencyKey::from_headers(&headers),
        Ok(Some(key.clone()))
    );
}

/// A key of the model.
struct Known {
    client: u8,
    key: u8,
    fingerprint: u8,
    /// When it expires, with the number and the size of its response if that
    /// was kept; `None` while its request is processed.
    done: Option<(Duration, Option<(u32, usize)>)>,
}

/// The keys that the ledger should hold, in no particular order.
#[derive(Default)]
struct Model {
    known: Vec<Known>,
    now: Duration,
}

impl Model {
    fn pass(&mut self, now: Duration) {
        self.now = self.now.max(now);
        let now = self.now;
        self.known
            .retain(|k| k.done.is_none_or(|(expiry, _)| expiry > now));
    }

    fn of(&self, client: Option<u8>) -> impl Iterator<Item = &Known> {
        let mine = move |k: &&Known| client.is_none_or(|client| k.client == client);
        self.known.iter().filter(mine)
    }

    fn bytes(&self, client: Option<u8>) -> usize {
        let size = |k: &Known| {
            k.done
                .and_then(|(_, kept)| kept)
                .map_or(0, |(_, size)| size)
        };
        self.of(client).map(size).sum()
    }

    fn in_progress(&self, client: Option<u8>) -> usize {
        self.of(client).filter(|k| k.done.is_none()).count()
    }

    fn next_expiry(&self, client: Option<u8>) -> Option<Duration> {
        let expiries = self.of(client).filter_map(|k| k.done);
        let first = expiries.map(|(expiry, _)| expiry).min();
        first.map(|expiry| expiry - self.now)
    }
}

fn full(client: bool, retry_after: Option<Duration>) -> Begin<'static, u8, u8, u32> {
    Begin::Full {
        client,
        retry_after,
    }
}

fn ledger(input: &mut Input<'_>) {
    let mut limits = Limits::default();
    limits.lifetime = Duration::from_secs(input.choose(32) as u64);
    limits.max_keys = input.choose(8);
    limits.max_client_keys = input.choose(6);
    limits.max_bytes = input.choose(64);
    limits.max_client_bytes = input.choose(48);
    limits.max_in_progress = input.choose(6);
    limits.max_client_in_progress = input.choose(4);
    let mut ledger: Ledger<u8, u8, u8, u32> = Ledger::new(limits.clone());
    let mut model = Model::default();
    let mut tickets: Vec<(Ticket<u8, u8>, u8, u8)> = Vec::new();
    let mut clock = Duration::ZERO;
    let mut responses = 0;

    for _ in 0..256 {
        if input.is_empty() {
            break;
        }
        match input.choose(5) {
            0 | 1 => {
                let chosen = input.byte();
                let (client, key) = (chosen % 3, chosen / 3 % 4);
                let fingerprint = chosen / 12 % 2;
                model.pass(clock);
                let known = model.of(Some(client)).find(|k| k.key == key);
                let begin = ledger.begin(client, key, fingerprint, clock);
                match known {
                    Some(k) if k.fingerprint != fingerprint => assert_eq!(begin, Begin::Reused),
                    Some(Known { done: None, .. }) => assert_eq!(begin, Begin::InProgress),
                    Some(Known {
                        done: Some((_, kept)),
                        ..
                    }) => {
                        let response = kept.map(|(number, _)| number);
                        assert_eq!(begin, Begin::Completed(response.as_ref()));
                    }
                    None if model.of(Some(client)).count() >= limits.max_client_keys => {
                        let retry_after = model.next_expiry(Some(client));
                        assert_eq!(begin, full(true, retry_after));
                    }
                    None if model.in_progress(Some(client)) >= limits.max_client_in_progress => {
                        assert_eq!(begin, full(true, None));
                    }
                    None if model.known.len() >= limits.max_keys => {
                        assert_eq!(begin, full(false, model.next_expiry(None)));
                    }
                    None if model.in_progress(None) >= limits.max_in_progress => {
                        assert_eq!(begin, full(false, None));
                    }
                    None => {
                        let Begin::First(ticket) = begin else {
                            panic!("a new key must be admitted: {begin:?}");
                        };
                        tickets.push((ticket, client, key));
                        model.known.push(Known {
                            client,
                            key,
                            fingerprint,
                            done: None,
                        });
                    }
                }
            }
            2 if !tickets.is_empty() => {
                let (ticket, client, key) = tickets.swap_remove(input.choose(tickets.len()));
                let size = input.choose(40);
                responses += 1;
                model.pass(clock);
                let room = size + model.bytes(None) <= limits.max_bytes
                    && size + model.bytes(Some(client)) <= limits.max_client_bytes;
                assert_eq!(ledger.complete(ticket, responses, size, clock), room);
                let expiry = model.now + limits.lifetime;
                let mut known = model.known.iter_mut();
                // A key in progress never expires.
                let known = known.find(|k| (k.client, k.key) == (client, key)).unwrap();
                known.done = Some((expiry, room.then_some((responses, size))));
            }
            3 if !tickets.is_empty() => {
                let (ticket, client, key) = tickets.swap_remove(input.choose(tickets.len()));
                ledger.abandon(ticket);
                model.known.retain(|k| (k.client, k.key) != (client, key));
            }
            _ => {
                // The clock should not go back, but may.
                let step = input.byte();
                let seconds = Duration::from_secs(u64::from(step >> 1) % 16);
                clock = if step & 1 != 0 {
                    clock.saturating_sub(seconds)
                } else {
                    clock + seconds
                };
                ledger.expire(clock);
                model.pass(clock);
            }
        }
        assert_eq!(ledger.len(), model.known.len());
        assert_eq!(ledger.is_empty(), model.known.is_empty());
        assert_eq!(ledger.bytes(), model.bytes(None));
        assert!(ledger.bytes() <= limits.max_bytes && ledger.len() <= limits.max_keys);
        assert!(tickets.len() <= limits.max_in_progress);
    }
}

/// The waits are within the policy and as long as the server asks, only the
/// chosen statuses are tried again, and the retries end.
fn retries(input: &mut Input<'_>) {
    let mut policy = RetryPolicy::default();
    policy.max_retries = u32::from(input.byte());
    policy.delay = Duration::from_millis(u64::from(input.u32()));
    policy.max_delay = Duration::from_millis(u64::from(input.u32()));
    let mut retries = Retries::new(policy.clone());
    let now = HttpDate::parse(b"Thu, 31 Dec 2026 06:00:00 GMT").ok();
    let mut done = 0;
    let mut last = Duration::ZERO;
    while !input.is_empty() {
        let choice = input.byte();
        let mut asked = None;
        let mut again = true;
        let wait = if choice & 1 == 0 {
            retries.after_failure()
        } else {
            let status = StatusCode::from_u16(400 + input.u16() % 200).unwrap();
            again = policy.statuses.contains(&status);
            let mut head = ResponseHead::new(status);
            if choice & 2 != 0 {
                let seconds = input.u16();
                asked = Some(Duration::from_secs(seconds.into()));
                let value = HeaderValue::from_u64(seconds.into());
                head.headers.append(HeaderName::RETRY_AFTER, value);
            } else if let Ok(value) = HeaderValue::from_bytes(input.short_field()) {
                // Anything: the wait must still be within the policy.
                head.headers.append(HeaderName::RETRY_AFTER, value);
            }
            retries.after_response(&head, if choice & 4 != 0 { now } else { None })
        };
        let Some(wait) = wait else {
            // Only a wait that is too long ends the retries early.
            let early = choice & 1 != 0 && (!again || choice & 2 == 0);
            let too_long = asked.is_some_and(|asked| asked > policy.max_delay);
            assert!(early || too_long || done == policy.max_retries);
            continue;
        };
        assert!(again && done < policy.max_retries);
        done += 1;
        assert!(wait <= policy.max_delay && wait >= policy.delay.min(policy.max_delay));
        if let Some(asked) = asked {
            assert!(wait >= asked);
        }
        if choice & 1 == 0 {
            assert!(wait >= last);
            last = wait;
        }
    }
}
