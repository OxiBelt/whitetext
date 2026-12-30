//! `core_alt_svc`: the `Alt-Svc` field and the alternative service cache
//! of `whitetext_core::alt_svc` (RFC 7838).
//!
//! The first byte selects a clock and an age, the rest is a field value
//! whose lines are split at line feeds. A value that parses holds
//! alternatives with a protocol and a bounded `ma`, and writes back to
//! text that parses to the same value, read whole or as field lines.
//! Feeding it to a small cache keeps the cache within its bounds, with
//! distinct alternatives, and only fresh alternatives are returned. An
//! alternative that failed or was misdirected is not usable until its
//! time, whatever the origin advertises meanwhile.

use whitetext_core::Authority;
use whitetext_core::alt_svc::{AltSvc, Alternative, Cache};

/// The `core_alt_svc` fuzz target.
pub fn core_alt_svc(data: &[u8]) {
    let Some((&selector, value)) = data.split_first() else {
        return;
    };
    let parsed = AltSvc::parse(value);
    if let Ok(alt_svc) = &parsed {
        check(alt_svc);
    }
    let lines: Vec<&[u8]> = value.split(|&b| b == b'\n').collect();
    if let Ok(alt_svc) = AltSvc::parse_lines(lines.iter().copied()) {
        check(&alt_svc);
        let now = u64::from(selector >> 4) * 1000;
        let age = u64::from(selector & 15) * 100;
        let mut cache = Cache::new(2);
        for origin in ["http://a", "http://b", "http://c", "http://a"] {
            cache.update(origin, &alt_svc, now, age);
            assert!(cache.len() <= 2);
            assert!(cache.entries(origin).len() <= Cache::MAX_ALTERNATIVES);
            for entry in cache.entries(origin) {
                assert!(entry.expires > now);
            }
            assert!(cache.get(origin, now).count() <= cache.entries(origin).len());
            let entries = cache.entries(origin);
            for (i, a) in entries.iter().enumerate() {
                for b in &entries[i + 1..] {
                    let (a, b) = (&a.alternative, &b.alternative);
                    assert!(
                        (a.protocol(), a.host(), a.port()) != (b.protocol(), b.host(), b.port())
                    );
                }
            }
        }
        backs_off(&mut cache, &alt_svc, now, selector);
        cache.network_changed();
        for origin in ["http://a", "http://b", "http://c"] {
            assert!(
                cache
                    .entries(origin)
                    .iter()
                    .all(|e| e.alternative.persist())
            );
        }
        cache.purge(u64::MAX);
        assert!(cache.is_empty());
    }
}

/// Failures of an alternative of `http://a`, the last origin updated.
fn backs_off(cache: &mut Cache, alt_svc: &AltSvc, now: u64, selector: u8) {
    let origin = "http://a";
    let fresh: Vec<Alternative> = cache.get(origin, now).cloned().collect();
    let Some(chosen) = fresh.get(usize::from(selector) % fresh.len().max(1)) else {
        return;
    };
    assert!(cache.usable(origin, now).eq(&fresh));
    let is_chosen = |a: &Alternative| {
        (a.protocol(), a.host(), a.port()) == (chosen.protocol(), chosen.host(), chosen.port())
    };
    let advertised = match alt_svc {
        AltSvc::Alternatives(list) => list.len(),
        AltSvc::Clear => 0,
    };
    let mut time = now;
    for round in 0..usize::from(selector & 15) {
        if round % 2 == 0 {
            cache.failed(origin, chosen, time);
        } else {
            cache.misdirected(origin, chosen, time);
            assert!(!cache.get(origin, time).any(is_chosen));
        }
        if round % 3 == 0 {
            // Left out once, it is remembered.
            cache.update(origin, &AltSvc::Clear, time, 0);
            assert_eq!(cache.get(origin, time).count(), 0);
        }
        cache.update(origin, alt_svc, time, 0);
        // Not before the first step, but after the last one.
        for wait in [0, Cache::FIRST_RETRY - 1] {
            assert!(!cache.usable(origin, time + wait).any(is_chosen));
        }
        time += Cache::LAST_RETRY;
        cache.update(origin, alt_svc, time, 0);
        // Without an age, more alternatives before it may be fresh, and
        // the cache keeps the first ones only.
        let kept = cache.get(origin, time).any(is_chosen);
        assert!(kept || advertised > Cache::MAX_ALTERNATIVES);
        assert_eq!(cache.usable(origin, time).any(is_chosen), kept);
    }
    cache.failed(origin, chosen, time);
    cache.succeeded(origin, chosen);
    assert!(cache.usable(origin, time).eq(cache.get(origin, time)));
    let authority = Authority::from_bytes(b"a:1").expect("an authority");
    let used = chosen.alt_used(&authority).expect("a field value");
    let used = Authority::from_bytes(used.as_bytes()).expect("an authority");
    assert_eq!(used.host(), chosen.host().unwrap_or("a"));
    assert_eq!(used.port().unwrap_or(443), chosen.port());
}

fn check(alt_svc: &AltSvc) {
    if let AltSvc::Alternatives(list) = alt_svc {
        assert!(!list.is_empty());
        for alternative in list {
            assert!(!alternative.protocol().is_empty());
            assert!(alternative.protocol().len() <= Alternative::MAX_LEN);
            assert!(
                alternative
                    .host()
                    .is_none_or(|h| h.len() <= Alternative::MAX_LEN)
            );
            assert_ne!(alternative.port(), 0);
            assert!(alternative.max_age() <= Alternative::MAX_MAX_AGE);
        }
    }
    let text = alt_svc.serialize().expect("a parsed value writes");
    assert_eq!(AltSvc::parse(text.as_bytes()).as_ref(), Ok(alt_svc));
    assert!(alt_svc.to_header_value().is_ok());
}
