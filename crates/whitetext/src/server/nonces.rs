//! The nonces of the signatures that a server accepted, and the HOBA
//! challenges that it saw used.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// A nonce, hashed: its length is up to the signer.
pub(super) type Nonce = [u8; 32];

/// The nonces of accepted signatures, at most so many of all keys together.
///
/// A nonce is forgotten once its signature is too old to be accepted again,
/// or if there is no room, the oldest one of the key that has the most.
/// Signatures of that key which are not younger are refused from then on, so
/// that no signature is accepted twice, and a key that signs too much only
/// harms itself.
#[derive(Debug)]
pub(super) struct Nonces {
    keys: HashMap<Arc<[u8]>, Seen>,
    /// Every key by the number of its nonces and the time of its oldest one,
    /// the one that gives way last.
    ranks: BTreeSet<(usize, Reverse<i64>, Arc<[u8]>)>,
    /// The nonces of all keys.
    len: usize,
    max: usize,
    /// Signatures of a key without nonces must be younger.
    floor: i64,
    /// The nonces of all keys from before then were forgotten.
    swept: i64,
}

/// The nonces of one key.
#[derive(Debug)]
struct Seen {
    nonces: HashSet<Nonce>,
    /// The same by the time of the signature.
    times: BTreeSet<(i64, Nonce)>,
    /// Signatures must be younger.
    floor: i64,
}

impl Seen {
    fn oldest(&self) -> Option<i64> {
        self.times.first().map(|(created, _)| *created)
    }

    fn insert(&mut self, nonce: Nonce, created: i64) -> bool {
        self.nonces.insert(nonce) && self.times.insert((created, nonce))
    }

    fn forget_oldest(&mut self) {
        if let Some((created, nonce)) = self.times.pop_first() {
            self.nonces.remove(&nonce);
            self.floor = self.floor.max(created);
        }
    }

    fn forget_old(&mut self, oldest: i64) {
        while self.oldest().is_some_and(|created| created < oldest) {
            self.forget_oldest();
        }
    }
}

impl Nonces {
    pub(super) fn new(max: usize) -> Self {
        Self {
            keys: HashMap::new(),
            ranks: BTreeSet::new(),
            len: 0,
            max: max.max(1),
            floor: i64::MIN,
            swept: i64::MIN,
        }
    }

    /// Takes note of a signature by the key `keyid`, `created` then with
    /// `nonce`; `false` if the key may have used the nonce before.
    /// Signatures created before `oldest` are not accepted any more.
    pub(super) fn insert(&mut self, keyid: &[u8], nonce: Nonce, created: i64, oldest: i64) -> bool {
        let keyid: Arc<[u8]> = keyid.into();
        // Whatever the clock says, what was forgotten stays refused.
        self.change(&keyid, |seen| seen.forget_old(oldest));
        let floor = self.keys.get(&keyid).map_or(self.floor, |seen| seen.floor);
        if created <= floor {
            return false;
        }
        self.keys.entry(Arc::clone(&keyid)).or_insert_with(|| Seen {
            nonces: HashSet::new(),
            times: BTreeSet::new(),
            floor,
        });
        if self.change(&keyid, |seen| seen.insert(nonce, created)) != Some(true) {
            return false;
        }
        // Once for each `oldest`, since it looks at every key.
        if self.len > self.max && self.swept < oldest {
            self.swept = oldest;
            let keys: Vec<Arc<[u8]>> = self.keys.keys().cloned().collect();
            for keyid in keys {
                self.change(&keyid, |seen| seen.forget_old(oldest));
            }
        }
        while self.len > self.max
            && let Some((_, _, keyid)) = self.ranks.last()
        {
            let keyid = Arc::clone(keyid);
            self.change(&keyid, Seen::forget_oldest);
        }
        true
    }

    /// Changes the nonces of `keyid`, if it has an entry, and what depends
    /// on them. A key without nonces goes, so that there are never more keys
    /// than nonces, and its floor becomes that of all keys without.
    fn change<T>(&mut self, keyid: &Arc<[u8]>, change: impl FnOnce(&mut Seen) -> T) -> Option<T> {
        let seen = self.keys.get_mut(keyid)?;
        let before = (seen.times.len(), seen.oldest());
        let result = change(seen);
        let after = (seen.times.len(), seen.oldest());
        if before != after {
            self.len = self.len - before.0 + after.0;
            if let (len, Some(oldest)) = before {
                let rank = (len, Reverse(oldest), Arc::clone(keyid));
                self.ranks.remove(&rank);
            }
            if let (len, Some(oldest)) = after {
                let rank = (len, Reverse(oldest), Arc::clone(keyid));
                self.ranks.insert(rank);
            }
        }
        if after.0 == 0 {
            self.floor = self.floor.max(seen.floor);
            self.keys.remove(keyid);
        }
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nonce(n: u8) -> Nonce {
        [n; 32]
    }

    #[test]
    fn a_nonce_is_accepted_once() {
        let mut nonces = Nonces::new(8);
        assert!(nonces.insert(b"a", nonce(1), 100, 0));
        assert!(!nonces.insert(b"a", nonce(1), 100, 0));
        assert!(nonces.insert(b"a", nonce(2), 100, 0));
        assert!(nonces.insert(b"b", nonce(1), 100, 0));
        assert!(!nonces.insert(b"b", nonce(1), 100, 0));
        assert_eq!(nonces.len, 3);
    }

    /// A signer that repeats its nonces is refused, whatever the time is.
    #[test]
    fn a_nonce_is_new_for_its_key() {
        let mut nonces = Nonces::new(8);
        assert!(nonces.insert(b"a", nonce(1), 100, 0));
        assert!(!nonces.insert(b"a", nonce(1), 101, 0));
        assert!(!nonces.insert(b"a", nonce(1), 99, 0));
        assert!(nonces.insert(b"a", nonce(2), 99, 0));
        assert_eq!((nonces.len, nonces.ranks.len()), (2, 1));
    }

    #[test]
    fn old_nonces_are_forgotten_and_stay_refused() {
        let mut nonces = Nonces::new(8);
        assert!(nonces.insert(b"a", nonce(1), 100, 0));
        assert!(nonces.insert(b"a", nonce(2), 500, 200));
        assert_eq!(nonces.len, 1);
        // The clock went back.
        assert!(!nonces.insert(b"a", nonce(1), 100, 0));
        assert!(nonces.insert(b"a", nonce(3), 101, 0));
    }

    #[test]
    fn a_busy_key_harms_only_itself() {
        let mut nonces = Nonces::new(4);
        assert!(nonces.insert(b"a", nonce(1), 100, 0));
        for n in 0..10 {
            assert!(nonces.insert(b"b", nonce(n), 200 + i64::from(n), 0));
        }
        assert_eq!(nonces.len, 4);
        assert!(!nonces.insert(b"b", nonce(0), 200, 0));
        assert!(!nonces.insert(b"b", nonce(77), 206, 0), "at the floor");
        assert!(!nonces.insert(b"b", nonce(9), 209, 0));
        assert!(!nonces.insert(b"a", nonce(1), 100, 0));
        assert!(nonces.insert(b"a", nonce(2), 100, 0));
        assert!(nonces.insert(b"c", nonce(2), 100, 0));
    }

    #[test]
    fn many_keys_have_a_floor_together() {
        let mut nonces = Nonces::new(2);
        for n in 0..5u8 {
            assert!(nonces.insert(&[n], nonce(n), 100 + i64::from(n), 0));
        }
        assert_eq!((nonces.len, nonces.keys.len()), (2, 2));
        assert_eq!(nonces.ranks.len(), 2);
        for n in 0..5u8 {
            assert!(!nonces.insert(&[n], nonce(n), 100 + i64::from(n), 0));
        }
    }

    /// Without room, what is too old goes first, of whatever key.
    #[test]
    fn old_nonces_of_other_keys_make_room() {
        let mut nonces = Nonces::new(3);
        assert!(nonces.insert(b"a", nonce(1), 100, 0));
        assert!(nonces.insert(b"b", nonce(1), 200, 0));
        assert!(nonces.insert(b"b", nonce(2), 201, 0));
        assert!(nonces.insert(b"b", nonce(3), 202, 150));
        assert_eq!((nonces.len, nonces.keys.len()), (3, 1));
        assert!(!nonces.insert(b"b", nonce(1), 200, 150));
        // With no room among those that are not too old, the key with the
        // most gives way.
        assert!(nonces.insert(b"c", nonce(1), 203, 150));
        assert_eq!(nonces.keys[&b"b"[..]].floor, 200);
        assert_eq!(nonces.keys[&b"c"[..]].times.len(), 1);
    }
}
