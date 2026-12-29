//! The nonces of the signatures that a server accepted, and the HOBA
//! challenges that it saw used.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};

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
    keys: HashMap<Vec<u8>, Seen>,
    /// The nonces of all keys.
    len: usize,
    max: usize,
    /// Signatures of a key without nonces must be younger.
    floor: i64,
}

/// The nonces of one key.
#[derive(Debug)]
struct Seen {
    /// By the time of the signature.
    nonces: BTreeSet<(i64, Nonce)>,
    /// Signatures must be younger.
    floor: i64,
}

impl Nonces {
    pub(super) fn new(max: usize) -> Self {
        Self {
            keys: HashMap::new(),
            len: 0,
            max: max.max(1),
            floor: i64::MIN,
        }
    }

    /// Takes note of a signature by the key `keyid`, `created` then with
    /// `nonce`; `false` if it may have been there before. Signatures created
    /// before `oldest` are not accepted any more.
    pub(super) fn insert(&mut self, keyid: &[u8], nonce: Nonce, created: i64, oldest: i64) -> bool {
        // Whatever the clock says, what was forgotten stays refused.
        self.forget_old(keyid, oldest);
        let floor = self.keys.get(keyid).map_or(self.floor, |seen| seen.floor);
        if created <= floor {
            return false;
        }
        let seen = self.keys.entry(keyid.to_vec()).or_insert_with(|| Seen {
            nonces: BTreeSet::new(),
            floor,
        });
        if !seen.nonces.insert((created, nonce)) {
            return false;
        }
        self.len += 1;
        if self.len > self.max {
            let keys: Vec<Vec<u8>> = self.keys.keys().cloned().collect();
            for keyid in keys {
                self.forget_old(&keyid, oldest);
            }
        }
        while self.len > self.max && self.forget_one() {}
        true
    }

    /// Forgets the nonces of `keyid` from before `oldest`.
    fn forget_old(&mut self, keyid: &[u8], oldest: i64) {
        let Some(seen) = self.keys.get_mut(keyid) else {
            return;
        };
        while let Some(&(created, _)) = seen.nonces.first()
            && created < oldest
        {
            seen.nonces.pop_first();
            seen.floor = seen.floor.max(created);
            self.len -= 1;
        }
        self.forget_empty(keyid);
    }

    /// Forgets the oldest nonce of the key with the most.
    fn forget_one(&mut self) -> bool {
        let most = self.keys.iter_mut().max_by_key(|(_, seen)| {
            let oldest = seen.nonces.first().map(|(created, _)| *created);
            (seen.nonces.len(), Reverse(oldest))
        });
        let Some((keyid, seen)) = most else {
            return false;
        };
        let Some((created, _)) = seen.nonces.pop_first() else {
            return false;
        };
        seen.floor = seen.floor.max(created);
        self.len -= 1;
        let keyid = keyid.clone();
        self.forget_empty(&keyid);
        true
    }

    /// Forgets `keyid` if it has no nonces, so that there are never more keys
    /// than nonces. Its floor becomes that of all keys without.
    fn forget_empty(&mut self, keyid: &[u8]) {
        if let Some(seen) = self.keys.get(keyid)
            && seen.nonces.is_empty()
        {
            self.floor = self.floor.max(seen.floor);
            self.keys.remove(keyid);
        }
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
        for n in 0..5u8 {
            assert!(!nonces.insert(&[n], nonce(n), 100 + i64::from(n), 0));
        }
    }
}
