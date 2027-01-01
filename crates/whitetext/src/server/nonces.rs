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
/// harms itself. [`OpenNonces`] are for keys that anyone can have.
#[derive(Debug)]
pub(super) struct Nonces {
    keys: HashMap<Arc<[u8]>, Seen>,
    /// Every key by the number of its nonces and the time of its oldest one,
    /// the one that gives way last.
    ranks: BTreeSet<(usize, Reverse<i64>, Arc<[u8]>)>,
    /// Every key by the time of its oldest nonce.
    ages: BTreeSet<(i64, Arc<[u8]>)>,
    /// A key with no more nonces than this gives way only if it has the
    /// oldest of all.
    share: usize,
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
            ages: BTreeSet::new(),
            share: 1,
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
            && let Some((most, _, busiest)) = self.ranks.last()
            && let Some((_, oldest)) = self.ages.first()
        {
            let keyid = if *most > self.share { busiest } else { oldest };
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
                self.ages.remove(&(oldest, Arc::clone(keyid)));
            }
            if let (len, Some(oldest)) = after {
                let rank = (len, Reverse(oldest), Arc::clone(keyid));
                self.ranks.insert(rank);
                self.ages.insert((oldest, Arc::clone(keyid)));
            }
        }
        if after.0 == 0 {
            self.floor = self.floor.max(seen.floor);
            self.keys.remove(keyid);
        }
        Some(result)
    }
}

/// The nonces of signatures by keys that anyone can have, any number of them,
/// each accepted for an owner of keys.
///
/// Someone can come as many owners and have more nonces than there is room
/// for. As long as no owner has more than a sixteenth of the room, the oldest
/// nonce of all gives way, not one of the owner that has the most. And the
/// signatures of a time that is still to come take half of the room at most,
/// so that the oldest is always from the past. New signatures are thus only
/// refused if half of `max` others come while they are under way, except for
/// signers whose clocks are fast, and owners with more than their share.
#[cfg(feature = "web-bot-auth")]
#[derive(Debug)]
pub(super) struct OpenNonces {
    nonces: Nonces,
    /// How many were accepted before the time of their signature, by that.
    ahead: std::collections::BTreeMap<i64, usize>,
}

#[cfg(feature = "web-bot-auth")]
impl OpenNonces {
    pub(super) fn new(max: usize) -> Self {
        let mut nonces = Nonces::new(max);
        nonces.share = (max / 16).max(1);
        Self {
            nonces,
            ahead: std::collections::BTreeMap::new(),
        }
    }

    /// Like [`Nonces::insert`], at the time `now`, for signatures that are
    /// accepted for `age` seconds.
    pub(super) fn insert(
        &mut self,
        owner: &[u8],
        nonce: Nonce,
        created: i64,
        now: i64,
        age: i64,
    ) -> bool {
        while let Some(first) = self.ahead.first_entry()
            && *first.key() <= now
        {
            first.remove();
        }
        let is_ahead = created > now;
        if is_ahead && self.ahead.values().sum::<usize>() >= self.nonces.max / 2 {
            return false;
        }
        let oldest = now.saturating_sub(age);
        let is_new = self.nonces.insert(owner, nonce, created, oldest);
        if is_ahead && is_new {
            *self.ahead.entry(created).or_default() += 1;
        }
        is_new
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

    /// Whoever has any number of keys and hosts does not keep others out.
    #[cfg(feature = "web-bot-auth")]
    #[test]
    fn many_owners_harm_no_new_signatures() {
        const MAX: usize = 1000;
        let hash = |n: usize| {
            let mut nonce = [0; 32];
            nonce[..8].copy_from_slice(&n.to_le_bytes());
            nonce
        };
        for ahead in [0, 59] {
            let mut nonces = OpenNonces::new(MAX);
            let mut refused = 0;
            for n in 0..10 * MAX {
                // 100 of them in a second, and one of a busy agent and a new
                // one, which take a second to arrive.
                let now = 10_000 + i64::try_from(n / 100).unwrap();
                let owner = n.to_le_bytes();
                nonces.insert(&owner, hash(n), now + ahead, now, 86_400);
                if n % 25 == 0 {
                    let new = [b"new", &owner[..]].concat();
                    for owner in [b"busy".as_slice(), &new] {
                        let is_new = nonces.insert(owner, hash(n), now - 1, now, 86_400);
                        refused += usize::from(!is_new);
                        let again = nonces.insert(owner, hash(n), now - 1, now, 86_400);
                        assert!(!again);
                    }
                }
            }
            assert_eq!(refused, 0, "{ahead}");
            assert!(nonces.nonces.len <= MAX);
            assert_eq!(nonces.nonces.ages.len(), nonces.nonces.keys.len());
            assert!(nonces.ahead.values().sum::<usize>() <= MAX / 2);
        }
        // An owner with more than its share loses its own.
        let mut nonces = OpenNonces::new(MAX);
        assert!(nonces.insert(b"a", hash(0), 100, 100, 86_400));
        for n in 0..2 * MAX {
            assert!(nonces.insert(b"b", hash(n), 101 + i64::try_from(n).unwrap(), 5000, 86_400));
        }
        assert!(!nonces.insert(b"a", hash(0), 100, 5000, 86_400));
        assert!(nonces.insert(b"a", hash(1), 100, 5000, 86_400));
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
