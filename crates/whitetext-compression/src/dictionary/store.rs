//! A client's dictionaries (RFC 9842 §2.2).

use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::Uri;
use whitetext_core::cache::CachePolicy;
use whitetext_core::date::HttpDate;

use super::pattern::Origin;
use super::{Dictionary, MatchPattern, UseAsDictionary};

/// The most dictionaries of one origin, so that one site cannot push out
/// those of the others or make every request compare many patterns.
const MAX_PER_ORIGIN: usize = 32;

/// The dictionaries that a client has, and the choice of one for a request.
///
/// The store does not tell whether a URL is a secure context, which the
/// caller has to check before it uses dictionaries (§8). Dictionaries are as
/// good for tracking as cookies: a client that separates or clears its
/// cookies does the same with the store (§10).
#[derive(Clone, Debug)]
pub struct Store {
    /// The most recent last.
    entries: Vec<Entry>,
    bytes: usize,
    max_bytes: usize,
}

#[derive(Clone, Debug)]
struct Entry {
    uri: Uri,
    pattern: MatchPattern,
    destinations: Vec<String>,
    id: String,
    dictionary: Dictionary,
    policy: CachePolicy,
}

impl Store {
    /// An empty store that keeps at most `max_bytes` of dictionaries.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            entries: Vec::new(),
            bytes: 0,
            max_bytes,
        }
    }

    /// Keeps `dictionary`, the content of the response to a request for
    /// `uri` with the field `field`. `policy` has the caching fields of the
    /// response. Returns whether it is kept: the type has to be `raw`, the
    /// pattern valid, and the response one that a cache may store and that
    /// is fresh at `now` (§2.2.1).
    ///
    /// It takes the place of an earlier dictionary from the same URL, or
    /// with the same absolute path as its `match`, and of the oldest ones
    /// that there is no room for.
    pub fn insert(
        &mut self,
        uri: &Uri,
        field: &UseAsDictionary,
        dictionary: Dictionary,
        policy: CachePolicy,
        now: HttpDate,
    ) -> bool {
        let Ok(pattern) = MatchPattern::new(field.pattern(), uri) else {
            return false;
        };
        let len = dictionary.data().len();
        if !field.is_raw() || !policy.is_storable() || !policy.is_fresh(now) || len > self.max_bytes
        {
            return false;
        }
        let destinations = field.match_dest();
        let origin = pattern.origin().clone();
        self.retain(|entry| {
            let replaced = *entry.pattern.origin() == origin
                && (entry.uri == *uri
                    || (entry.pattern.as_str() == pattern.as_str()
                        && pattern.as_str().starts_with('/')
                        && entry.destinations == destinations));
            !replaced && entry.policy.is_fresh(now)
        });
        while self.bytes > self.max_bytes - len {
            self.remove(0);
        }
        let mut of_origin = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| *entry.pattern.origin() == origin);
        if let Some((oldest, _)) = of_origin.next()
            && of_origin.count() + 1 >= MAX_PER_ORIGIN
        {
            self.remove(oldest);
        }
        self.bytes += len;
        self.entries.push(Entry {
            uri: uri.clone(),
            pattern,
            destinations: destinations.to_vec(),
            id: field.dictionary_id().into(),
            dictionary,
            policy,
        });
        true
    }

    /// The best dictionary for a request for `uri` at `now`, and its
    /// identifier, for [`offer`](super::offer).
    ///
    /// `destination` is the destination of the request in the Fetch
    /// Standard; `None` for a client without destinations, for which
    /// `match-dest` has no meaning (§2.1.2). Among several, one that names
    /// the destination wins, then the one with the longest `match`, then
    /// the most recent one (§2.2.3).
    pub fn select(
        &self,
        uri: &Uri,
        destination: Option<&str>,
        now: HttpDate,
    ) -> Option<(&Dictionary, &str)> {
        let named = |entry: &Entry| match destination {
            Some(destination) => entry.destinations.iter().any(|d| d == destination),
            None => false,
        };
        self.entries
            .iter()
            .filter(|entry| destination.is_none() || entry.destinations.is_empty() || named(entry))
            .filter(|entry| entry.pattern.matches(uri) && entry.policy.is_fresh(now))
            // Of equal ones, this is the last.
            .max_by_key(|entry| (named(entry), entry.pattern.as_str().len()))
            .map(|entry| (&entry.dictionary, entry.id.as_str()))
    }

    /// Removes the dictionaries of the origin of `uri`.
    pub fn remove_origin(&mut self, uri: &Uri) {
        if let Some(origin) = Origin::of(uri) {
            self.retain(|entry| *entry.pattern.origin() != origin);
        }
    }

    /// Removes all dictionaries.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
    }

    /// The number of dictionaries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there is no dictionary.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn retain(&mut self, keep: impl Fn(&Entry) -> bool) {
        self.entries.retain(keep);
        let len = |entry: &Entry| entry.dictionary.data().len();
        self.bytes = self.entries.iter().map(len).sum();
    }

    fn remove(&mut self, index: usize) {
        let entry = self.entries.remove(index);
        self.bytes -= entry.dictionary.data().len();
    }
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
