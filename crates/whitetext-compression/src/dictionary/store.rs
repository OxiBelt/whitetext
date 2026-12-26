//! A client's dictionaries (RFC 9842 §2.2).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use whitetext_core::Uri;
use whitetext_core::cache::CachePolicy;
use whitetext_core::date::HttpDate;

use super::pattern::{Budget, Origin};
use super::{Dictionary, MatchPattern, UseAsDictionary};

/// The most dictionaries of one origin, whose patterns a request to it is
/// compared with.
const MAX_PER_ORIGIN: usize = 32;

/// The most dictionaries, since each one is looked at for a request.
const MAX_ENTRIES: usize = 1024;

/// What a dictionary counts for besides its data, its URL and its pattern.
const OVERHEAD: usize = 512;

/// The dictionaries that a client has, and the choice of one for a request.
///
/// The store does not tell whether a URL is a secure context, which the
/// caller has to check before it uses dictionaries (§8). It has limits on
/// memory and on the time for a request, but any site can fill it, so that
/// the oldest dictionaries of the others go. Dictionaries are as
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
    /// When the response stops being fresh.
    expires: i64,
    /// What it counts for.
    size: usize,
}

impl Entry {
    fn is_fresh(&self, now: HttpDate) -> bool {
        now.unix_secs() < self.expires
    }
}

impl Store {
    /// An empty store that keeps at most `max_bytes` of dictionaries, which
    /// count with their URLs and patterns and some bytes more.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            entries: Vec::new(),
            bytes: 0,
            max_bytes,
        }
    }

    /// Whether [`insert`](Self::insert) would keep a dictionary of the
    /// response to a request for `uri` with the field `field`, apart from
    /// its length: the type has to be `raw`, the pattern valid, and the
    /// response one that a cache may store and that is fresh at `now`
    /// (§2.2.1). A client need not hold on to the content of others.
    pub fn accepts(
        &self,
        uri: &Uri,
        field: &UseAsDictionary,
        policy: &CachePolicy,
        now: HttpDate,
    ) -> bool {
        accept(uri, field, policy, now).is_some()
    }

    /// Keeps `dictionary`, the content of the response to a request for
    /// `uri` with the field `field`. `policy` has the caching fields of the
    /// response. Returns whether it is kept, which takes a dictionary that
    /// [`accepts`](Self::accepts) allows, that is not empty and that there
    /// is room for.
    ///
    /// It takes the place of an earlier dictionary from the same URL, or
    /// with the same absolute path as its `match`, and of the oldest ones
    /// that there is no room for.
    pub fn insert(
        &mut self,
        uri: &Uri,
        field: &UseAsDictionary,
        dictionary: Dictionary,
        policy: &CachePolicy,
        now: HttpDate,
    ) -> bool {
        let Some(pattern) = accept(uri, field, policy, now) else {
            return false;
        };
        let destinations = field.match_dest();
        let named: usize = destinations.iter().map(|d| d.len() + OVERHEAD / 8).sum();
        let len = dictionary.data().len();
        let size =
            OVERHEAD + uri.to_string().len() + field.dictionary_id().len() + named + pattern.size();
        let size = size.saturating_add(len);
        if len == 0 || size > self.max_bytes {
            return false;
        }
        let origin = pattern.origin().clone();
        self.retain(|entry| {
            let replaced = *entry.pattern.origin() == origin
                && (entry.uri == *uri
                    || (entry.pattern.as_str() == pattern.as_str()
                        && pattern.as_str().starts_with('/')
                        && entry.destinations == destinations));
            !replaced && entry.is_fresh(now)
        });
        while self.bytes > self.max_bytes - size || self.entries.len() >= MAX_ENTRIES {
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
        let left = policy.freshness_lifetime().saturating_sub(policy.age(now));
        let left = i64::try_from(left).unwrap_or(i64::MAX);
        self.bytes += size;
        self.entries.push(Entry {
            uri: uri.clone(),
            pattern,
            destinations: destinations.to_vec(),
            id: field.dictionary_id().into(),
            dictionary,
            expires: now.unix_secs().saturating_add(left),
            size,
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
    ///
    /// The time that comparing the patterns takes has a limit: with very
    /// long URLs and patterns that are made to take long, dictionaries of
    /// that origin may be passed over.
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
        let mut budget = Budget::new();
        self.entries
            .iter()
            .filter(|entry| destination.is_none() || entry.destinations.is_empty() || named(entry))
            .filter(|entry| entry.is_fresh(now) && entry.pattern.matches_within(uri, &mut budget))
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

    /// What the dictionaries count for, which is at most the limit.
    pub fn size(&self) -> usize {
        self.bytes
    }

    /// Whether there is no dictionary.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn retain(&mut self, keep: impl Fn(&Entry) -> bool) {
        self.entries.retain(keep);
        self.bytes = self.entries.iter().map(|entry| entry.size).sum();
    }

    fn remove(&mut self, index: usize) {
        let entry = self.entries.remove(index);
        self.bytes -= entry.size;
    }
}

/// The pattern of a dictionary that may be kept.
fn accept(
    uri: &Uri,
    field: &UseAsDictionary,
    policy: &CachePolicy,
    now: HttpDate,
) -> Option<MatchPattern> {
    if !field.is_raw() || !policy.is_storable() || !policy.is_fresh(now) {
        return None;
    }
    MatchPattern::new(field.pattern(), uri).ok()
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
