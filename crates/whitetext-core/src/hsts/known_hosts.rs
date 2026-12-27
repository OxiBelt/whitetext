//! The Known HSTS Hosts of a user agent (RFC 6797 §8).

use alloc::collections::{BTreeMap, BinaryHeap};
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Reverse;

use super::{Policy, domain_name};
use crate::date::HttpDate;
use crate::uri::Authority;
use crate::{HeaderMap, HeaderName, HeaderValue, RequestHead, Scheme, Uri};

/// How many hosts [`KnownHosts`] keeps by default.
pub const DEFAULT_MAX_HOSTS: usize = 10_000;

/// The last representable time.
const NEVER: i64 = 253_402_300_799;

/// The hosts that a user agent reaches over `https` only (§8): those whose
/// responses said so and those the user or the application declared
/// ([`preload`](Self::preload), §12.2, §12.3).
///
/// It has no clock: callers pass the current time. Names compare without
/// regard to case, and a final dot does not make another host.
///
/// It holds up to [`DEFAULT_MAX_HOSTS`] hosts from responses, or
/// [`with_max_hosts`](Self::with_max_hosts). Beyond that a new host
/// replaces another one: of the domains (the last two labels) with the most
/// hosts, the one whose policy ends first, so that a server that makes up
/// subdomains pushes out its own before those of others. This knows no
/// public suffixes: all of `co.uk` counts as one domain, so a server below
/// such a suffix can push out others below it, and with enough registered
/// domains any host. [Declared](Self::preload) hosts never give way.
#[derive(Clone, Debug)]
pub struct KnownHosts {
    /// From responses, by [`domain_name`].
    pub(super) learned: BTreeMap<String, Entry>,
    /// Declared, by [`domain_name`], with whether subdomains are included.
    preloaded: BTreeMap<String, bool>,
    max_hosts: usize,
    /// No learned host expires before this time.
    next_expiry: HttpDate,
}

/// A learned policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) expires: HttpDate,
    pub(super) include_subdomains: bool,
}

/// A host of [`KnownHosts`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KnownHost<'a> {
    /// The domain name, in lowercase and without a final dot.
    pub name: &'a str,
    /// When the policy ends; `None` for a declared host, whose policy does
    /// not.
    pub expires: Option<HttpDate>,
    /// Whether the policy covers the subdomains.
    pub include_subdomains: bool,
}

impl Default for KnownHosts {
    fn default() -> Self {
        Self::new()
    }
}

impl KnownHosts {
    /// No hosts, with room for [`DEFAULT_MAX_HOSTS`].
    pub const fn new() -> Self {
        Self {
            learned: BTreeMap::new(),
            preloaded: BTreeMap::new(),
            max_hosts: DEFAULT_MAX_HOSTS,
            next_expiry: latest(),
        }
    }

    /// Keeps at most `max` hosts from responses; 0 keeps none, so that only
    /// declared hosts count. Declared ones are not limited.
    pub fn with_max_hosts(mut self, max: usize) -> Self {
        self.max_hosts = max;
        self.shrink();
        self
    }

    /// Processes the `Strict-Transport-Security` field of a response from
    /// `host` (§8.1) and returns its policy, if there is a valid one.
    ///
    /// Call it only for a response that came over a secure transport, with
    /// a verified certificate and no error: the field of any other response
    /// must be ignored. `host` is the host of the request's URI, as written
    /// there. A response without the field, or with an invalid one, changes
    /// nothing (§8.6).
    pub fn store_response(
        &mut self,
        host: &str,
        headers: &HeaderMap,
        now: HttpDate,
    ) -> Option<Policy> {
        let policy = Policy::from_headers(headers)?;
        self.note(host, policy, now);
        Some(policy)
    }

    /// Notes `host` as a Known HSTS Host with `policy`, received at `now`
    /// (§8.1.1), or forgets what its responses said if `max-age` is 0.
    /// Returns whether the host is noted now; an IP address never is.
    ///
    /// It changes the policy of `host` alone, not of its superdomains, and
    /// not that of a declared host.
    pub fn note(&mut self, host: &str, policy: Policy, now: HttpDate) -> bool {
        self.remove_expired(now);
        let Some(name) = domain_name(host) else {
            return false;
        };
        if policy.max_age() == 0 {
            self.learned.remove(&name);
            return false;
        }
        let expires = i64::try_from(policy.max_age())
            .ok()
            .and_then(|secs| now.checked_add_secs(secs))
            .unwrap_or(latest());
        self.insert(
            name,
            Entry {
                expires,
                include_subdomains: policy.include_subdomains(),
            },
        )
    }

    /// Adds or replaces a learned host, making room for it. Returns whether
    /// it was kept.
    fn insert(&mut self, name: String, entry: Entry) -> bool {
        if self.max_hosts == 0 {
            return false;
        }
        if !self.learned.contains_key(&name) {
            while self.learned.len() >= self.max_hosts {
                self.evict_one(&name);
            }
        }
        self.next_expiry = self.next_expiry.min(entry.expires);
        self.learned.insert(name, entry);
        true
    }

    /// Adds the learned hosts that are not there yet, makes room once for
    /// all of them, and returns how many of them were kept.
    pub(super) fn insert_new(&mut self, entries: Vec<(String, Entry)>) -> usize {
        let mut added = Vec::new();
        for (name, entry) in entries {
            if self.learned.contains_key(&name) {
                continue;
            }
            self.next_expiry = self.next_expiry.min(entry.expires);
            added.push(name.clone());
            self.learned.insert(name, entry);
        }
        self.shrink();
        let kept = added.iter().filter(|name| self.learned.contains_key(*name));
        kept.count()
    }

    /// Declares `host` an HSTS host (§12.2, §12.3) until it is
    /// [removed](Self::remove): no response changes that, not even one with
    /// `max-age=0`. Returns `false` for an IP address or an invalid name.
    pub fn preload(&mut self, host: &str, include_subdomains: bool) -> bool {
        let Some(name) = domain_name(host) else {
            return false;
        };
        self.preloaded.insert(name, include_subdomains);
        true
    }

    /// Whether the HSTS Policy applies to `host`, as written in a URI, at
    /// `now` (§8.2, §8.3 steps 1 to 5): it is a known host or a subdomain
    /// of one whose policy covers subdomains. Never for an IP address.
    pub fn applies_to(&self, host: &str, now: HttpDate) -> bool {
        let Some(name) = domain_name(host) else {
            return false;
        };
        let mut domain = name.as_str();
        // Only the host itself matches without `includeSubDomains`.
        let mut congruent = true;
        loop {
            let learned = self
                .learned
                .get(domain)
                .filter(|entry| !entry.is_expired(now))
                .map(|entry| entry.include_subdomains);
            let declared = self.preloaded.get(domain).copied();
            if [learned, declared]
                .into_iter()
                .flatten()
                .any(|include_subdomains| congruent || include_subdomains)
            {
                return true;
            }
            match domain.split_once('.') {
                Some((_, parent)) => domain = parent,
                None => return false,
            }
            congruent = false;
        }
    }

    /// Makes `head` a request over a secure transport if the policy applies
    /// to its host (§8.3), and returns whether it did: the scheme `http`
    /// becomes `https` (and `ws` becomes `wss`), port 80 becomes 443, and
    /// another port stays. A `Host` field that repeats the authority
    /// follows it.
    ///
    /// Do this for every request, those that follow a redirect included,
    /// before anything is sent or looked up for it.
    pub fn upgrade(&mut self, head: &mut RequestHead, now: HttpDate) -> bool {
        self.remove_expired(now);
        let (Some(scheme), Some(authority)) = (&head.scheme, &head.authority) else {
            return false;
        };
        let Some((scheme, secured)) = self.secured(scheme, authority, now) else {
            return false;
        };
        if let Some(secured) = secured {
            let repeats = head
                .headers
                .get(HeaderName::HOST)
                .is_some_and(|host| host.as_bytes() == authority.as_str().as_bytes());
            if repeats && let Ok(host) = HeaderValue::from_bytes(secured.as_str().as_bytes()) {
                head.headers.insert(HeaderName::HOST, host);
            }
            head.authority = Some(secured);
        }
        head.scheme = Some(scheme);
        true
    }

    /// The URI to load instead of `uri` (§8.3), if the policy applies to
    /// its host and its scheme is `http` or `ws`.
    pub fn upgrade_uri(&self, uri: &Uri, now: HttpDate) -> Option<Uri> {
        let authority = uri.authority()?;
        let (scheme, secured) = self.secured(uri.scheme()?, authority, now)?;
        Some(Uri::from_parts(
            Some(scheme),
            Some(secured.unwrap_or_else(|| authority.clone())),
            uri.path_and_query().clone(),
        ))
    }

    /// The secure scheme for `scheme` and, if the port changes, the
    /// authority for `authority`, if the policy applies.
    fn secured(
        &self,
        scheme: &Scheme,
        authority: &Authority,
        now: HttpDate,
    ) -> Option<(Scheme, Option<Authority>)> {
        let secure = match scheme.as_str() {
            "http" => Scheme::HTTPS,
            "ws" => Scheme::from_bytes(b"wss").ok()?,
            _ => return None,
        };
        if !self.applies_to(authority.host(), now) {
            return None;
        }
        let secured = if authority.port() == Some(80) {
            let text = alloc::format!("{}:443", authority.host());
            Some(Authority::from_bytes(text.as_bytes()).ok()?)
        } else {
            None
        };
        Some((secure, secured))
    }

    /// Forgets `host`, whether it was declared or its responses said so
    /// (§12.5), and returns whether it was known. A superdomain whose
    /// policy covers it still does.
    ///
    /// Only a deliberate choice of the user should lead here: it opens the
    /// host to the attacks that HSTS prevents.
    pub fn remove(&mut self, host: &str) -> bool {
        let Some(name) = domain_name(host) else {
            return false;
        };
        let learned = self.learned.remove(&name).is_some();
        self.preloaded.remove(&name).is_some() || learned
    }

    /// Forgets every host that responses named; declared ones stay.
    pub fn clear(&mut self) {
        self.learned.clear();
        self.next_expiry = latest();
    }

    /// Forgets the hosts whose policy ended before `now` (§8.1.1).
    /// [`note`](Self::note) and [`upgrade`](Self::upgrade) do so too.
    pub fn remove_expired(&mut self, now: HttpDate) {
        if now <= self.next_expiry {
            return;
        }
        self.learned.retain(|_, entry| !entry.is_expired(now));
        self.next_expiry = self
            .learned
            .values()
            .map(|entry| entry.expires)
            .min()
            .unwrap_or(latest());
    }

    /// The hosts, declared ones first, each in the order of their names. A
    /// host that was declared and named by a response comes twice; expired
    /// ones may be among them.
    pub fn iter(&self) -> impl Iterator<Item = KnownHost<'_>> {
        let declared = self.preloaded.iter().map(|(name, &include)| KnownHost {
            name,
            expires: None,
            include_subdomains: include,
        });
        let learned = self.learned.iter().map(|(name, entry)| KnownHost {
            name,
            expires: Some(entry.expires),
            include_subdomains: entry.include_subdomains,
        });
        declared.chain(learned)
    }

    /// How many hosts [`iter`](Self::iter) gives.
    pub fn len(&self) -> usize {
        self.preloaded.len() + self.learned.len()
    }

    /// Whether there are no hosts.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes one learned host, to make room for `new`.
    fn evict_one(&mut self, new: &str) {
        let mut sizes: BTreeMap<&str, usize> = BTreeMap::new();
        for name in self.learned.keys().map(String::as_str).chain([new]) {
            *sizes.entry(site(name)).or_default() += 1;
        }
        // On a tie, the site of the new host gives way.
        let largest = sizes
            .iter()
            .max_by_key(|&(&name, &size)| (size, name == site(new)))
            .map(|(&name, _)| name);
        let victim = self
            .learned
            .iter()
            .filter(|(name, _)| Some(site(name)) == largest)
            .min_by_key(|(_, entry)| entry.expires)
            // The new host may be the only one of its site.
            .or_else(|| self.learned.iter().min_by_key(|(_, entry)| entry.expires))
            .map(|(name, _)| name.clone());
        if let Some(victim) = victim {
            self.learned.remove(&victim);
        }
    }

    /// Removes the learned hosts beyond the limit, by the same rule but in
    /// one pass, however many there are.
    fn shrink(&mut self) {
        let Some(excess) = self.learned.len().checked_sub(self.max_hosts) else {
            return;
        };
        if excess == 0 {
            return;
        }
        let mut sites: BTreeMap<&str, Vec<(HttpDate, &str)>> = BTreeMap::new();
        for (name, entry) in &self.learned {
            let hosts = sites.entry(site(name)).or_default();
            hosts.push((entry.expires, name));
        }
        let mut largest: BinaryHeap<_> = sites
            .into_values()
            .map(|mut hosts| {
                // The policy that ends first comes last, to be popped.
                hosts.sort_unstable_by(|a, b| b.cmp(a));
                rank(hosts)
            })
            .collect();
        let mut victims = Vec::with_capacity(excess);
        while victims.len() < excess {
            let Some((_, _, mut hosts)) = largest.pop() else {
                break;
            };
            victims.extend(hosts.pop().map(|(_, name)| String::from(name)));
            largest.push(rank(hosts));
        }
        for victim in victims {
            self.learned.remove(&victim);
        }
    }
}

impl Entry {
    /// Whether the policy ended before `now` (§8.1.1: "an expiry date in
    /// the past").
    pub(super) fn is_expired(&self, now: HttpDate) -> bool {
        self.expires < now
    }
}

/// A site's learned hosts, by falling end of their policies. The largest
/// site compares greatest; of those as large, the one with the policy that
/// ends first.
type Site<'a> = (
    usize,
    Reverse<Option<(HttpDate, &'a str)>>,
    Vec<(HttpDate, &'a str)>,
);

fn rank(hosts: Vec<(HttpDate, &str)>) -> Site<'_> {
    (hosts.len(), Reverse(hosts.last().copied()), hosts)
}

/// The last two labels of `name`, which stand for whoever registered it.
fn site(name: &str) -> &str {
    let mut dots = name.rmatch_indices('.');
    match dots.nth(1) {
        Some((at, _)) => &name[at + 1..],
        None => name,
    }
}

/// The last representable time, for policies that end later.
const fn latest() -> HttpDate {
    match HttpDate::from_unix_secs(NEVER) {
        Some(date) => date,
        None => HttpDate::UNIX_EPOCH,
    }
}
