//! `hsts_hosts`: the Known HSTS Hosts of a user agent (RFC 6797 §8,
//! `whitetext_core::hsts::KnownHosts`).
//!
//! The input is a program for a small store: each step notes a policy,
//! declares or removes a host, upgrades a request, saves and loads the
//! hosts, or lets time pass, for a host picked from a small set of names
//! and other ways to write them. The store must agree with a separate model
//! of §8, but for the hosts that it evicted when it was full.

use std::collections::BTreeMap;

use whitetext_core::date::HttpDate;
use whitetext_core::hsts::{KnownHosts, Policy};
use whitetext_core::{Method, RequestHead, Uri};

use crate::input::Input;

/// A host as a URI has it, and the name it stands for; none for an address.
const HOSTS: [(&str, Option<&str>); 14] = [
    ("example.com", Some("example.com")),
    ("EXAMPLE.com.", Some("example.com")),
    ("ex%61mple.com", Some("example.com")),
    ("www.example.com", Some("www.example.com")),
    ("www%2Eexample%2ecom", Some("www.example.com")),
    ("a.www.example.com", Some("a.www.example.com")),
    ("notexample.com", Some("notexample.com")),
    ("example.org", Some("example.org")),
    ("b.example.org", Some("b.example.org")),
    ("com", Some("com")),
    ("localhost", Some("localhost")),
    ("192.0.2.1", None),
    ("[2001:db8::1]", None),
    ("a..example.com", None),
];

const MAX_HOSTS: usize = 5;

/// What the store should know, without its limit.
#[derive(Default)]
struct Model {
    /// The end of the policy, and whether it covers subdomains.
    learned: BTreeMap<&'static str, (i64, bool)>,
    declared: BTreeMap<&'static str, bool>,
}

impl Model {
    fn applies(&self, name: &str) -> bool {
        let covers = |host: &str, subdomains: bool| {
            let below = name.strip_suffix(host).is_some_and(|n| n.ends_with('.'));
            name == host || (subdomains && below)
        };
        let mut learned = self.learned.iter();
        learned.any(|(host, &(_, subdomains))| covers(host, subdomains))
            || self.declared.iter().any(|(host, &s)| covers(host, s))
    }

    /// Forgets what the store evicted, after checking that it had to, and
    /// that everything else is the same.
    fn check(&mut self, hosts: &KnownHosts, added: Option<&str>) {
        let kept: Vec<_> = hosts.iter().filter(|h| h.expires.is_some()).collect();
        assert_eq!(hosts.len(), kept.len() + self.declared.len());
        for host in &kept {
            let ends = host.expires.unwrap().unix_secs();
            let expected = self.learned.get(host.name);
            assert_eq!(expected, Some(&(ends, host.include_subdomains)));
        }
        assert_eq!(kept.len(), self.learned.len().min(MAX_HOSTS));
        self.learned
            .retain(|name, _| kept.iter().any(|h| h.name == *name));
        if let Some(added) = added {
            assert!(self.learned.contains_key(added), "{added} was evicted");
        }
    }
}

/// The `hsts_hosts` fuzz target.
pub fn hsts_hosts(data: &[u8]) {
    let mut input = Input::new(data);
    let mut hosts = KnownHosts::new().with_max_hosts(MAX_HOSTS);
    let mut model = Model::default();
    let mut now = 1_700_000_000_i64;
    for _ in 0..64 {
        if input.is_empty() {
            break;
        }
        let op = input.byte();
        let (host, name) = *input.pick(&HOSTS);
        let subdomains = op & 0x80 != 0;
        let time = HttpDate::from_unix_secs(now).unwrap();
        // As the store does at every step that looks at policies.
        hosts.remove_expired(time);
        model.learned.retain(|_, (ends, _)| *ends >= now);
        let mut added = None;
        match op % 8 {
            0..=2 => {
                let max_age = u64::from(input.byte() % 32);
                let policy = Policy::new(max_age).with_subdomains(subdomains);
                let noted = hosts.note(host, policy, time);
                assert_eq!(noted, name.is_some() && max_age > 0);
                if let Some(name) = name {
                    if noted {
                        let ends = now + i64::try_from(max_age).unwrap();
                        model.learned.insert(name, (ends, subdomains));
                        added = Some(name);
                    } else {
                        model.learned.remove(name);
                    }
                }
            }
            3 => {
                assert_eq!(hosts.preload(host, subdomains), name.is_some());
                if let Some(name) = name {
                    model.declared.insert(name, subdomains);
                }
            }
            4 => {
                let known = name.is_some_and(|name| {
                    let learned = model.learned.remove(name).is_some();
                    model.declared.remove(name).is_some() || learned
                });
                assert_eq!(hosts.remove(host), known);
            }
            5 => {
                let text = hosts.to_text(time);
                hosts.clear();
                let loaded = hosts.merge_text(&text, time);
                assert_eq!(loaded, Ok(model.learned.len()));
            }
            6 => now += i64::from(input.byte() % 16),
            _ => {}
        }
        model.check(&hosts, added);
        let time = HttpDate::from_unix_secs(now).unwrap();
        model.learned.retain(|_, (ends, _)| *ends >= now);
        for (host, name) in HOSTS {
            let applies = name.is_some_and(|name| model.applies(name));
            assert_eq!(hosts.applies_to(host, time), applies, "{host}");
        }
        let applies = name.is_some_and(|name| model.applies(name));
        upgrade(&mut hosts, host, op, applies, time);
    }
}

/// §8.3 step 5: the scheme and the default port change, nothing else.
fn upgrade(hosts: &mut KnownHosts, host: &str, op: u8, applies: bool, now: HttpDate) {
    let (port, secured) = match op >> 3 & 3 {
        0 => ("", ""),
        1 => (":80", ":443"),
        2 => (":8080", ":8080"),
        _ => (":443", ":443"),
    };
    let Ok(uri) = Uri::from_bytes(format!("http://{host}{port}/a?b").as_bytes()) else {
        return;
    };
    let expected = format!("https://{host}{secured}/a?b");
    let expected = applies.then(|| Uri::from_bytes(expected.as_bytes()).unwrap());
    assert_eq!(hosts.upgrade_uri(&uri, now), expected);
    let mut head = RequestHead::from_uri(Method::GET, uri.clone());
    assert_eq!(hosts.upgrade(&mut head, now), applies);
    let sent = RequestHead::from_uri(Method::GET, expected.unwrap_or(uri));
    assert_eq!(head.scheme, sent.scheme);
    assert_eq!(head.authority, sent.authority);
    assert_eq!(head.path, sent.path);
}
