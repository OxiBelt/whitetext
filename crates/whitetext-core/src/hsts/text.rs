//! Known HSTS Hosts as text, to keep them between runs of a user agent.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use super::known_hosts::Entry;
use super::{KnownHosts, domain_name};
use crate::date::HttpDate;

/// The first line of the text.
const HEADER: &str = "# HSTS hosts: name, end of the policy in Unix time, includeSubDomains";

impl KnownHosts {
    /// The hosts that responses named and whose policy has not ended at
    /// `now`, as text that [`merge_text`](Self::merge_text) reads: a line
    /// for each, with its name, the end of its policy in seconds since the
    /// Unix epoch and, if so, `includeSubDomains`, separated by spaces.
    ///
    /// Declared hosts ([`preload`](Self::preload)) are left out: the
    /// application declares them again. The text tells which sites were
    /// visited, so keep it as private as a browsing history.
    pub fn to_text(&self, now: HttpDate) -> String {
        let mut text = String::from(HEADER);
        text.push('\n');
        for (name, entry) in &self.learned {
            if entry.is_expired(now) {
                continue;
            }
            // Writing to a `String` does not fail.
            let _ = write!(text, "{name} {}", entry.expires.unix_secs());
            text.push_str(if entry.include_subdomains {
                " includeSubDomains\n"
            } else {
                "\n"
            });
        }
        text
    }

    /// Adds the hosts of `text`, written by [`to_text`](Self::to_text), and
    /// returns how many. Those whose policy has ended at `now`, and those
    /// that a response already named, whose policy is newer, are skipped.
    /// Empty lines and lines that start with `#` do not count.
    ///
    /// If that makes more hosts than the
    /// [limit](Self::with_max_hosts), some give way as for a new host, and
    /// lose their protection: read a text with the limit of the hosts that
    /// it was written from, or a higher one.
    ///
    /// Nothing changes if a line is invalid: going on without the hosts of
    /// a damaged file would silently give up their protection.
    pub fn merge_text(&mut self, text: &str, now: HttpDate) -> Result<usize, InvalidText> {
        let mut entries = Vec::new();
        for (index, line) in text.lines().enumerate() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let entry = parse_line(line).ok_or(InvalidText { line: index + 1 })?;
            entries.push(entry);
        }
        self.remove_expired(now);
        entries.retain(|(_, entry)| !entry.is_expired(now));
        Ok(self.insert_new(entries))
    }
}

fn parse_line(line: &str) -> Option<(String, Entry)> {
    let mut words = line.split_ascii_whitespace();
    let name = domain_name(words.next()?)?;
    let expires = HttpDate::from_unix_secs(words.next()?.parse().ok()?)?;
    let include_subdomains = match words.next() {
        None => false,
        Some("includeSubDomains") => true,
        Some(_) => return None,
    };
    if words.next().is_some() {
        return None;
    }
    let entry = Entry {
        expires,
        include_subdomains,
    };
    Some((name, entry))
}

/// The text given to [`KnownHosts::merge_text`] is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidText {
    line: usize,
}

impl InvalidText {
    /// The number of the first invalid line, from 1.
    pub fn line(&self) -> usize {
        self.line
    }
}

impl fmt::Display for InvalidText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid HSTS host in line {}", self.line)
    }
}

impl core::error::Error for InvalidText {}
