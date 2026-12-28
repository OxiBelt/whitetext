//! HTTP Strict Transport Security (HSTS, RFC 6797): the
//! `Strict-Transport-Security` response field and a user agent's Known
//! HSTS Hosts.
//!
//! A host that sends the field over a secure transport asks user agents
//! to reach it over `https` only, for `max-age` seconds after each
//! response, and with `includeSubDomains` its subdomains too (§5).
//!
//! Servers send a [`Policy`] in every response over a secure transport,
//! never over a cleartext one (§7.2), where they redirect to
//! [`https_location`] instead. User agents keep the policies in
//! [`KnownHosts`], which turns `http` requests to those hosts into
//! `https` ones ([`KnownHosts::upgrade`]) before anything is sent.
//!
//! ```
//! use whitetext_core::date::HttpDate;
//! use whitetext_core::hsts::{KnownHosts, Policy};
//! use whitetext_core::{HeaderMap, HeaderName, Method, RequestHead, Uri};
//!
//! // The server's policy: one year, for the host and its subdomains.
//! let policy = Policy::new(31_536_000).with_subdomains(true);
//! let mut response = HeaderMap::new();
//! response.insert(HeaderName::STRICT_TRANSPORT_SECURITY, policy.to_header_value());
//!
//! // The user agent notes it from a response received over TLS.
//! let now = HttpDate::from_unix_secs(1_800_000_000).unwrap();
//! let mut hosts = KnownHosts::new();
//! hosts.store_response("example.com", &response, now);
//!
//! // From then on `http` requests become `https` ones.
//! let uri = Uri::from_bytes(b"http://www.example.com:80/a")?;
//! let mut head = RequestHead::from_uri(Method::GET, uri);
//! assert!(hosts.upgrade(&mut head, now));
//! assert_eq!(head.scheme.unwrap().as_str(), "https");
//! assert_eq!(head.authority.unwrap().as_str(), "www.example.com:443");
//! # Ok::<(), whitetext_core::uri::InvalidUri>(())
//! ```
//!
//! # What the user agent must see to
//!
//! - Only responses that came over a secure transport without any error
//!   count ([`KnownHosts::store_response`], §8.1): a field received in
//!   cleartext, or over TLS whose certificate was not verified, could
//!   come from an attacker.
//! - A connection to a known host must fail on any TLS error, with no way
//!   for the user to go on (§8.4, §12.1).
//! - The hosts must outlive the process to protect its next first request:
//!   [`KnownHosts::to_text`] and [`KnownHosts::merge_text`] write and read
//!   them.
//! - The hosts tell which sites were visited, and servers can use them to
//!   recognize a user agent (§14.9): clear them with the other browsing
//!   state.
//!
//! Host names must already be ASCII, internationalized ones as A-labels
//! (§10): this module does not map U-labels, and a [`Uri`](crate::Uri)
//! cannot hold them.

mod known_hosts;
mod location;
#[cfg(test)]
mod tests;
mod text;

use alloc::borrow::Cow;
use alloc::collections::BTreeSet;
use alloc::string::String;
use core::fmt;

use crate::field::{Cursor, InvalidField};
use crate::{HeaderMap, HeaderName, HeaderValue};

pub use known_hosts::{DEFAULT_MAX_HOSTS, KnownHost, KnownHosts};
pub use location::https_location;
pub use text::InvalidText;

/// An HSTS Policy (§5.2), the value of a `Strict-Transport-Security`
/// field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Policy {
    max_age: u64,
    include_subdomains: bool,
}

impl Policy {
    /// The policy to use `https` for `max_age` seconds after the response
    /// (§6.1.1), for the host alone. With 0 it ends an earlier policy of
    /// the host.
    pub const fn new(max_age: u64) -> Self {
        Self {
            max_age,
            include_subdomains: false,
        }
    }

    /// Whether the policy covers every subdomain of the host too
    /// (`includeSubDomains`, §6.1.2). All of them must then be served over
    /// `https`, on every port (§11.4).
    pub const fn with_subdomains(mut self, include: bool) -> Self {
        self.include_subdomains = include;
        self
    }

    /// The seconds the policy lasts.
    pub const fn max_age(&self) -> u64 {
        self.max_age
    }

    /// Whether the policy covers the subdomains.
    pub const fn include_subdomains(&self) -> bool {
        self.include_subdomains
    }

    /// Parses a field value (§6.1).
    ///
    /// Directives may come in any order, with empty ones between them, and
    /// unknown ones are skipped. The whole value is refused if anything in
    /// it is off the grammar, a directive is repeated, `max-age` is missing
    /// or not a number of seconds, or `includeSubDomains` has a value. A
    /// `max-age` too large for a `u64` is the largest one.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidField> {
        let mut cursor = Cursor::new(value);
        let mut seen = BTreeSet::new();
        let mut max_age = None;
        let mut include_subdomains = false;
        loop {
            cursor.skip_ows();
            if let Some(name) = cursor.token() {
                if !seen.insert(name.to_ascii_lowercase()) {
                    return Err(InvalidField);
                }
                let value = directive_value(&mut cursor)?;
                if name.eq_ignore_ascii_case("max-age") {
                    max_age = Some(seconds(&value.ok_or(InvalidField)?)?);
                } else if name.eq_ignore_ascii_case("includeSubDomains") {
                    if value.is_some() {
                        return Err(InvalidField);
                    }
                    include_subdomains = true;
                }
            }
            if cursor.is_empty() {
                break;
            }
            if !cursor.eat(b';') {
                return Err(InvalidField);
            }
        }
        Ok(Self {
            max_age: max_age.ok_or(InvalidField)?,
            include_subdomains,
        })
    }

    /// The policy of a response's fields. Only the first
    /// `Strict-Transport-Security` field counts, whatever the others hold
    /// (§8.1); `None` if there is none or it is invalid.
    pub fn from_headers(headers: &HeaderMap) -> Option<Self> {
        let value = headers.get(HeaderName::STRICT_TRANSPORT_SECURITY)?;
        Self::parse(value.as_bytes()).ok()
    }

    /// The field value.
    // A number and fixed names hold no byte that a field value may not.
    #[allow(clippy::expect_used)]
    pub fn to_header_value(&self) -> HeaderValue {
        let text = alloc::format!("{self}");
        HeaderValue::from_vec(text.into_bytes()).expect("a policy is a valid field value")
    }
}

impl fmt::Display for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "max-age={}", self.max_age)?;
        if self.include_subdomains {
            f.write_str("; includeSubDomains")?;
        }
        Ok(())
    }
}

/// The value of a directive after its name, if it has one, and the
/// whitespace after it. The grammar is that of RFC 2616, whose implied
/// `*LWS` allows whitespace around `=`.
fn directive_value<'a>(cursor: &mut Cursor<'a>) -> Result<Option<Cow<'a, [u8]>>, InvalidField> {
    cursor.skip_ows();
    if !cursor.eat(b'=') {
        return Ok(None);
    }
    cursor.skip_ows();
    let value = cursor.token_or_quoted()?.ok_or(InvalidField)?;
    cursor.skip_ows();
    Ok(Some(value))
}

/// `delta-seconds`, `1*DIGIT`, saturating.
fn seconds(value: &[u8]) -> Result<u64, InvalidField> {
    if value.is_empty() {
        return Err(InvalidField);
    }
    value.iter().try_fold(0u64, |n, &b| match b {
        b'0'..=b'9' => Ok(n.saturating_mul(10).saturating_add(u64::from(b - b'0'))),
        _ => Err(InvalidField),
    })
}

/// The form in which a domain name is stored and compared: lowercase, with
/// percent-encodings decoded and without the final dot of a fully
/// qualified name, which names the same host. `None` if `host` is an IP
/// address (§8.1.1, §8.3) or no domain name: empty, with an empty label,
/// over 253 octets, or with a character that a URI cannot hold as it is.
/// Labels are not held to letters, digits and hyphens: resolvers take
/// others, such as underscores.
fn domain_name(host: &str) -> Option<String> {
    use crate::uri::{Host, percent};
    let decoded = percent::decode(host.as_bytes()).ok()?;
    let mut name = String::from_utf8(decoded).ok()?;
    if name.ends_with('.') {
        name.pop();
    }
    if !matches!(Host::parse(name.as_bytes()), Ok(Host::Name(_))) {
        return None;
    }
    let valid = name.len() <= 253
        // A `%` left after decoding would decode to another name next time.
        && name.bytes().all(|b| b.is_ascii_graphic() && b != b'%')
        && name.split('.').all(|label| !label.is_empty());
    name.make_ascii_lowercase();
    valid.then_some(name)
}
