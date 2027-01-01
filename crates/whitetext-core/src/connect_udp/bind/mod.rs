//! Bound UDP proxying (draft-ietf-masque-connect-udp-listen-16): a UDP
//! tunnel through which a client reaches any number of hosts, from a
//! public address of the proxy that they can send to.
//!
//! A client asks for it with a `connect-udp` request that carries
//! `Connect-UDP-Bind: ?1` ([`is_signaled`], §6). The request has the target
//! `*` for the host and the port, or a target of its own, to which a proxy
//! without this extension opens a plain tunnel ([`BindScope`], §2). A proxy
//! that serves it answers with the same field and with the addresses that
//! it listens on in `Proxy-Public-Address` ([`public_addresses`], §7).
//!
//! ```
//! use whitetext_core::connect_udp::Template;
//! use whitetext_core::connect_udp::bind::{self, BindScope};
//!
//! let template = Template::parse(
//!     "https://example.org/.well-known/masque/udp/{target_host}/{target_port}/",
//! )?;
//! let uri = bind::expand(&template, &BindScope::Any)?;
//! assert_eq!(
//!     uri.to_string(),
//!     "https://example.org/.well-known/masque/udp/%2A/%2A/"
//! );
//! let found = bind::match_scope(&template, uri.path_and_query().as_str())?;
//! assert_eq!(found, BindScope::Any);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! UDP payloads travel in HTTP Datagrams whose Context ID either end
//! registered with a `COMPRESSION_ASSIGN` capsule ([`BindCapsule`], §3): a
//! compressed context stands for one peer, and the uncompressed one, which
//! only the client opens, has the peer's address in each datagram (§4, §5).
//! [`Contexts`] keeps the ones of a tunnel at either end.

mod capsules;
mod contexts;

use alloc::string::ToString;
use alloc::vec::Vec;
use core::net::SocketAddr;

use crate::header::{HeaderMap, HeaderName, HeaderValue};
use crate::message::RequestHead;
use crate::sf::{BareItem, Item, List};
use crate::uri::Uri;
use crate::uri::percent;
use crate::uri_template::Variables;

use super::{InvalidTemplate, RequestError, Target, TargetError, Template, UPGRADE_TOKEN};
use crate::masque;

pub use capsules::{
    BindCapsule, BindViolation, COMPRESSION_ACK, COMPRESSION_ASSIGN, COMPRESSION_CLOSE, Context,
    MAX_DATAGRAM, decode_uncompressed, encode_uncompressed,
};
pub use contexts::{BindError, ContextEvent, Contexts, Datagram, Received, Role};

/// What a client asks for in `target_host` and `target_port` (§2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum BindScope {
    /// `*` for both: a bound tunnel or none.
    Any,
    /// A target: a bound tunnel, in which Context ID 0 goes to it as in
    /// RFC 9298 (§3), or from a proxy without the extension a tunnel to it
    /// alone.
    Target(Target),
}

/// The URI of a request for `scope` (§2): `template` expanded with its
/// target, or with `*`, percent-encoded, for both variables.
pub fn expand(template: &Template, scope: &BindScope) -> Result<Uri, InvalidTemplate> {
    expand_with(template, scope, &Variables::new())
}

/// Like [`expand`], with values for the template's other variables in
/// `extra`; its `target_host` and `target_port` are ignored.
pub fn expand_with(
    template: &Template,
    scope: &BindScope,
    extra: &Variables,
) -> Result<Uri, InvalidTemplate> {
    match scope {
        BindScope::Target(target) => template.expand_with(target, extra),
        BindScope::Any => {
            let mut vars = extra.clone();
            vars.set("target_host", "*");
            vars.set("target_port", "*");
            template.0.expand(&vars)
        }
    }
}

/// The scope of a request for a bound tunnel whose path and query are
/// `path_and_query` (§2). Fails with [`TargetError::NoMatch`] when the
/// request does not match `template`, and as for a malformed target when
/// only one of the variables is `*`. A `*` counts whether it is
/// percent-encoded, as clients must send it, or not, as an intermediary
/// may leave it.
pub fn match_scope(template: &Template, path_and_query: &str) -> Result<BindScope, TargetError> {
    let vars = template
        .0
        .match_variables(path_and_query, true)
        .ok_or(TargetError::NoMatch)?;
    let host = vars.get("target_host").ok_or(TargetError::InvalidHost)?;
    let port = vars.get("target_port").ok_or(TargetError::InvalidPort)?;
    let is_any = |value: &str| percent::decode(value.as_bytes()).is_ok_and(|v| *v == *b"*");
    match (is_any(host), is_any(port)) {
        (true, true) => Ok(BindScope::Any),
        (true, false) => Err(TargetError::InvalidHost),
        (false, true) => Err(TargetError::InvalidPort),
        (false, false) => template.match_target(path_and_query).map(BindScope::Target),
    }
}

/// Checks a UDP proxying request that asks for a bound tunnel
/// ([`is_signaled`]) as [`check_request`](super::check_request) does, and
/// finds its scope in its path and query with `template`.
pub fn check_request(head: &RequestHead, template: &Template) -> Result<BindScope, RequestError> {
    if !super::is_connect_udp(head) {
        return Err(RequestError::NotConnectUdp);
    }
    if !masque::is_valid_request(head, UPGRADE_TOKEN) {
        return Err(RequestError::Malformed);
    }
    let path = head.path.as_ref().ok_or(RequestError::Malformed)?;
    Ok(match_scope(template, path.as_str())?)
}

/// Whether `headers` ask for a bound tunnel, in a request, or grant one, in
/// a successful response: `Connect-UDP-Bind: ?1` (§6). Any other value, a
/// field sent in several lines (which makes it a List) or a value that
/// does not parse counts as absent; parameters are ignored.
pub fn is_signaled(headers: &HeaderMap) -> bool {
    let mut lines = headers.get_all(HeaderName::CONNECT_UDP_BIND).peekable();
    if lines.peek().is_none() {
        return false;
    }
    Item::parse_lines(lines)
        .ok()
        .and_then(|item| item.bare_item.as_boolean())
        .unwrap_or(false)
}

/// The value `?1` of `Connect-UDP-Bind` (§6).
pub fn header_value() -> HeaderValue {
    HeaderValue::from_static("?1")
}

/// The addresses in the `Proxy-Public-Address` field of a response (§7), on
/// which the proxy receives packets for the client, or `None` when there is
/// no such field or it is not a list of addresses with ports. IPv6
/// addresses have no zone.
pub fn public_addresses(headers: &HeaderMap) -> Option<Vec<SocketAddr>> {
    let mut lines = headers.get_all(HeaderName::PROXY_PUBLIC_ADDRESS).peekable();
    lines.peek()?;
    let list = List::parse_lines(lines).ok()?;
    let addresses = list.iter().map(|entry| {
        let text = entry.as_item()?.bare_item.as_string()?;
        // `SocketAddr` takes a numeric zone, which `IP-literal` has not.
        if text.contains('%') {
            return None;
        }
        text.parse().ok()
    });
    addresses.collect()
}

/// The value of `Proxy-Public-Address` for `addresses` (§7), or `None` when
/// there are none, since a proxy has to have one.
pub fn public_addresses_value(addresses: &[SocketAddr]) -> Option<HeaderValue> {
    if addresses.is_empty() {
        return None;
    }
    let addresses = addresses.iter().copied().map(without_zone);
    let list: List = addresses
        .map(|address| BareItem::String(address.to_string()))
        .collect();
    list.to_header_value().ok()
}

/// `address` without the zone and flow label of IPv6, which the wire format
/// has no place for.
fn without_zone(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip(), address.port())
}

#[cfg(test)]
mod contexts_tests;
#[cfg(test)]
mod tests;
