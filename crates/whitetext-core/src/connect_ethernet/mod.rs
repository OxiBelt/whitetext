//! Proxying Ethernet frames in HTTP
//! (draft-ietf-masque-connect-ethernet-18), without I/O.
//!
//! A client opens an Ethernet tunnel through a proxy with a request for the
//! `connect-ethernet` upgrade token, whose URI is the proxy's URI
//! [`Template`] (§3, §4). The tunnel uses the Capsule Protocol
//! ([`crate::capsule`]) and is one Ethernet link between its ends: whole
//! frames, without their Frame Check Sequence, travel in HTTP Datagrams with
//! Context ID 0 (§5, §6).
//!
//! ```
//! use whitetext_core::connect_ethernet::{self, Datagram, MacAddr, Template, parse_frame};
//!
//! let template = Template::parse("https://example.org/.well-known/masque/ethernet/")?;
//! let uri = template.expand()?;
//! assert_eq!(uri.path_and_query().as_str(), "/.well-known/masque/ethernet/");
//! assert!(template.match_variables(uri.path_and_query().as_str()).is_some());
//!
//! // An ARP request to every host, in an HTTP Datagram.
//! let mut frame = vec![0xff; 6];
//! frame.extend([0x02, 0, 0, 0, 0, 0x01, 0x08, 0x06]);
//! frame.extend([0; 28]);
//! let mut datagram = Vec::new();
//! connect_ethernet::encode_frame(&frame, &mut datagram);
//! let Some(Datagram::Ethernet(received)) = connect_ethernet::decode_datagram(&datagram) else {
//!     panic!("no frame");
//! };
//! let info = parse_frame(received)?;
//! assert_eq!(info.destination, MacAddr::BROADCAST);
//! assert_eq!(info.source, "02:00:00:00:00:01".parse()?);
//! assert_eq!(info.ether_type, 0x0806);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! [`check_request`] checks the HTTP/1.1 and HTTP/2 forms of the request
//! (§4.2, §4.4); [`check_response`] tells a client whether the response is
//! a success (§4.3, §4.5). A [`Link`] is one end of a tunnel: it makes the
//! capsules of frames and finds the frames in capsules, drops those that
//! are too large (§9.1) or that the [`SourceFilter`] does not allow (§10),
//! and counts them. [`parse_frame`], [`encode_frame`] and
//! [`decode_datagram`] are its parts.
//!
//! Ethernet proxying must run over TLS or QUIC (§4), which is for the
//! endpoint to see to. Over HTTP/1.1 a client must not send frames before
//! the 101 response (§10, RFC 9931).

mod frame;
mod link;
mod source;
#[cfg(test)]
mod tests;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::capsule::varint;
use crate::masque::{self, ProxyTemplate};
use crate::message::{RequestHead, ResponseHead};
use crate::status::StatusCode;
use crate::uri::{Authority, Scheme, Uri, percent};
use crate::uri_template::Variables;
use crate::version::Version;

pub use crate::masque::InvalidTemplate;
pub use frame::{
    FrameInfo, HEADER_LEN, InvalidFrame, InvalidMacAddr, MacAddr, VLAN_TAG_LEN, VlanTag,
    parse_frame,
};
pub use link::{DropCounts, DropReason, Link, Received};
pub use source::SourceFilter;

/// The upgrade token of Ethernet proxying (§4, §11.1).
pub const UPGRADE_TOKEN: &str = "connect-ethernet";

/// The Context ID of Ethernet frames (§5).
pub const ETHERNET_CONTEXT_ID: u64 = 0;

/// The registered well-known path of Ethernet proxies (§3, §11.2).
pub const DEFAULT_PATH: &str = "/.well-known/masque/ethernet/";

/// An Ethernet proxy's URI Template (§3), checked against every
/// requirement of §3: level 3 or lower, absolute with a scheme, an
/// authority and a path that starts with `/`, variables only in the path
/// and the query, only ASCII from 0x21 to 0x7E, and none of the `+`, `#`,
/// `.`, `/` and `;` operators.
///
/// The draft defines no variables. A template may have its own, such as
/// one that names a VLAN, which proxy and client agree on elsewhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template(ProxyTemplate);

impl Template {
    /// Parses and checks a template (§3).
    pub fn parse(template: &str) -> Result<Self, InvalidTemplate> {
        ProxyTemplate::parse(template).map(Self)
    }

    /// The template at the well-known location (§3): [`DEFAULT_PATH`] at
    /// `scheme` and `authority`.
    pub fn default_for(scheme: &Scheme, authority: &Authority) -> Result<Self, InvalidTemplate> {
        Self::parse(&alloc::format!(
            "{}://{}{DEFAULT_PATH}",
            scheme.as_str(),
            authority.as_str()
        ))
    }

    /// The template as given.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The scheme of the proxy.
    pub fn scheme(&self) -> &Scheme {
        self.0.scheme()
    }

    /// The authority of the proxy.
    pub fn authority(&self) -> &Authority {
        self.0.authority()
    }

    /// The URI of a request (§4), with the template's variables undefined.
    pub fn expand(&self) -> Result<Uri, InvalidTemplate> {
        self.expand_with(&Variables::new())
    }

    /// Like [`expand`](Self::expand), with values for the template's
    /// variables.
    pub fn expand_with(&self, variables: &Variables) -> Result<Uri, InvalidTemplate> {
        self.0.expand(variables)
    }

    /// The percent-decoded values of the template's variables in a request
    /// whose path and query are `path_and_query`, or `None` when the
    /// request does not match the template or a value is not UTF-8.
    /// Undefined variables are missing in the query and empty in the path.
    ///
    /// What a value may be is for the proxy to check (§3): it may hold any
    /// character, `/` and control characters included. A value ends where
    /// the literal after its expression starts, so values that contain that
    /// literal do not match: separate expressions with `/`. One with several
    /// variables, such as `{a,b}`, does not tell which of them a client left
    /// out: give each variable an expression of its own.
    pub fn match_variables(&self, path_and_query: &str) -> Option<BTreeMap<String, String>> {
        self.0
            .match_variables(path_and_query, false)?
            .into_iter()
            .map(|(name, value)| {
                let value = percent::decode(value.as_bytes()).ok()?;
                Some((name, String::from_utf8(value).ok()?))
            })
            .collect()
    }
}

impl fmt::Display for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::str::FromStr for Template {
    type Err = InvalidTemplate;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Why a request is not a valid Ethernet proxying request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestError {
    /// Not a `connect-ethernet` request: neither an HTTP/1.1 `Upgrade` nor
    /// an extended `CONNECT` for it.
    NotConnectEthernet,
    /// A `connect-ethernet` request that breaks §4.2, §4.4 or the Capsule
    /// Protocol (content fields, RFC 9297 §3.2): it is malformed.
    Malformed,
    /// Its path and query do not match the proxy's template.
    NoMatch,
}

impl RequestError {
    /// The status to refuse the request with: 404 (Not Found) when it
    /// does not match the template, 400 (Bad Request) otherwise (§4.2).
    pub fn status(&self) -> StatusCode {
        match self {
            Self::NoMatch => StatusCode::NOT_FOUND,
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotConnectEthernet => "not a connect-ethernet request",
            Self::Malformed => "malformed connect-ethernet request",
            Self::NoMatch => "request does not match the URI template",
        })
    }
}

impl core::error::Error for RequestError {}

/// Whether `head` is a `connect-ethernet` request, valid or not: an
/// extended `CONNECT` with `connect-ethernet` as `:protocol`, or an HTTP/1.1
/// request with `connect-ethernet` in `Upgrade`.
pub fn is_connect_ethernet(head: &RequestHead) -> bool {
    masque::is_upgrade(head, UPGRADE_TOKEN)
}

/// Checks an Ethernet proxying request (§4.2, §4.4) and finds the values of
/// the variables of `template` in it: see [`Template::match_variables`].
///
/// Over HTTP/1.1: `GET`, a single `Host` field, `Connection: upgrade` and
/// `Upgrade: connect-ethernet`. Over HTTP/2: an extended `CONNECT` with
/// `connect-ethernet`, an authority, and a scheme and path. Neither may
/// carry content fields (RFC 9297 §3.2). The scheme and authority of the
/// template are not compared: they name the proxy.
pub fn check_request(
    head: &RequestHead,
    template: &Template,
) -> Result<BTreeMap<String, String>, RequestError> {
    if !is_connect_ethernet(head) {
        return Err(RequestError::NotConnectEthernet);
    }
    if !masque::is_valid_request(head, UPGRADE_TOKEN) {
        return Err(RequestError::Malformed);
    }
    let path = head.path.as_ref().ok_or(RequestError::Malformed)?;
    template
        .match_variables(path.as_str())
        .ok_or(RequestError::NoMatch)
}

/// Whether a response to an Ethernet proxying request is a success (§4.3,
/// §4.5): 101 with `Connection: upgrade` and a single `Upgrade:
/// connect-ethernet` over HTTP/1.1, a 2xx status over HTTP/2, and no
/// content fields (RFC 9297 §3.2). Any other response means the request
/// failed, and the client must abort it.
pub fn check_response(head: &ResponseHead, version: Version) -> bool {
    masque::is_success(head, version, UPGRADE_TOKEN)
}

/// The payload of an HTTP Datagram of an Ethernet tunnel (§6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Datagram<'a> {
    /// A full Ethernet frame (Context ID 0), from its destination address
    /// to the last byte before the Frame Check Sequence.
    Ethernet(&'a [u8]),
    /// A payload of another context, which an extension defines. A
    /// receiver drops one whose context it does not know (§6).
    Other {
        /// The Context ID: even ones are allocated by the client, odd ones
        /// by the proxy (§5).
        context_id: u64,
        /// The payload.
        payload: &'a [u8],
    },
}

/// Reads the payload of an HTTP Datagram (§6); `None` when it has no
/// Context ID.
pub fn decode_datagram(datagram: &[u8]) -> Option<Datagram<'_>> {
    let (context_id, len) = varint::decode(datagram)?;
    let payload = &datagram[len..];
    Some(match context_id {
        ETHERNET_CONTEXT_ID => Datagram::Ethernet(payload),
        _ => Datagram::Other {
            context_id,
            payload,
        },
    })
}

/// Appends the HTTP Datagram payload of an Ethernet frame (§6): Context ID 0
/// and the frame, which has no Frame Check Sequence.
pub fn encode_frame(frame: &[u8], out: &mut Vec<u8>) {
    out.push(0);
    out.extend_from_slice(frame);
}
