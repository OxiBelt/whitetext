//! The request and response of a session and their header fields.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::{Limits, UPGRADE_TOKEN};
use crate::capsule;
use crate::header::{HeaderMap, HeaderName, HeaderValue};
use crate::message::{RequestHead, ResponseHead};
use crate::method::Method;
use crate::sf::{BareItem, Dictionary, Item, List, ListEntry};
use crate::uri::Scheme;

/// The greatest Integer of a structured field (RFC 9651 §3.3.1).
const MAX_INTEGER: u64 = 999_999_999_999_999;

/// Whether a request asks for a WebTransport session: an extended `CONNECT`
/// for the upgrade token [`UPGRADE_TOKEN`].
pub fn is_request(head: &RequestHead) -> bool {
    head.protocol
        .as_ref()
        .is_some_and(|p| p.as_str().eq_ignore_ascii_case(UPGRADE_TOKEN))
}

/// Checks a request for a session (§3.2): an extended `CONNECT` for an
/// `https` URI with an authority and a path, and without content fields
/// (RFC 9297 §3.2). One that fails is malformed.
///
/// It does not check the `Origin` field, which a server must do if a
/// request has one.
pub fn check_request(head: &RequestHead) -> bool {
    is_request(head)
        && head.method == Method::CONNECT
        && head.scheme == Some(Scheme::HTTPS)
        && head.authority.is_some()
        && head.path.as_ref().is_some_and(|p| !p.as_str().is_empty())
        && capsule::check_request(head).is_ok()
}

/// Whether a response accepts the session: it has a 2xx status (§3.2) that
/// allows a data stream, and no content fields (RFC 9297 §3.2).
pub fn check_response(head: &ResponseHead) -> bool {
    head.status.is_success() && capsule::check_response(head).is_ok()
}

/// A `WebTransport-Init` field that is no dictionary, or has a key without
/// a valid value: the request is to be refused with a 4xx status (§4.3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidInit;

impl fmt::Display for InvalidInit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid WebTransport-Init field")
    }
}

impl core::error::Error for InvalidInit {}

impl Limits {
    /// The limits in the `WebTransport-Init` field of a request (§4.3.2),
    /// which are the three for the data of a stream; the others are 0, as
    /// are absent ones. [`max`](Self::max) joins them with those of the
    /// settings.
    pub fn from_init(headers: &HeaderMap) -> Result<Self, InvalidInit> {
        let init = Dictionary::parse_lines(headers.get_all(HeaderName::WEBTRANSPORT_INIT))
            .map_err(|_| InvalidInit)?;
        let limit = |key| match init.get(key) {
            None => Ok(0),
            Some(ListEntry::Item(item)) => item
                .bare_item
                .as_integer()
                .and_then(|n| u64::try_from(n).ok())
                .ok_or(InvalidInit),
            Some(ListEntry::InnerList(_)) => Err(InvalidInit),
        };
        Ok(Self {
            max_stream_data_uni: limit("u")?,
            max_stream_data_bidi_local: limit("bl")?,
            max_stream_data_bidi_remote: limit("br")?,
            ..Self::default()
        })
    }

    /// The value of the `WebTransport-Init` field for the three limits that
    /// it can carry. Limits above the greatest Integer, 10^15 - 1, are
    /// written as that.
    pub fn to_init_value(&self) -> HeaderValue {
        let value = format!(
            "u={}, bl={}, br={}",
            self.max_stream_data_uni.min(MAX_INTEGER),
            self.max_stream_data_bidi_local.min(MAX_INTEGER),
            self.max_stream_data_bidi_remote.min(MAX_INTEGER),
        );
        // Letters, digits and punctuation: always a valid field value.
        HeaderValue::from_vec(value.into_bytes()).unwrap_or_else(|_| {
            debug_assert!(false, "serialized limits are a valid field value");
            HeaderValue::from_static("u=0, bl=0, br=0")
        })
    }
}

/// The application protocols that a client offers in
/// `WT-Available-Protocols`, the most preferred first
/// (draft-ietf-webtrans-http3-17 §3.3). An invalid field counts as absent,
/// which is an empty list.
pub fn available_protocols(headers: &HeaderMap) -> Vec<String> {
    let lines = headers.get_all(HeaderName::WT_AVAILABLE_PROTOCOLS);
    let Ok(list) = List::parse_lines(lines) else {
        return Vec::new();
    };
    list.iter()
        .map(|entry| Some(String::from(entry.as_item()?.bare_item.as_string()?)))
        .collect::<Option<_>>()
        .unwrap_or_default()
}

/// The application protocol that a server chose in `WT-Protocol`
/// (draft-ietf-webtrans-http3-17 §3.3); `None` without a valid field. A
/// client that did not offer it has to close the session.
pub fn selected_protocol(headers: &HeaderMap) -> Option<String> {
    let mut lines = headers.get_all(HeaderName::WT_PROTOCOL).peekable();
    lines.peek()?;
    let item = Item::parse_lines(lines).ok()?;
    item.bare_item.as_string().map(String::from)
}

/// The name of an application protocol has characters other than printable
/// ASCII, or there is none to offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidProtocolName;

impl fmt::Display for InvalidProtocolName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no protocol name of printable ASCII")
    }
}

impl core::error::Error for InvalidProtocolName {}

/// The value of `WT-Available-Protocols` that offers `protocols`, the most
/// preferred first. It fails without any: the field is left out then.
pub fn available_protocols_value<I>(protocols: I) -> Result<HeaderValue, InvalidProtocolName>
where
    I: IntoIterator,
    I::Item: Into<String>,
{
    protocols
        .into_iter()
        .map(|name| Item::new(BareItem::String(name.into())))
        .collect::<List>()
        .to_header_value()
        .map_err(|_| InvalidProtocolName)
}

/// The value of `WT-Protocol` that selects `protocol`.
pub fn protocol_value(protocol: &str) -> Result<HeaderValue, InvalidProtocolName> {
    Item::new(BareItem::String(protocol.into()))
        .to_header_value()
        .map_err(|_| InvalidProtocolName)
}
