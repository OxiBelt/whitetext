//! The opening handshake (RFC 6455 §4), over HTTP/1.1 with `Upgrade` and
//! over HTTP/2 with an extended `CONNECT` request (RFC 8441 §5).
//!
//! A client builds its request with a [`ClientHandshake`] and checks the
//! server's response with it; a server reads the request with
//! [`ServerHandshake::read`] and answers with
//! [`ServerHandshake::response`], or with [`HandshakeError::response`]
//! when the request is not a valid handshake. Neither does I/O; the heads
//! go through `whitetext-h1` or `whitetext-h2`.
//!
//! The only extension (§9) negotiated is `permessage-deflate` (RFC 7692),
//! with the feature of the same name: a client offers it with
//! `ClientHandshake::with_deflate` and fails the connection if the
//! server names anything else; a server reads every offer
//! ([`ServerHandshake::extensions`]), accepts `permessage-deflate` with
//! `ServerHandshake::accept_deflate` if it wants to, and declines the
//! others by not naming them.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::encoding::BASE64;
use whitetext_core::field;
use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, Protocol, RequestHead, ResponseHead, Scheme,
    StatusCode, Version,
};

#[cfg(feature = "permessage-deflate")]
use crate::deflate;
use crate::extension::{self, Extension, is_token};
use crate::sha1;

/// The only version of the protocol, the value of
/// `Sec-WebSocket-Version` (§4.1).
pub const VERSION: &str = "13";

/// The GUID that `Sec-WebSocket-Accept` appends to the key (§1.3).
pub const KEY_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// `Sec-WebSocket-Key` (§11.3.1).
pub const SEC_WEBSOCKET_KEY: HeaderName = HeaderName::from_static("sec-websocket-key");
/// `Sec-WebSocket-Accept` (§11.3.3).
pub const SEC_WEBSOCKET_ACCEPT: HeaderName = HeaderName::from_static("sec-websocket-accept");
/// `Sec-WebSocket-Version` (§11.3.5).
pub const SEC_WEBSOCKET_VERSION: HeaderName = HeaderName::from_static("sec-websocket-version");
/// `Sec-WebSocket-Protocol` (§11.3.4).
pub const SEC_WEBSOCKET_PROTOCOL: HeaderName = HeaderName::from_static("sec-websocket-protocol");
/// `Sec-WebSocket-Extensions` (§11.3.2).
pub const SEC_WEBSOCKET_EXTENSIONS: HeaderName =
    HeaderName::from_static("sec-websocket-extensions");

/// The `Sec-WebSocket-Accept` value for a `Sec-WebSocket-Key` value
/// (§4.2.2): the base64 encoding of the SHA-1 digest of the key and
/// [`KEY_GUID`].
pub fn accept_key(key: &[u8]) -> String {
    BASE64.encode(&sha1::digest(&[key, KEY_GUID.as_bytes()]))
}

/// Why an opening handshake failed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandshakeError {
    /// The request is not an HTTP/1.1 `GET` with `Upgrade`, nor an HTTP/2
    /// extended `CONNECT` with the `websocket` protocol.
    NotWebSocket,
    /// The request has no authority (`Host` or `:authority`).
    MissingHost,
    /// `Sec-WebSocket-Key` is missing, repeated, or not the base64
    /// encoding of 16 octets.
    InvalidKey,
    /// `Sec-WebSocket-Version` is missing or not 13; a server answers 426
    /// with the version it speaks (§4.4).
    UnsupportedVersion,
    /// `Sec-WebSocket-Protocol` is not a list of distinct tokens, or a
    /// server chose a subprotocol the client did not offer, or more than
    /// one.
    InvalidProtocol,
    /// The server answered with this status instead of 101 (HTTP/1.1) or
    /// a 2xx (HTTP/2).
    Status(StatusCode),
    /// The server's response lacks `Upgrade: websocket` or `Connection:
    /// upgrade` (HTTP/1.1).
    InvalidUpgrade,
    /// `Sec-WebSocket-Accept` does not match the key.
    InvalidAccept,
    /// The server named an extension, which the client did not offer, or
    /// sent `Sec-WebSocket-Extensions` more than once.
    UnexpectedExtension,
    /// The server's `Sec-WebSocket-Extensions` is not valid, or accepts an
    /// extension the client offered with parameters it may not use, such
    /// as `permessage-deflate` with an unknown, invalid or repeated
    /// parameter (RFC 7692 §5).
    InvalidExtension,
}

impl HandshakeError {
    /// The response a server sends for a request that failed with this
    /// error: 426 (Upgrade Required) for
    /// [`UnsupportedVersion`](Self::UnsupportedVersion), with
    /// `Sec-WebSocket-Version: 13` (§4.4) and the `Upgrade: websocket` and
    /// `Connection: upgrade` that RFC 9110 §15.5.22 and §7.8 require (an
    /// HTTP/2 layer drops the last two); 400 (Bad Request) otherwise
    /// (§4.2.1).
    pub fn response(&self) -> ResponseHead {
        let mut head = ResponseHead::new(StatusCode::BAD_REQUEST);
        if *self == Self::UnsupportedVersion {
            head.status = StatusCode::UPGRADE_REQUIRED;
            let headers = &mut head.headers;
            headers.append(HeaderName::UPGRADE, HeaderValue::from_static("websocket"));
            headers.append(HeaderName::CONNECTION, HeaderValue::from_static("upgrade"));
            headers.append(SEC_WEBSOCKET_VERSION, HeaderValue::from_static(VERSION));
        }
        head
    }
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self {
            Self::NotWebSocket => "not a WebSocket opening handshake",
            Self::MissingHost => "WebSocket handshake without a host",
            Self::InvalidKey => "invalid Sec-WebSocket-Key",
            Self::UnsupportedVersion => "unsupported Sec-WebSocket-Version",
            Self::InvalidProtocol => "invalid Sec-WebSocket-Protocol",
            Self::Status(status) => {
                return write!(f, "WebSocket handshake answered with {}", status.as_u16());
            }
            Self::InvalidUpgrade => "WebSocket handshake response without Upgrade",
            Self::InvalidAccept => "Sec-WebSocket-Accept does not match the key",
            Self::UnexpectedExtension => "WebSocket extension not offered",
            Self::InvalidExtension => "invalid Sec-WebSocket-Extensions",
        };
        f.write_str(what)
    }
}

impl core::error::Error for HandshakeError {}

/// How the handshake is carried.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Carrier {
    /// HTTP/1.1 `Upgrade`, with the key.
    Upgrade(String),
    /// An HTTP/2 extended `CONNECT` (RFC 8441), without a key.
    Connect,
}

/// What the server's response to a [`ClientHandshake`] agreed to.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Accepted {
    /// The subprotocol the server chose, if any.
    pub protocol: Option<String>,
    /// The parameters of `permessage-deflate` if the client offered it
    /// and the server accepted it; the connection then compresses
    /// messages (RFC 7692).
    #[cfg(feature = "permessage-deflate")]
    pub deflate: Option<deflate::Params>,
}

/// A client's opening handshake (§4.1, RFC 8441 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHandshake {
    carrier: Carrier,
    protocols: Vec<String>,
    #[cfg(feature = "permessage-deflate")]
    deflate: Option<deflate::Config>,
}

impl ClientHandshake {
    /// A handshake over HTTP/1.1, with a key made of `nonce`: 16 octets
    /// drawn for this handshake from a source of randomness the server
    /// cannot predict (§4.1).
    pub fn http1(nonce: [u8; 16]) -> Self {
        Self {
            carrier: Carrier::Upgrade(BASE64.encode(&nonce)),
            protocols: Vec::new(),
            #[cfg(feature = "permessage-deflate")]
            deflate: None,
        }
    }

    /// A handshake over HTTP/2, in an extended `CONNECT` request, which
    /// needs the server's `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441).
    pub fn http2() -> Self {
        Self {
            carrier: Carrier::Connect,
            protocols: Vec::new(),
            #[cfg(feature = "permessage-deflate")]
            deflate: None,
        }
    }

    /// Offers `protocols`, subprotocols in order of preference (§1.9).
    /// Fails if one is not a token or appears twice (§4.1).
    pub fn with_protocols<'a>(
        mut self,
        protocols: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, HandshakeError> {
        for p in protocols {
            if !is_token(p) || self.protocols.iter().any(|o| o == p) {
                return Err(HandshakeError::InvalidProtocol);
            }
            self.protocols.push(p.into());
        }
        Ok(self)
    }

    /// Offers `permessage-deflate` (RFC 7692) with `config`. Read the
    /// response with [`accepted`](Self::accepted) to learn whether the
    /// server accepted it, and pass its parameters to
    /// [`Connection::with_deflate`](crate::conn::Connection::with_deflate).
    #[cfg(feature = "permessage-deflate")]
    pub fn with_deflate(mut self, config: deflate::Config) -> Self {
        self.deflate = Some(config);
        self
    }

    /// The `Sec-WebSocket-Key` value, over HTTP/1.1.
    pub fn key(&self) -> Option<&str> {
        match &self.carrier {
            Carrier::Upgrade(key) => Some(key),
            Carrier::Connect => None,
        }
    }

    /// The subprotocols offered.
    pub fn protocols(&self) -> impl Iterator<Item = &str> {
        self.protocols.iter().map(String::as_str)
    }

    /// Makes `head`, a request with a path and an authority (`Host` in
    /// HTTP/1.1, from `ws://host/path` or `wss://host/path`), the opening
    /// handshake: `GET` with `Upgrade` in HTTP/1.1, or `CONNECT` with the
    /// `websocket` protocol in HTTP/2, and the `Sec-WebSocket-*` fields.
    /// HTTP/2 also needs a scheme (RFC 8441 §5): `http` for `ws`, `https`
    /// for `wss`; a head without one gets `http`. Other fields, such as
    /// `Origin` or cookies, are the caller's.
    pub fn apply(&self, head: &mut RequestHead) {
        let headers = &mut head.headers;
        for name in [
            &SEC_WEBSOCKET_KEY,
            &SEC_WEBSOCKET_VERSION,
            &SEC_WEBSOCKET_PROTOCOL,
            &SEC_WEBSOCKET_EXTENSIONS,
        ] {
            headers.remove(name);
        }
        match &self.carrier {
            Carrier::Upgrade(key) => {
                head.method = Method::GET;
                head.version = Version::Http11;
                head.protocol = None;
                headers.insert(HeaderName::UPGRADE, HeaderValue::from_static("websocket"));
                headers.insert(HeaderName::CONNECTION, HeaderValue::from_static("Upgrade"));
                headers.append(SEC_WEBSOCKET_KEY, value(key));
            }
            Carrier::Connect => {
                head.method = Method::CONNECT;
                head.version = Version::Http2;
                head.protocol = Some(Protocol::WEBSOCKET);
                head.scheme.get_or_insert(Scheme::HTTP);
            }
        }
        headers.append(SEC_WEBSOCKET_VERSION, HeaderValue::from_static(VERSION));
        if !self.protocols.is_empty() {
            headers.append(SEC_WEBSOCKET_PROTOCOL, value(&self.protocols.join(", ")));
        }
        if let Some(offer) = extension::to_value(&self.offers()) {
            headers.append(SEC_WEBSOCKET_EXTENSIONS, offer);
        }
    }

    /// The extensions offered.
    fn offers(&self) -> Vec<Extension> {
        #[cfg_attr(not(feature = "permessage-deflate"), allow(unused_mut))]
        let mut offers = Vec::new();
        #[cfg(feature = "permessage-deflate")]
        if let Some(config) = &self.deflate {
            offers.push(config.offer());
        }
        offers
    }

    /// Checks the server's response (§4.1 and RFC 8441 §5): the
    /// subprotocol the server chose, if any. Use
    /// [`accepted`](Self::accepted) instead after offering an extension,
    /// to learn whether the server accepted it.
    pub fn check(&self, head: &ResponseHead) -> Result<Option<String>, HandshakeError> {
        self.accepted(head).map(|a| a.protocol)
    }

    /// Checks the server's response (§4.1 and RFC 8441 §5): the
    /// subprotocol the server chose and the extensions it accepted.
    pub fn accepted(&self, head: &ResponseHead) -> Result<Accepted, HandshakeError> {
        let headers = &head.headers;
        match &self.carrier {
            Carrier::Upgrade(key) => {
                if head.status != StatusCode::SWITCHING_PROTOCOLS {
                    return Err(HandshakeError::Status(head.status));
                }
                let upgrade: Vec<&[u8]> = members(headers, &HeaderName::UPGRADE).collect();
                if !matches!(upgrade[..], [p] if p.eq_ignore_ascii_case(b"websocket"))
                    || !has_token(headers, &HeaderName::CONNECTION, "upgrade")
                {
                    return Err(HandshakeError::InvalidUpgrade);
                }
                let expected = accept_key(key.as_bytes());
                match single(headers, &SEC_WEBSOCKET_ACCEPT) {
                    Some(accept) if field::trim_ows(accept) == expected.as_bytes() => {}
                    _ => return Err(HandshakeError::InvalidAccept),
                }
            }
            Carrier::Connect => {
                if !head.status.is_success() {
                    return Err(HandshakeError::Status(head.status));
                }
            }
        }
        // Neither field may appear more than once in a response (§11.3.2,
        // §11.3.4).
        if values(headers, &SEC_WEBSOCKET_EXTENSIONS).count() > 1 {
            return Err(HandshakeError::UnexpectedExtension);
        }
        if values(headers, &SEC_WEBSOCKET_PROTOCOL).count() > 1 {
            return Err(HandshakeError::InvalidProtocol);
        }
        let chosen: Vec<&[u8]> = members(headers, &SEC_WEBSOCKET_PROTOCOL).collect();
        let protocol = match chosen[..] {
            [] => None,
            [p] => Some(
                self.protocols
                    .iter()
                    .find(|offered| offered.as_bytes() == p)
                    .ok_or(HandshakeError::InvalidProtocol)?
                    .clone(),
            ),
            _ => return Err(HandshakeError::InvalidProtocol),
        };
        #[cfg_attr(not(feature = "permessage-deflate"), allow(unused_mut))]
        let mut accepted = Accepted {
            protocol,
            #[cfg(feature = "permessage-deflate")]
            deflate: None,
        };
        let extensions = match single(headers, &SEC_WEBSOCKET_EXTENSIONS) {
            Some(v) => extension::parse(v).map_err(|_| HandshakeError::InvalidExtension)?,
            None => Vec::new(),
        };
        for e in &extensions {
            if !self.accept_extension(&mut accepted, e)? {
                return Err(HandshakeError::UnexpectedExtension);
            }
        }
        Ok(accepted)
    }

    /// Notes in `accepted` that the response accepts `e`, if the client
    /// offered it and nothing accepted it before; returns whether it did.
    fn accept_extension(
        &self,
        accepted: &mut Accepted,
        e: &Extension,
    ) -> Result<bool, HandshakeError> {
        #[cfg(feature = "permessage-deflate")]
        if let Some(config) = &self.deflate
            && e.is(deflate::NAME)
            && accepted.deflate.is_none()
        {
            let params = config
                .check(e)
                .map_err(|_| HandshakeError::InvalidExtension)?;
            accepted.deflate = Some(params);
            return Ok(true);
        }
        let _ = (accepted, e);
        Ok(false)
    }
}

/// A client's opening handshake as a server read it (§4.2.1, RFC 8441
/// §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHandshake {
    carrier: Carrier,
    protocols: Vec<String>,
    extensions: Vec<Extension>,
}

impl ServerHandshake {
    /// Whether `head` asks for a WebSocket connection, valid or not: an
    /// HTTP/1.1 request with `Upgrade: websocket`, or an extended
    /// `CONNECT` with the `websocket` protocol. A server routes such a
    /// request to [`read`](Self::read) and serves others normally; that
    /// includes HTTP/1.0 requests, whose `Upgrade` it MUST ignore (RFC
    /// 9110 §7.8).
    pub fn is_websocket(head: &RequestHead) -> bool {
        head.protocol.as_ref() == Some(&Protocol::WEBSOCKET)
            || head.version == Version::Http11
                && members(&head.headers, &HeaderName::UPGRADE)
                    .any(|p| p.eq_ignore_ascii_case(b"websocket"))
    }

    /// Reads a client's opening handshake: an HTTP/1.1 `GET` with
    /// `Upgrade: websocket`, `Connection: upgrade` and a key, or an HTTP/2
    /// extended `CONNECT` with the `websocket` protocol; with an
    /// authority, `Sec-WebSocket-Version: 13` and optional subprotocols.
    /// Answer an error with [`HandshakeError::response`].
    pub fn read(head: &RequestHead) -> Result<Self, HandshakeError> {
        let headers = &head.headers;
        let carrier = if head.method == Method::CONNECT
            && head.protocol.as_ref() == Some(&Protocol::WEBSOCKET)
            && head.version == Version::Http2
        {
            Carrier::Connect
        } else if head.method == Method::GET
            && head.version == Version::Http11
            && head.protocol.is_none()
            && members(headers, &HeaderName::UPGRADE).any(|p| p.eq_ignore_ascii_case(b"websocket"))
            && has_token(headers, &HeaderName::CONNECTION, "upgrade")
        {
            let key = single(headers, &SEC_WEBSOCKET_KEY).map(field::trim_ows);
            match key.map(|k| (k, BASE64.decode(k))) {
                Some((key, Ok(nonce))) if nonce.len() == 16 => {
                    // Base64 is ASCII.
                    Carrier::Upgrade(String::from_utf8_lossy(key).into_owned())
                }
                _ => return Err(HandshakeError::InvalidKey),
            }
        } else {
            return Err(HandshakeError::NotWebSocket);
        };
        if head.authority.is_none() {
            return Err(HandshakeError::MissingHost);
        }
        match single(headers, &SEC_WEBSOCKET_VERSION).map(field::trim_ows) {
            Some(v) if v == VERSION.as_bytes() => {}
            _ => return Err(HandshakeError::UnsupportedVersion),
        }
        let mut protocols = Vec::new();
        for p in members(headers, &SEC_WEBSOCKET_PROTOCOL) {
            let p = core::str::from_utf8(p).map_err(|_| HandshakeError::InvalidProtocol)?;
            if !is_token(p) {
                return Err(HandshakeError::InvalidProtocol);
            }
            // A client MUST NOT offer one twice (§4.1); a repeat adds
            // nothing, so it is ignored rather than refused.
            if !protocols.iter().any(|o: &String| o == p) {
                protocols.push(p.into());
            }
        }
        // An offer that cannot be read is declined whole, as offers the
        // server does not know are.
        let extensions =
            extension::parse_all(values(headers, &SEC_WEBSOCKET_EXTENSIONS)).unwrap_or_default();
        Ok(Self {
            carrier,
            protocols,
            extensions,
        })
    }

    /// Whether the handshake came in an extended `CONNECT` request (RFC
    /// 8441) rather than an HTTP/1.1 `Upgrade`.
    pub fn is_extended_connect(&self) -> bool {
        self.carrier == Carrier::Connect
    }

    /// The subprotocols the client offered, in its order of preference,
    /// each once.
    pub fn protocols(&self) -> impl Iterator<Item = &str> {
        self.protocols.iter().map(String::as_str)
    }

    /// The extensions the client offered, in its order of preference
    /// (§9.1); empty if `Sec-WebSocket-Extensions` is not valid. The
    /// server accepts one by naming it in its response.
    pub fn extensions(&self) -> &[Extension] {
        &self.extensions
    }

    /// The parameters with which to accept `permessage-deflate` (RFC 7692)
    /// with `config`, if the client offered it acceptably; add them to the
    /// response with [`deflate::Params::apply`], and to the connection
    /// with
    /// [`Connection::with_deflate`](crate::conn::Connection::with_deflate).
    /// `None` declines it.
    #[cfg(feature = "permessage-deflate")]
    pub fn accept_deflate(&self, config: &deflate::Config) -> Option<deflate::Params> {
        config.accept(&self.extensions)
    }

    /// The response that accepts the connection (§4.2.2, RFC 8441 §5):
    /// 101 with `Upgrade`, `Connection` and `Sec-WebSocket-Accept` in
    /// HTTP/1.1, 200 in HTTP/2, with `protocol`, which must be one the
    /// client offered. Other fields, such as cookies, are the caller's.
    pub fn response(&self, protocol: Option<&str>) -> Result<ResponseHead, HandshakeError> {
        let mut head = match &self.carrier {
            Carrier::Upgrade(key) => {
                let mut head = ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS);
                head.version = Version::Http11;
                let headers = &mut head.headers;
                headers.append(HeaderName::UPGRADE, HeaderValue::from_static("websocket"));
                headers.append(HeaderName::CONNECTION, HeaderValue::from_static("Upgrade"));
                headers.append(SEC_WEBSOCKET_ACCEPT, value(&accept_key(key.as_bytes())));
                head
            }
            Carrier::Connect => {
                let mut head = ResponseHead::new(StatusCode::OK);
                head.version = Version::Http2;
                head
            }
        };
        if let Some(p) = protocol {
            if !self.protocols.iter().any(|offered| offered == p) {
                return Err(HandshakeError::InvalidProtocol);
            }
            head.headers.append(SEC_WEBSOCKET_PROTOCOL, value(p));
        }
        Ok(head)
    }
}

/// A field value from text known to be valid: base64, or tokens and
/// commas.
fn value(text: &str) -> HeaderValue {
    HeaderValue::from_bytes(text.as_bytes()).unwrap_or(HeaderValue::from_static(""))
}

/// The values of the fields `name`, in order. Unlike
/// `HeaderMap::get_all`, the name need not outlive the values.
fn values<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
) -> impl Iterator<Item = &'a HeaderValue> + use<'a> {
    let name = name.clone();
    headers
        .iter()
        .filter(move |(n, _)| n.as_str().eq_ignore_ascii_case(name.as_str()))
        .map(|(_, v)| v)
}

/// The non-empty members of the list fields `name`, in order.
fn members<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
) -> impl Iterator<Item = &'a [u8]> + use<'a> {
    values(headers, name).flat_map(|v| field::list(v.as_bytes()))
}

/// Whether the list fields `name` hold `token`, compared case-insensitively.
fn has_token(headers: &HeaderMap, name: &HeaderName, token: &str) -> bool {
    members(headers, name).any(|t| t.eq_ignore_ascii_case(token.as_bytes()))
}

/// The value of the field `name` if it appears exactly once.
fn single<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a [u8]> {
    let mut all = values(headers, name);
    let first = all.next()?;
    all.next().is_none().then(|| first.as_bytes())
}

#[cfg(test)]
#[path = "handshake_tests.rs"]
mod tests;
