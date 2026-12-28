//! The `permessage-deflate` extension (RFC 7692): compression of each
//! message with DEFLATE (RFC 1951).
//!
//! This module negotiates the extension (§5 and §7.1). A client offers it
//! with
//! [`ClientHandshake::with_deflate`](crate::handshake::ClientHandshake::with_deflate)
//! and learns the outcome from
//! [`ClientHandshake::accepted`](crate::handshake::ClientHandshake::accepted);
//! a server picks an offer with
//! [`ServerHandshake::accept_deflate`](crate::handshake::ServerHandshake::accept_deflate)
//! and states the outcome in its response with [`Params::apply`]. Either
//! way the result is the [`Params`] of the server's response.
//!
//! # Windows
//!
//! An endpoint compresses with a window of 32 KiB and keeps the same
//! window to decompress, the most RFC 7692 allows; it never asks its peer
//! for a smaller one (`server_max_window_bits` from a client,
//! `client_max_window_bits` from a server), since that saves memory only
//! for a decompressor that can shrink. Nor does a client offer
//! `client_max_window_bits`, which would let the server limit the client's
//! own window. Only a client can limit the window of its peer, by offering
//! `server_max_window_bits`, which a server must then accept or decline
//! (§7.1.2.1); a server here accepts it as offered and sends its messages
//! uncompressed where the limit could be exceeded: compression is per
//! message, and an uncompressed message never refers to the window. That
//! keeps the compression of what the client sends. A server may also name
//! `server_max_window_bits` unasked, which only tells the client how large
//! a window it needs.
//!
//! # Context takeover
//!
//! By default both ends keep their window from one message to the next,
//! which compresses repeated content across messages. An endpoint can
//! give that up for itself ([`Config::no_context_takeover`]), to keep no
//! compression state between messages, and ask its peer to give it up
//! ([`Config::peer_no_context_takeover`]). A server always grants that
//! request, but a server may ignore it, and the first needs no grant: what
//! each end does is in the [`Params`] of the response, so a decompressor
//! may drop its window between messages only if they say so, while a
//! compressor also follows its own [`Config`].
//!
//! # Messages
//!
//! [`Connection::with_deflate`](crate::conn::Connection::with_deflate)
//! takes the agreed [`Params`] and the [`Config`]. Each data message sent
//! is compressed (§7.2.1) if it is at least [`Config::min_size`] octets
//! long and the window allows it; without context takeover, a message
//! that would not shrink goes uncompressed. With context takeover a
//! message once compressed must be sent so, since the window now holds it.
//! Received messages with RSV1 are decompressed as they arrive (§7.2.2),
//! within the connection's limit on messages, which applies to their
//! decompressed size; their payload, all frames together, is bounded by
//! twice the limit and a kilobyte. A stream that ends (a block with
//! BFINAL set, §7.2.3.4) goes on in a new one on the same window; since
//! that copies the window, a message may start two new streams and one
//! more per kilobyte of its payload, and a peer that ends a stream in
//! every message has each cost a copy of up to 32 KiB. A message must end
//! between blocks: the appended `00 00 ff ff` may not decode to data.
//! Data that does not decompress fails the connection with 1007; RSV1 on
//! a control frame or a continuation frame with 1002 (§6.1).

use alloc::string::ToString;

use whitetext_core::ResponseHead;

use crate::extension::{Extension, Param};
use crate::handshake::SEC_WEBSOCKET_EXTENSIONS;

pub(crate) mod codec;

/// The name of the extension, `permessage-deflate` (§5).
pub const NAME: &str = "permessage-deflate";

/// The largest window, in bits: 32 KiB (RFC 1951 §2).
pub const MAX_WINDOW_BITS: u8 = 15;

/// The smallest window a peer may ask for, in bits: 256 octets (§7.1.2).
pub const MIN_WINDOW_BITS: u8 = 8;

const SERVER_NO_CONTEXT_TAKEOVER: &str = "server_no_context_takeover";
const CLIENT_NO_CONTEXT_TAKEOVER: &str = "client_no_context_takeover";
const SERVER_MAX_WINDOW_BITS: &str = "server_max_window_bits";
const CLIENT_MAX_WINDOW_BITS: &str = "client_max_window_bits";

/// What an endpoint asks for when it offers or accepts the extension, and
/// how it compresses.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// Whether this endpoint compresses each message on its own, without
    /// the window of the ones before, and says so: a client offers
    /// `client_no_context_takeover`, a server answers with
    /// `server_no_context_takeover`. Default `false`.
    pub no_context_takeover: bool,
    /// Whether to ask the peer to compress each message on its own: a
    /// client offers `server_no_context_takeover`, a server answers with
    /// `client_no_context_takeover`. Default `false`.
    pub peer_no_context_takeover: bool,
    /// The compression level, from 0 (stored, no compression) to 9 (the
    /// smallest output); higher values count as 9. Default 6. The
    /// compressor kept between messages takes about 640 KiB at levels 2
    /// to 9 and half that at level 1; without context takeover it lives
    /// only while a message is compressed.
    pub level: u8,
    /// The smallest message compressed, in octets; smaller ones go
    /// uncompressed. Default 32.
    pub min_size: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            no_context_takeover: false,
            peer_no_context_takeover: false,
            level: 6,
            min_size: 32,
        }
    }
}

impl Config {
    /// The offer of a client (§7.1).
    pub fn offer(&self) -> Extension {
        let mut offer = extension();
        if self.no_context_takeover {
            offer = offer.with_param(flag(CLIENT_NO_CONTEXT_TAKEOVER));
        }
        if self.peer_no_context_takeover {
            offer = offer.with_param(flag(SERVER_NO_CONTEXT_TAKEOVER));
        }
        offer
    }

    /// The parameters with which a server accepts the first acceptable
    /// `permessage-deflate` offer in `offers`, a client's list in order of
    /// preference; `None` if there is none (§5). An offer is declined if a
    /// parameter is unknown, has an invalid value or appears twice
    /// (§7.1).
    pub fn accept<'a>(&self, offers: impl IntoIterator<Item = &'a Extension>) -> Option<Params> {
        offers
            .into_iter()
            .filter(|e| e.is(NAME))
            .find_map(|e| Params::read(e, Side::Offer).ok())
            .map(|offer| Params {
                // A request for no context takeover is always granted, and
                // the server may add it unasked (§7.1.1).
                server_no_context_takeover: offer.server_no_context_takeover
                    || self.no_context_takeover,
                client_no_context_takeover: offer.client_no_context_takeover
                    || self.peer_no_context_takeover,
                // A limit on the server's window is accepted as offered
                // (§7.1.2.1); see the module documentation.
                server_max_window_bits: offer.server_max_window_bits,
                // No limit is put on the client's window.
                client_max_window_bits: None,
            })
    }

    /// The parameters of a server's response to [`offer`](Self::offer),
    /// the value of its `permessage-deflate` element; fails as §7.1 asks
    /// a client to: on an unknown parameter, an invalid value, a repeated
    /// parameter, or `client_max_window_bits`, which was not offered.
    pub fn check(&self, response: &Extension) -> Result<Params, InvalidParams> {
        let params = Params::read(response, Side::Response)?;
        if params.client_max_window_bits.is_some() {
            return Err(InvalidParams);
        }
        Ok(params)
    }
}

/// The parameters of `permessage-deflate` on a connection, as the
/// server's response states them (§7.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Params {
    /// The server compresses each message on its own (§7.1.1.1).
    pub server_no_context_takeover: bool,
    /// The client compresses each message on its own (§7.1.1.2).
    pub client_no_context_takeover: bool,
    /// The largest window the server compresses with, in bits, from
    /// [`MIN_WINDOW_BITS`] to [`MAX_WINDOW_BITS`]; `None` for no limit
    /// (§7.1.2.1).
    pub server_max_window_bits: Option<u8>,
    /// The largest window the client compresses with, likewise
    /// (§7.1.2.2).
    pub client_max_window_bits: Option<u8>,
}

/// Where a parameter list was found: a client's offer, where
/// `client_max_window_bits` may come without a value, or a server's
/// response, where it may not.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Offer,
    Response,
}

impl Params {
    /// The extension element of the server's response. A window outside
    /// [`MIN_WINDOW_BITS`] to [`MAX_WINDOW_BITS`] is left out.
    pub fn to_extension(&self) -> Extension {
        let mut e = extension();
        if self.server_no_context_takeover {
            e = e.with_param(flag(SERVER_NO_CONTEXT_TAKEOVER));
        }
        if self.client_no_context_takeover {
            e = e.with_param(flag(CLIENT_NO_CONTEXT_TAKEOVER));
        }
        for (name, bits) in [
            (SERVER_MAX_WINDOW_BITS, self.server_max_window_bits),
            (CLIENT_MAX_WINDOW_BITS, self.client_max_window_bits),
        ] {
            if let Some(bits) = bits.filter(|b| is_window(*b)) {
                e = e.with_param(Param::known(name, Some(bits.to_string())));
            }
        }
        e
    }

    /// Adds the `Sec-WebSocket-Extensions` field that accepts the
    /// extension with these parameters to `head`, the response of
    /// [`ServerHandshake::response`](crate::handshake::ServerHandshake::response),
    /// replacing one already there.
    pub fn apply(&self, head: &mut ResponseHead) {
        let headers = &mut head.headers;
        headers.remove(&SEC_WEBSOCKET_EXTENSIONS);
        if let Some(value) = crate::extension::to_value(&[self.to_extension()]) {
            headers.append(SEC_WEBSOCKET_EXTENSIONS, value);
        }
    }

    /// Reads the parameters of an element named [`NAME`].
    fn read(e: &Extension, side: Side) -> Result<Self, InvalidParams> {
        let mut params = Self::default();
        let mut client_bits = false;
        for p in e.params() {
            let name = p.name();
            let value = p.value();
            if name.eq_ignore_ascii_case(SERVER_NO_CONTEXT_TAKEOVER) {
                set_flag(&mut params.server_no_context_takeover, value)?;
            } else if name.eq_ignore_ascii_case(CLIENT_NO_CONTEXT_TAKEOVER) {
                set_flag(&mut params.client_no_context_takeover, value)?;
            } else if name.eq_ignore_ascii_case(SERVER_MAX_WINDOW_BITS) {
                let bits = value.and_then(parse_window).ok_or(InvalidParams)?;
                set_once(&mut params.server_max_window_bits, bits)?;
            } else if name.eq_ignore_ascii_case(CLIENT_MAX_WINDOW_BITS) {
                if client_bits {
                    return Err(InvalidParams);
                }
                client_bits = true;
                match value {
                    // The client says it can take a limit (§7.1.2.2); the
                    // limit is up to the server.
                    None if side == Side::Offer => {}
                    _ => {
                        let bits = value.and_then(parse_window).ok_or(InvalidParams)?;
                        params.client_max_window_bits = Some(bits);
                    }
                }
            } else {
                return Err(InvalidParams);
            }
        }
        Ok(params)
    }
}

/// The parameters of a `permessage-deflate` element are not valid
/// (§7.1): a parameter is unknown, has an invalid value, appears twice,
/// or was not offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct InvalidParams;

impl core::fmt::Display for InvalidParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid permessage-deflate parameters")
    }
}

impl core::error::Error for InvalidParams {}

fn extension() -> Extension {
    Extension::known(NAME)
}

fn flag(name: &'static str) -> Param {
    Param::known(name, None)
}

/// Sets a parameter that takes no value and may appear once.
fn set_flag(flag: &mut bool, value: Option<&str>) -> Result<(), InvalidParams> {
    if *flag || value.is_some() {
        return Err(InvalidParams);
    }
    *flag = true;
    Ok(())
}

fn set_once(slot: &mut Option<u8>, bits: u8) -> Result<(), InvalidParams> {
    if slot.replace(bits).is_some() {
        return Err(InvalidParams);
    }
    Ok(())
}

fn is_window(bits: u8) -> bool {
    (MIN_WINDOW_BITS..=MAX_WINDOW_BITS).contains(&bits)
}

/// A window size in bits: a decimal integer from 8 to 15 without leading
/// zeros (§7.1.2.1).
fn parse_window(value: &str) -> Option<u8> {
    let bits = match value.as_bytes() {
        [d @ b'8'..=b'9'] => d - b'0',
        [b'1', d @ b'0'..=b'5'] => 10 + d - b'0',
        _ => return None,
    };
    Some(bits)
}

#[cfg(test)]
mod tests;
