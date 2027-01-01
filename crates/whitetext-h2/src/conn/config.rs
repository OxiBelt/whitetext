//! The settings and limits of an endpoint.

use super::Role;
use crate::frame::{
    self, DEFAULT_HEADER_TABLE_SIZE, DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE, Setting,
    SettingId,
};

/// The settings this endpoint advertises and the limits it applies to the
/// peer.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Config {
    /// `SETTINGS_HEADER_TABLE_SIZE`: the HPACK table the peer may use to
    /// compress what it sends. Default 4,096.
    pub header_table_size: u32,
    /// `SETTINGS_MAX_CONCURRENT_STREAMS`: how many streams the peer may
    /// open at once. Default 100.
    pub max_concurrent_streams: u32,
    /// `SETTINGS_INITIAL_WINDOW_SIZE`: how much data the peer may send on
    /// each stream before the application releases it. Default 65,535.
    pub initial_window_size: u32,
    /// How much data the peer may send on the whole connection before the
    /// application releases it. Default 1 MiB; at least 65,535.
    pub connection_window_size: u32,
    /// `SETTINGS_MAX_FRAME_SIZE`: the largest frame payload accepted.
    /// Default 16,384.
    pub max_frame_size: u32,
    /// `SETTINGS_MAX_HEADER_LIST_SIZE`: the largest field section accepted,
    /// as RFC 9113 counts it. Default 64 KiB.
    pub max_header_list_size: u32,
    /// The largest encoded field block (a `HEADERS` fragment and its
    /// `CONTINUATION` fragments) this endpoint buffers. A larger one ends
    /// the connection, since it cannot be skipped without losing the HPACK
    /// state. Default 128 KiB.
    pub max_field_block_size: usize,
    /// The HPACK table this endpoint uses to compress what it sends, at
    /// most; the peer chooses up to this. Default 4,096.
    pub max_encoder_table_size: usize,
    /// How many streams the peer may cancel beyond the ones completed,
    /// before the connection ends with `ENHANCE_YOUR_CALM` (the "rapid
    /// reset" attack). Streams the peer makes this endpoint reset before
    /// it answered them count too ("MadeYouReset"). Default 100.
    pub max_cancelled_streams: u32,
    /// How many streams this endpoint may reset because of errors of the
    /// peer, before the connection ends with `ENHANCE_YOUR_CALM`. Default
    /// 1,024.
    pub max_error_resets: u32,
    /// How many octets of frames answering the peer (acknowledgements and
    /// resets) may wait unsent, before the connection ends with
    /// `ENHANCE_YOUR_CALM`: a peer that sends pings or settings and reads
    /// nothing cannot grow the queue without bound. Default 64 KiB.
    pub max_control_backlog: usize,
    /// How many `DATA` frames without data or `END_STREAM`, or
    /// `CONTINUATION` frames without data or `END_HEADERS`, may arrive in a
    /// row. Default 100.
    pub max_empty_frames: u32,
    /// Whether a server accepts extended `CONNECT` requests (RFC 8441):
    /// it sends `SETTINGS_ENABLE_CONNECT_PROTOCOL` 1, and requests with a
    /// `:protocol` pseudo-header field reach the application with
    /// [`RequestHead::protocol`](whitetext_core::RequestHead::protocol)
    /// set. A client ignores it: whether it may send such requests is the
    /// server's setting, see [`Connection::peer_enables_connect_protocol`].
    /// Default off.
    ///
    /// [`Connection::peer_enables_connect_protocol`]: super::Connection::peer_enables_connect_protocol
    #[cfg(feature = "extended-connect")]
    pub enable_connect_protocol: bool,
    /// WebTransport over HTTP/2 (draft-ietf-webtrans-http2-16): the flow
    /// control limits with which sessions start, sent as settings (§4.3.1)
    /// if they are not 0. Those above 2^32 - 1 are lowered to that.
    ///
    /// A server with it also accepts extended `CONNECT` requests, as with
    /// [`enable_connect_protocol`](Self::enable_connect_protocol), and sends
    /// `SETTINGS_WT_ENABLED` 1. A client needs it only to give limits; it
    /// may ask for sessions if
    /// [`Connection::peer_enables_webtransport`] says so. Default `None`.
    ///
    /// [`Connection::peer_enables_webtransport`]: super::Connection::peer_enables_webtransport
    #[cfg(feature = "webtransport")]
    pub webtransport: Option<whitetext_core::webtransport::Limits>,
    /// The initial origin of a client's Origin Set (RFC 8336 §2.3), on an
    /// `h2` connection that does not go through a proxy; see
    /// [`OriginSet::new`](crate::origin::OriginSet::new). With one, the
    /// client processes `ORIGIN` frames into
    /// [`Connection::origin_set`]. `None` (the default), or an origin
    /// that `OriginSet::new` refuses (then `Connection::origin_set` is
    /// `None`), ignores them, as a client MUST over `h2c` and from a proxy
    /// (§2.2). A server ignores it.
    ///
    /// [`Connection::origin_set`]: super::Connection::origin_set
    #[cfg(feature = "origin-frame")]
    pub initial_origin: Option<String>,
    /// Whether the server can send certificates besides that of the TLS
    /// handshake (draft-ietf-httpbis-secondary-server-certs-03), on an
    /// `h2` connection: this endpoint sends
    /// `SETTINGS_HTTP_SERVER_CERT_AUTH` 1. A client that sets it takes
    /// `SERVER_CERTIFICATE` frames ([`Event::ServerCertificate`]) and has to
    /// validate each authenticator in them, a server can send them
    /// ([`Connection::send_server_certificate`]); both only if the peer has
    /// the setting too. Default off, which ignores the frames.
    ///
    /// [`Event::ServerCertificate`]: super::Event::ServerCertificate
    /// [`Connection::send_server_certificate`]: super::Connection::send_server_certificate
    #[cfg(feature = "secondary-certificates")]
    pub server_certificates: bool,
    /// How many `SERVER_CERTIFICATE` frames a client takes on the
    /// connection, each up to `max_frame_size`, before it ends with
    /// `ENHANCE_YOUR_CALM`: each costs the client memory and signature
    /// checks, and no flow control applies. Default 100.
    #[cfg(feature = "secondary-certificates")]
    pub max_server_certificates: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            header_table_size: DEFAULT_HEADER_TABLE_SIZE,
            max_concurrent_streams: 100,
            initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            connection_window_size: 1 << 20,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_header_list_size: 64 << 10,
            max_field_block_size: 128 << 10,
            max_encoder_table_size: DEFAULT_HEADER_TABLE_SIZE as usize,
            max_cancelled_streams: 100,
            max_error_resets: 1024,
            max_control_backlog: 64 << 10,
            max_empty_frames: 100,
            #[cfg(feature = "extended-connect")]
            enable_connect_protocol: false,
            #[cfg(feature = "webtransport")]
            webtransport: None,
            #[cfg(feature = "origin-frame")]
            initial_origin: None,
            #[cfg(feature = "secondary-certificates")]
            server_certificates: false,
            #[cfg(feature = "secondary-certificates")]
            max_server_certificates: 100,
        }
    }
}

impl Config {
    /// The configuration with every setting in its allowed range.
    pub(super) fn clamped(mut self) -> Self {
        self.max_frame_size = self
            .max_frame_size
            .clamp(DEFAULT_MAX_FRAME_SIZE, frame::MAX_MAX_FRAME_SIZE);
        self.initial_window_size = self.initial_window_size.min(frame::MAX_WINDOW_SIZE);
        self.connection_window_size = self
            .connection_window_size
            .clamp(DEFAULT_INITIAL_WINDOW_SIZE, frame::MAX_WINDOW_SIZE);
        #[cfg(feature = "webtransport")]
        if let Some(limits) = self.webtransport {
            self.webtransport = Some(super::webtransport::clamp(limits));
            // §3.1: a server that supports WebTransport must allow extended
            // `CONNECT`.
            self.enable_connect_protocol = true;
        }
        self
    }

    /// The settings an endpoint with this (clamped) configuration sends.
    pub(super) fn settings(&self, role: Role) -> Vec<Setting> {
        let mut settings = vec![
            Setting::new(
                SettingId::MAX_CONCURRENT_STREAMS,
                self.max_concurrent_streams,
            ),
            Setting::new(SettingId::INITIAL_WINDOW_SIZE, self.initial_window_size),
            Setting::new(SettingId::MAX_HEADER_LIST_SIZE, self.max_header_list_size),
        ];
        if self.header_table_size != DEFAULT_HEADER_TABLE_SIZE {
            settings.push(Setting::new(
                SettingId::HEADER_TABLE_SIZE,
                self.header_table_size,
            ));
        }
        if self.max_frame_size != DEFAULT_MAX_FRAME_SIZE {
            settings.push(Setting::new(SettingId::MAX_FRAME_SIZE, self.max_frame_size));
        }
        if role == Role::Client {
            settings.push(Setting::new(SettingId::ENABLE_PUSH, 0));
        }
        // This endpoint ignores the priority signals of RFC 7540, which
        // RFC 9113 §5.3.2 deprecates, and uses those of RFC 9218.
        #[cfg(feature = "priority")]
        settings.push(Setting::new(SettingId::NO_RFC7540_PRIORITIES, 1));
        #[cfg(feature = "extended-connect")]
        if role == Role::Server && self.enable_connect_protocol {
            settings.push(Setting::new(SettingId::ENABLE_CONNECT_PROTOCOL, 1));
        }
        #[cfg(feature = "webtransport")]
        if let Some(limits) = self.webtransport {
            settings.extend(super::webtransport::settings(role, limits));
        }
        #[cfg(feature = "secondary-certificates")]
        if self.server_certificates {
            settings.push(Setting::new(SettingId::HTTP_SERVER_CERT_AUTH, 1));
        }
        settings
    }

    /// Whether this endpoint accepts `:protocol` in requests it receives.
    pub(super) fn accepts_extended_connect(&self, role: Role) -> bool {
        #[cfg(feature = "extended-connect")]
        return role == Role::Server && self.enable_connect_protocol;
        #[cfg(not(feature = "extended-connect"))]
        {
            let _ = role;
            false
        }
    }
}
