//! WebTransport over HTTP/2 (draft-ietf-webtrans-http2-16 §3.1, §4.3.1):
//! the settings, and the limits with which a session starts.

use whitetext_core::webtransport::{Limits, SessionErrorKind, is_request};
use whitetext_core::{RequestHead, ResponseHead};

use super::{Connection, ConnectionError, Role, SendError};
use crate::frame::{ErrorCode, Setting, SettingId, StreamId};

/// The flow control limits with which a WebTransport session starts
/// (§4.3): for each, the greater of the setting that applies and of the
/// `WebTransport-Init` field of the request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionLimits {
    /// What this endpoint gave the peer.
    pub local: Limits,
    /// What the peer gave this endpoint.
    pub remote: Limits,
}

/// What the peer said about WebTransport in its settings.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct PeerWebTransport {
    enabled: bool,
    limits: Limits,
}

/// The session on a stream, whose limits are complete once the response
/// accepted it.
#[derive(Clone, Copy, Debug)]
pub(super) struct StreamSession {
    limits: SessionLimits,
    established: bool,
}

impl StreamSession {
    fn requested(local: Limits, remote: Limits) -> Box<Self> {
        Box::new(Self {
            limits: SessionLimits { local, remote },
            established: false,
        })
    }
}

/// The error code with which to reset the stream of a session after an
/// error of the peer (§3.4).
///
/// The draft reserves codes for the three kinds, but has no numbers for
/// them yet (`0xTBD`, §11.3). Until it does, the codes of HTTP/2 with the
/// same meaning stand in: `PROTOCOL_ERROR`, `STREAM_CLOSED` and
/// `FLOW_CONTROL_ERROR`.
pub fn error_code(kind: SessionErrorKind) -> ErrorCode {
    match kind {
        SessionErrorKind::StreamState => ErrorCode::STREAM_CLOSED,
        SessionErrorKind::FlowControl => ErrorCode::FLOW_CONTROL_ERROR,
        _ => ErrorCode::PROTOCOL_ERROR,
    }
}

/// A setting, and the limit that it carries.
type LimitSetting = (SettingId, fn(&mut Limits) -> &mut u64);

const LIMITS: [LimitSetting; 6] = [
    (SettingId::WT_INITIAL_MAX_DATA, |l| &mut l.max_data),
    (SettingId::WT_INITIAL_MAX_STREAM_DATA_UNI, |l| {
        &mut l.max_stream_data_uni
    }),
    (SettingId::WT_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, |l| {
        &mut l.max_stream_data_bidi_local
    }),
    (SettingId::WT_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE, |l| {
        &mut l.max_stream_data_bidi_remote
    }),
    (SettingId::WT_INITIAL_MAX_STREAMS_UNI, |l| {
        &mut l.max_streams_uni
    }),
    (SettingId::WT_INITIAL_MAX_STREAMS_BIDI, |l| {
        &mut l.max_streams_bidi
    }),
];

/// `limits` as far as settings can carry them.
pub(super) fn clamp(mut limits: Limits) -> Limits {
    for (_, limit) in LIMITS {
        let limit = limit(&mut limits);
        *limit = (*limit).min(u64::from(u32::MAX));
    }
    limits
}

/// The settings of an endpoint that gives `limits`, which are clamped.
pub(super) fn settings(role: Role, mut limits: Limits) -> Vec<Setting> {
    let mut settings = Vec::new();
    if role == Role::Server {
        settings.push(Setting::new(SettingId::WT_ENABLED, 1));
    }
    for (id, limit) in LIMITS {
        let value = u32::try_from(*limit(&mut limits)).unwrap_or(u32::MAX);
        // 0 is the initial value of all.
        if value > 0 {
            settings.push(Setting::new(id, value));
        }
    }
    settings
}

impl Connection {
    /// Whether the peer, a server, supports WebTransport
    /// (`SETTINGS_WT_ENABLED` 1, §3.1) and extended `CONNECT`. A client must
    /// not ask for sessions before; it can tell with
    /// [`peer_settings_received`](Self::peer_settings_received) whether the
    /// answer may still change.
    pub fn peer_enables_webtransport(&self) -> bool {
        self.peer_webtransport.enabled && self.peer.enable_connect_protocol
    }

    /// The limits with which the WebTransport session on a stream starts,
    /// once a 2xx response established it: on a client when that arrived, on
    /// a server when it was sent. `None` before, for a session that was
    /// refused, for other streams, and once the stream is over.
    ///
    /// Settings count only if their receiver acknowledged them before it sent
    /// the request or the response (§4.3.1); later ones change nothing for
    /// the session.
    pub fn webtransport_limits(&self, stream_id: StreamId) -> Option<SessionLimits> {
        let session = self.streams.get(&stream_id)?.webtransport.as_deref()?;
        session.established.then_some(session.limits)
    }

    /// Applies one of the peer's settings, if it is about WebTransport.
    pub(super) fn on_webtransport_setting(
        &mut self,
        setting: Setting,
    ) -> Result<(), ConnectionError> {
        // A client's has no meaning (§3.1).
        if setting.id == SettingId::WT_ENABLED && self.role == Role::Client {
            if setting.value > 1 {
                return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "SETTINGS_WT_ENABLED above 1"));
            }
            self.peer_webtransport.enabled = setting.value == 1;
        }
        for (id, limit) in LIMITS {
            if id == setting.id {
                *limit(&mut self.peer_webtransport.limits) = u64::from(setting.value);
            }
        }
        Ok(())
    }

    /// What this endpoint's settings give, if the peer acknowledged them.
    fn acknowledged_limits(&self) -> Limits {
        match self.config.webtransport {
            Some(limits) if self.settings_acked => limits,
            _ => Limits::default(),
        }
    }

    /// The limits to start with for a request that a client sends: those of
    /// the server that apply now, and those that the client's field gives.
    pub(super) fn webtransport_requested(
        &self,
        head: &RequestHead,
    ) -> Result<Option<Box<StreamSession>>, SendError> {
        if !is_request(head) {
            return Ok(None);
        }
        if !self.peer_enables_webtransport() {
            return Err(SendError::WebTransportDisabled);
        }
        let local = Limits::from_init(&head.headers)
            .map_err(|_| SendError::InvalidHead("invalid webtransport-init field"))?;
        let remote = self.peer_webtransport.limits;
        Ok(Some(StreamSession::requested(local, remote)))
    }

    /// The same for a request that a server receives. An invalid field gives
    /// nothing: it is for the application to refuse the request.
    pub(super) fn webtransport_request(&self, head: &RequestHead) -> Option<Box<StreamSession>> {
        is_request(head).then(|| {
            let remote = Limits::from_init(&head.headers).unwrap_or_default();
            StreamSession::requested(self.acknowledged_limits(), remote)
        })
    }

    /// Adds the limits of the client's settings as of the response that
    /// accepts the session.
    pub(super) fn webtransport_response(&mut self, id: StreamId, head: &ResponseHead) {
        if !head.status.is_success() {
            return;
        }
        let (client, limits) = match self.role {
            Role::Client => (true, self.acknowledged_limits()),
            Role::Server => (false, self.peer_webtransport.limits),
        };
        if let Some(session) = self
            .streams
            .get_mut(&id)
            .and_then(|s| s.webtransport.as_deref_mut())
        {
            let side = if client {
                &mut session.limits.local
            } else {
                &mut session.limits.remote
            };
            *side = side.max(limits);
            session.established = true;
        }
    }
}
