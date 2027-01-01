//! The service parameters of nameservers (RFC 9460 §2.2, RFC 9461).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::uri::PathAndQuery;
use crate::uri_template::{UriTemplate, Variables};

/// What a DoH client puts for `dns` when it expands a template: the
/// longest query would only make the result longer.
const SAMPLE_QUERY: &str = "AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB";

/// Service parameters of a nameserver: values by the number of their key,
/// in the wire format of SVCB records (RFC 9460 §2.2).
///
/// The keys that this type knows have the format of their specification.
/// Values of others are kept as they are.
///
/// ```
/// use whitetext_core::connect_ip::SvcParams;
///
/// let params = SvcParams::new()
///     .with_alpn(["h2", "h3"])?
///     .with_no_default_alpn()
///     .with_dohpath("/dns-query{?dns}")?;
/// assert!(params.alpn().eq([&b"h2"[..], b"h3"]));
/// assert_eq!(params.port(), None);
/// # Ok::<(), whitetext_core::connect_ip::InvalidSvcParam>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SvcParams(BTreeMap<u16, Vec<u8>>);

impl SvcParams {
    /// `mandatory`: the keys that a client must know to use the nameserver
    /// (RFC 9460 §8).
    pub const MANDATORY: u16 = 0;
    /// `alpn`: the encrypted transports (RFC 9460 §7.1, RFC 9461 §4.1).
    pub const ALPN: u16 = 1;
    /// `no-default-alpn`: no unencrypted DNS (§3.2).
    pub const NO_DEFAULT_ALPN: u16 = 2;
    /// `port` (RFC 9460 §7.2).
    pub const PORT: u16 = 3;
    /// `ipv4hint`, which a nameserver must not have (§3.2).
    pub const IPV4HINT: u16 = 4;
    /// `ipv6hint`, which a nameserver must not have (§3.2).
    pub const IPV6HINT: u16 = 6;
    /// `dohpath`: the URI Template of DNS over HTTPS (RFC 9461 §5).
    pub const DOHPATH: u16 = 7;

    /// No parameters.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets `key` to a value in wire format, which must be right for the
    /// keys that this type knows.
    pub fn with(mut self, key: u16, value: Vec<u8>) -> Result<Self, InvalidSvcParam> {
        check_value(key, &value)?;
        self.0.insert(key, value);
        Ok(self)
    }

    /// Sets `mandatory` to `keys`, in any order.
    pub fn with_mandatory(
        self,
        keys: impl IntoIterator<Item = u16>,
    ) -> Result<Self, InvalidSvcParam> {
        let mut keys: Vec<u16> = keys.into_iter().collect();
        keys.sort_unstable();
        let value = keys.iter().flat_map(|key| key.to_be_bytes()).collect();
        self.with(Self::MANDATORY, value)
    }

    /// Sets `alpn` to the protocol identifiers `ids`, such as `dot`, `doq`,
    /// `h2` and `h3`: one or more, each of 1 to 255 bytes.
    pub fn with_alpn<T: AsRef<[u8]>>(
        self,
        ids: impl IntoIterator<Item = T>,
    ) -> Result<Self, InvalidSvcParam> {
        let mut value = Vec::new();
        for id in ids {
            let id = id.as_ref();
            value.push(u8::try_from(id.len()).map_err(|_| InvalidSvcParam("invalid alpn"))?);
            value.extend_from_slice(id);
        }
        self.with(Self::ALPN, value)
    }

    /// Sets `no-default-alpn`: the nameserver has only the transports of
    /// `alpn`.
    pub fn with_no_default_alpn(mut self) -> Self {
        self.0.insert(Self::NO_DEFAULT_ALPN, Vec::new());
        self
    }

    /// Sets `port`.
    pub fn with_port(mut self, port: u16) -> Self {
        self.0.insert(Self::PORT, port.to_be_bytes().to_vec());
        self
    }

    /// Sets `dohpath` to a URI Template with the variable `dns` that
    /// expands to a path (RFC 9461 §5).
    pub fn with_dohpath(self, template: &str) -> Result<Self, InvalidSvcParam> {
        if !is_doh_path(template) {
            return Err(InvalidSvcParam("invalid dohpath"));
        }
        self.with(Self::DOHPATH, template.as_bytes().to_vec())
    }

    /// The value of `key` in wire format.
    pub fn get(&self, key: u16) -> Option<&[u8]> {
        self.0.get(&key).map(Vec::as_slice)
    }

    /// The keys and values, in the order of the keys.
    pub fn iter(&self) -> impl Iterator<Item = (u16, &[u8])> {
        self.0.iter().map(|(key, value)| (*key, value.as_slice()))
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The keys that `mandatory` lists.
    pub fn mandatory(&self) -> impl Iterator<Item = u16> + '_ {
        let value = self.get(Self::MANDATORY).unwrap_or_default();
        value
            .as_chunks()
            .0
            .iter()
            .map(|key| u16::from_be_bytes(*key))
    }

    /// The protocol identifiers of `alpn`.
    pub fn alpn(&self) -> impl Iterator<Item = &[u8]> {
        alpn_ids(self.get(Self::ALPN).unwrap_or_default())
    }

    /// Whether `no-default-alpn` is set.
    pub fn no_default_alpn(&self) -> bool {
        self.0.contains_key(&Self::NO_DEFAULT_ALPN)
    }

    /// The value of `port`.
    pub fn port(&self) -> Option<u16> {
        let port = self.get(Self::PORT)?.try_into().ok()?;
        Some(u16::from_be_bytes(port))
    }

    /// The URI Template of `dohpath`, as received: see
    /// [`Nameserver::doh_template`](super::Nameserver::doh_template).
    pub fn dohpath(&self) -> Option<&str> {
        core::str::from_utf8(self.get(Self::DOHPATH)?).ok()
    }

    /// Whether `alpn` has a version of HTTP, for DNS over HTTPS (RFC 9461
    /// §4.1).
    pub(super) fn has_http(&self) -> bool {
        self.alpn()
            .any(|id| matches!(id, b"h2" | b"h3" | b"http/1.1"))
    }

    /// Checks that the parameters comply with each other's requirements
    /// (RFC 9460 §2.4.3).
    pub(super) fn check_consistent(&self) -> Result<(), InvalidSvcParam> {
        if !self.mandatory().all(|key| self.0.contains_key(&key)) {
            return Err(InvalidSvcParam("mandatory key missing"));
        }
        if self.no_default_alpn() && self.get(Self::ALPN).is_none() {
            return Err(InvalidSvcParam("no-default-alpn without alpn"));
        }
        if self.port() == Some(0) {
            return Err(InvalidSvcParam("port 0"));
        }
        match self.dohpath() {
            Some(path) if !is_doh_path(path) => Err(InvalidSvcParam("invalid dohpath")),
            None if self.has_http() => Err(InvalidSvcParam("alpn of HTTP without dohpath")),
            _ => Ok(()),
        }
    }

    /// Whether this type knows the keys that `mandatory` lists.
    pub(super) fn is_compatible(&self) -> bool {
        self.mandatory().all(|key| {
            matches!(
                key,
                Self::ALPN | Self::NO_DEFAULT_ALPN | Self::PORT | Self::DOHPATH
            )
        })
    }

    /// Reads the wire format (RFC 9460 §2.2).
    pub(super) fn decode(mut input: &[u8]) -> Result<Self, InvalidSvcParam> {
        const TRUNCATED: InvalidSvcParam = InvalidSvcParam("truncated service parameter");
        let mut params = BTreeMap::new();
        while !input.is_empty() {
            let (head, rest) = input.split_first_chunk::<4>().ok_or(TRUNCATED)?;
            let key = u16::from_be_bytes([head[0], head[1]]);
            let len = u16::from_be_bytes([head[2], head[3]]);
            let (value, rest) = rest.split_at_checked(len.into()).ok_or(TRUNCATED)?;
            if params
                .last_key_value()
                .is_some_and(|(last, _)| *last >= key)
            {
                return Err(InvalidSvcParam("unordered service parameters"));
            }
            check_value(key, value)?;
            params.insert(key, value.to_vec());
            input = rest;
        }
        Ok(Self(params))
    }

    /// Appends the wire format to `out`.
    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), InvalidSvcParam> {
        for (key, value) in &self.0 {
            let len = u16::try_from(value.len())
                .map_err(|_| InvalidSvcParam("service parameter too long"))?;
            out.extend_from_slice(&key.to_be_bytes());
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(value);
        }
        Ok(())
    }
}

/// The protocol identifiers in a value of `alpn`, up to a malformed one.
fn alpn_ids(mut value: &[u8]) -> impl Iterator<Item = &[u8]> {
    core::iter::from_fn(move || {
        let (len, rest) = value.split_first()?;
        let (id, rest) = rest.split_at_checked(usize::from(*len))?;
        value = rest;
        Some(id)
    })
}

/// Checks the format of the value of a known key.
fn check_value(key: u16, value: &[u8]) -> Result<(), InvalidSvcParam> {
    let (valid, reason) = match key {
        SvcParams::MANDATORY => {
            let (keys, rest) = value.as_chunks::<2>();
            // Big-endian numbers are in the order of their bytes. The key
            // itself, which must not be listed, is the lowest.
            let ordered = keys.windows(2).all(|pair| pair[0] < pair[1]);
            let own = keys.first().is_none_or(|first| *first == [0, 0]);
            (rest.is_empty() && ordered && !own, "invalid mandatory")
        }
        SvcParams::ALPN => {
            let (mut len, mut valid) = (0, true);
            for id in alpn_ids(value) {
                valid &= !id.is_empty();
                len += 1 + id.len();
            }
            (valid && len > 0 && len == value.len(), "invalid alpn")
        }
        SvcParams::NO_DEFAULT_ALPN => (value.is_empty(), "invalid no-default-alpn"),
        SvcParams::PORT => (value.len() == 2, "invalid port"),
        SvcParams::IPV4HINT | SvcParams::IPV6HINT => (false, "address hint of a nameserver"),
        SvcParams::DOHPATH => (core::str::from_utf8(value).is_ok(), "invalid dohpath"),
        _ => (true, ""),
    };
    if valid {
        Ok(())
    } else {
        Err(InvalidSvcParam(reason))
    }
}

/// Whether `template` is a URI Template in relative form with the variable
/// `dns` that expands to the `:path` of a request (RFC 9461 §5), with the
/// whole query and not only its start. It has to start with `/` itself, or
/// it could change the host that it is appended to.
fn is_doh_path(template: &str) -> bool {
    let Ok(parsed) = UriTemplate::parse(template) else {
        return false;
    };
    let mut vars = Variables::new();
    vars.set("dns", SAMPLE_QUERY);
    template.starts_with('/')
        && parsed.variable_names().any(|name| name == "dns")
        && !parsed.cuts_off("dns")
        && parsed
            .expand(&vars)
            .is_ok_and(|path| PathAndQuery::from_bytes(path.as_bytes()).is_ok())
}

/// The template of DNS over HTTPS at `host`, for checked parameters.
pub(super) fn doh_template(host: &str, port: Option<u16>, path: &str) -> Option<UriTemplate> {
    let mut template = String::from("https://");
    template.push_str(host);
    if let Some(port) = port.filter(|port| *port != 443) {
        template.push_str(&alloc::format!(":{port}"));
    }
    template.push_str(path);
    UriTemplate::parse(&template).ok()
}

/// Why service parameters are not valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidSvcParam(pub(super) &'static str);

impl fmt::Display for InvalidSvcParam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for InvalidSvcParam {}
