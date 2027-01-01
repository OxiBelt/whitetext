//! The URL that identifies an agent, and the `Signature-Agent` field that
//! carries it (§4, §5.2.1, §5.5).

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::header::HeaderValue;
use whitetext_core::sf::{BareItem, Dictionary, Item, Key, ListEntry};
use whitetext_core::uri::Reference;
use whitetext_core::{Authority, HeaderMap, Uri};

use super::{Error, SIGNATURE_AGENT, WELL_KNOWN_PATH};
use crate::signatures;

/// The longest URL that is read, in bytes.
const MAX_URL_LEN: usize = 2048;

/// A text that does not identify an agent: not an absolute `https` URI, one
/// with user information or a fragment, or one of more than 2048 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidAgent;

impl fmt::Display for InvalidAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not the https URL of a signature agent")
    }
}

impl core::error::Error for InvalidAgent {}

/// The `https` URL that an agent publishes its keys at.
///
/// The URL alone is a claim that anyone can make. It identifies an agent once
/// it is known to provide the key that signed the request (§4.1).
///
/// Its [`identity`](Self::identity) is what to compare, log and set policy
/// by. The type itself cannot be compared, since the URLs of one identity
/// can differ in their queries.
///
/// ```
/// use whitetext_security::web_bot_auth::AgentUrl;
///
/// let agent = AgentUrl::parse("https://Bot.example:443/a/../keys?v=2")?;
/// assert_eq!(agent.identity(), "https://bot.example/keys");
/// assert_eq!(agent.uri().to_string(), "https://bot.example/keys?v=2");
/// assert_eq!(agent.domain(), None);
/// # Ok::<(), whitetext_security::web_bot_auth::InvalidAgent>(())
/// ```
#[derive(Clone, Debug)]
pub struct AgentUrl {
    text: String,
    uri: Uri,
    identity: String,
}

impl AgentUrl {
    /// Reads a URL.
    pub fn parse(text: &str) -> Result<Self, InvalidAgent> {
        if text.len() > MAX_URL_LEN {
            return Err(InvalidAgent);
        }
        let mut url = Reference::parse(text.as_bytes()).map_err(|_| InvalidAgent)?;
        if url.scheme() != Some("https") || url.userinfo().is_some() || url.fragment().is_some() {
            return Err(InvalidAgent);
        }
        url.normalize();
        // Refuses a URL without a host.
        let uri = url.to_uri().map_err(|_| InvalidAgent)?;
        let normal = url.to_string();
        let identity = match normal.split_once('?') {
            Some((identity, _)) => identity.to_string(),
            None => normal,
        };
        Ok(Self {
            text: text.into(),
            uri,
            identity,
        })
    }

    /// The well-known URL of the host at `authority` (§8.1), which names the
    /// domain and not only a path on it (§4.5).
    pub fn well_known(authority: &Authority) -> Result<Self, InvalidAgent> {
        Self::parse(&alloc::format!("https://{authority}{WELL_KNOWN_PATH}"))
    }

    /// The URL as it was given, which goes into `Signature-Agent`.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The identifier: the URL, normalized (RFC 3986 §6.2.2, §6.2.3) and
    /// without its query (§5.5).
    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// The URL to fetch the keys from: that given, normalized as clients do
    /// before they send a request, with its query. A path such as
    /// `/files/../keys` is thus not fetched as a file and then taken for
    /// `/keys`.
    pub fn uri(&self) -> &Uri {
        &self.uri
    }

    /// The host, without the port and a dot at the end. Whoever controls it
    /// can make any number of URLs, so that bounds are for the host.
    pub fn host(&self) -> &str {
        let host = self.uri.authority().map_or("", Authority::host);
        host.strip_suffix('.').unwrap_or(host)
    }

    /// Whether this is the well-known URL of its host (§4.5, §8.1).
    pub fn is_well_known(&self) -> bool {
        self.uri.path_and_query().path() == WELL_KNOWN_PATH
    }

    /// The authority of the well-known URL: the domain that stands behind
    /// the keys, which another URL does not name.
    pub fn domain(&self) -> Option<&Authority> {
        self.uri.authority().filter(|_| self.is_well_known())
    }
}

impl fmt::Display for AgentUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// The `Signature-Agent` field (§5.2.1): the URL of the agent that made each
/// signature, by the label of the signature.
///
/// Reading it, members that are not a String or that have parameters are left
/// out, which the draft has verifiers do with the latter. The URLs are not
/// checked: [`AgentUrl::parse`] does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureAgentField {
    members: Vec<(Key, String)>,
    legacy: Option<String>,
}

impl SignatureAgentField {
    /// A field without members.
    pub fn new() -> Self {
        Self::default()
    }

    /// The field of `headers`, with at most `max_labels` members; `None`
    /// without one.
    pub fn from_headers(headers: &HeaderMap, max_labels: usize) -> Result<Option<Self>, Error> {
        if !headers.contains(SIGNATURE_AGENT) {
            return Ok(None);
        }
        Self::parse_lines(headers.get_all(SIGNATURE_AGENT), max_labels).map(Some)
    }

    /// Reads the field from its lines. One line that starts with a double
    /// quote is the form of earlier drafts, a String alone
    /// ([`legacy`](Self::legacy)).
    pub fn parse_lines<I>(lines: I, max_labels: usize) -> Result<Self, Error>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let lines: Vec<I::Item> = lines.into_iter().collect();
        if let [line] = lines.as_slice()
            && line.as_ref().trim_ascii_start().starts_with(b"\"")
        {
            let item = Item::parse(line.as_ref()).map_err(signatures::Error::from)?;
            let legacy = match item {
                Item {
                    bare_item: BareItem::String(url),
                    params,
                } if params.is_empty() => Some(url),
                _ => None,
            };
            return Ok(Self {
                members: Vec::new(),
                legacy,
            });
        }
        let members = Dictionary::parse_lines(lines).map_err(signatures::Error::from)?;
        if members.len() > max_labels {
            return Err(signatures::Error::TooManyLabels.into());
        }
        let members = members.iter().filter_map(|(label, member)| match member {
            ListEntry::Item(item) if item.params.is_empty() => {
                Some((label.clone(), item.bare_item.as_string()?.into()))
            }
            _ => None,
        });
        Ok(Self {
            members: members.collect(),
            legacy: None,
        })
    }

    /// The URL of the member `label`.
    pub fn get(&self, label: &str) -> Option<&str> {
        let (_, url) = self.members.iter().find(|(key, _)| key.as_str() == label)?;
        Some(url)
    }

    /// The URL of a field in the form of earlier drafts, which names the
    /// agent of the signature that covers the field.
    pub fn legacy(&self) -> Option<&str> {
        self.legacy.as_deref()
    }

    /// The labels and URLs, in order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&Key, &str)> {
        self.members.iter().map(|(key, url)| (key, url.as_str()))
    }

    /// Sets the agent of the signature `label`.
    pub fn insert(&mut self, label: Key, agent: &AgentUrl) {
        self.legacy = None;
        let url = agent.as_str().into();
        match self.members.iter_mut().find(|(key, _)| *key == label) {
            Some((_, value)) => *value = url,
            None => self.members.push((label, url)),
        }
    }

    /// The field value, always in the form of a Dictionary; fails without
    /// members.
    pub fn to_header_value(&self) -> Result<HeaderValue, Error> {
        if self.members.is_empty() {
            return Err(
                signatures::Error::InvalidField("a field without labels is omitted").into(),
            );
        }
        let members: Dictionary = self
            .iter()
            .map(|(label, url)| {
                (
                    label.clone(),
                    ListEntry::Item(Item::new(BareItem::String(url.into()))),
                )
            })
            .collect();
        Ok(members.to_header_value().map_err(signatures::Error::from)?)
    }
}
