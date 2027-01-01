//! Web Bot Auth: HTTP Message Signatures for automated traffic
//! (draft-ietf-webbotauth-httpsig-protocol-01).
//!
//! An agent, such as a crawler, publishes its public keys at an `https` URL
//! and signs its requests (RFC 9421) with one of them. The request names the
//! URL in `Signature-Agent`. A server that fetches the keys from there knows
//! that whoever controls the URL made the request, and can recognize the
//! agent by it, also after it changed its keys. The URL says nothing about
//! who that is, whether it means well or what it may do.
//!
//! This module has the protocol without I/O:
//!
//! - [`AgentUrl`] is the URL, which is compared by its
//!   [`identity`](AgentUrl::identity), and [`SignatureAgentField`] the field;
//! - [`BotSignature`] signs a request, on its own or as an answer to
//!   `Accept-Signature` ([`requested`]);
//! - [`read`] finds the signatures of a request and checks what can be
//!   checked without their keys. Each [`Claim`] then says which URL and
//!   `keyid` to get the key for, and [`Claim::verify`] verifies it;
//! - [`KeyDirectory`] is what the URL provides, a JWK Set (RFC 7517).
//!   [`sign_directory`] proves the possession of its keys, so that others who
//!   are trusted with it can pass it on
//!   ([`KeyDirectory::from_redistributed`]).
//!
//! A server fetches directories by the URLs in the requests, which is
//! dangerous unless it is bounded (§6.7). [`DirectoryCache`] keeps them and
//! says when to fetch one.
//!
//! What a server makes of the result is up to it. The draft tells three cases
//! apart (Appendix C.1): the signature verifies, it is invalid (any [`Error`]
//! of [`read`] or [`Claim::verify`]), or its key could not be had, which
//! proves nothing.
//!
//! # Keys and URLs
//!
//! Keys must be looked up by the URL and the `keyid` together (§5.4). Who
//! looks for the `keyid` alone takes the request of one agent for that of any
//! other: the URL is only what the client says. [`KeyDirectory::get`] looks in
//! the keys of one URL, by their thumbprints, which it computes itself.
//!
//! # What a signature covers
//!
//! The draft asks for `@authority` or `@target-uri`, and no more: such a
//! signature is good for any request to the same host until it expires, by
//! whoever has seen it. [`BotSignature`] covers the method, the path and the
//! query too, unless told otherwise. A server can require that with
//! [`BotPolicy::with_required`].
//!
//! Nor does a signature say more about the host than the request does. Any
//! server that an agent visits can pass the request on, with the host as it
//! was. A server that answers requests for any host must therefore say which
//! ones are its own, with [`BotPolicy::with_authorities`].
//!
//! ```
//! # #[cfg(feature = "rustcrypto")] {
//! use whitetext_core::sf::Key;
//! use whitetext_core::{Method, RequestHead, Uri};
//! use whitetext_security::crypto::rustcrypto::provider;
//! use whitetext_security::crypto::{PrivateKeyFormat, SignatureAlgorithm};
//! use whitetext_security::jwk::Jwk;
//! use whitetext_security::signatures::RequestContext;
//! use whitetext_security::web_bot_auth::{
//!     AgentUrl, BotPolicy, BotSignature, DirectoryOptions, KeyDirectory, read,
//! };
//!
//! let key = provider()
//!     .signature(SignatureAlgorithm::Ed25519)?
//!     .signing_key(PrivateKeyFormat::Raw, &[7; 32])?;
//! let agent = AgentUrl::parse("https://bot.example/keys")?;
//! let published = KeyDirectory::new(provider(), [Jwk::from_key(&*key.verifying_key())?])?;
//!
//! // The agent signs a request, for 5 minutes.
//! let uri = Uri::from_bytes(b"https://example.com/news?page=2")?;
//! let mut head = RequestHead::from_uri(Method::GET, uri);
//! let signature = BotSignature::new(Key::new("sig1")?, agent, 1_800_000_000, 1_800_000_300);
//! let fields = signature.sign(&RequestContext::new(&head), &*key, provider())?;
//! fields.append_to(&mut head.headers);
//!
//! // The server gets the keys from the URL and verifies the signature.
//! let policy = BotPolicy::new(1_800_000_010);
//! let request = RequestContext::new(&head);
//! for (label, claim) in read(&request, &policy)? {
//!     let claim = claim?;
//!     let agent = claim.agent().expect("the request has a Signature-Agent");
//!     // Fetched from `agent.uri()`.
//!     let json = published.to_json();
//!     let options = DirectoryOptions::new();
//!     let keys = KeyDirectory::parse(json.as_bytes(), agent, provider(), &options)?;
//!     let key = keys.get(claim.keyid(), 1_800_000_010).expect("a known key");
//!     let verified = claim.verify(&request, key, provider(), &policy)?;
//!     assert_eq!(agent.identity(), "https://bot.example/keys");
//! }
//! # }
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use core::fmt;

use whitetext_core::header::HeaderName;
use whitetext_core::sf::Key;

use crate::crypto::CryptoError;
use crate::signatures::{self, ComponentId};

mod agent;
mod cache;
mod directory;
mod endorse;
mod sign;
#[cfg(test)]
mod tests;
mod verify;

pub use agent::{AgentUrl, InvalidAgent, SignatureAgentField};
pub use cache::{DirectoryCache, DirectoryCacheOptions, Fetch, Lookup};
pub use directory::{
    DirectoryError, DirectoryKey, DirectoryOptions, DirectoryProof, KeyDirectory, Proof,
    is_test_key, sign_directory,
};
pub use sign::{BotFields, BotSignature, accept_signature, requested};
pub use verify::{BotPolicy, Claim, Claims, read};

/// `signature-agent` (§5.2.1).
pub const SIGNATURE_AGENT: HeaderName = HeaderName::from_static("signature-agent");
/// The `tag` of the signatures of requests (§5.2).
pub const TAG: &str = "web-bot-auth";
/// The `tag` of the signatures of key directories (Appendix B.1).
pub const DIRECTORY_TAG: &str = "http-message-signatures-directory";
/// The path of the well-known key directory of a host (§8.1).
pub const WELL_KNOWN_PATH: &str = "/.well-known/http-message-signatures-directory";
/// The media type of the well-known key directory (§8.2.1).
pub const DIRECTORY_MEDIA_TYPE: &str = "application/http-message-signatures-directory+json";

/// The length of a SHA-256 thumbprint in unpadded base64url.
const THUMBPRINT_LEN: usize = 43;

/// Why a request could not be signed, or why its signature is invalid.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A field is malformed, or the signature is not a valid one of RFC
    /// 9421 for this message and policy.
    Signature(signatures::Error),
    /// `Signature-Agent` has something else than the URL of an agent.
    Agent(InvalidAgent),
    /// The signature covers several members of `Signature-Agent`, none with
    /// its own label, so that it does not say whose it is.
    AmbiguousAgent,
    /// The request already has a signature or an agent with the label, or a
    /// `Signature-Agent` in the form of earlier drafts, which takes no
    /// second agent.
    LabelInUse(Key),
    /// The signature covers neither `@authority` nor `@target-uri`.
    MissingTarget,
    /// The signature lacks a parameter that the draft requires.
    MissingParameter(&'static str),
    /// `keyid` is not the thumbprint of the key.
    KeyId,
    /// The signature expires before it was created.
    Lifetime,
    /// The signature covers that of another label, but not all that this one
    /// covers (§5.2.2).
    Endorsement(Key),
    /// The request did not come over TLS (§6.1).
    Insecure,
    /// The request is for another host than those of the policy
    /// ([`BotPolicy::with_authorities`]).
    OtherAuthority,
    /// The key cannot be used at this time or for such signatures.
    UnusableKey,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signature(error) => error.fmt(f),
            Self::Agent(error) => error.fmt(f),
            Self::AmbiguousAgent => f.write_str("signature that covers several agents"),
            Self::LabelInUse(label) => write!(f, "signature label {} in use", label.as_str()),
            Self::MissingTarget => {
                f.write_str("signature that covers neither @authority nor @target-uri")
            }
            Self::MissingParameter(name) => write!(f, "signature without {name}"),
            Self::KeyId => f.write_str("keyid is not the thumbprint of the key"),
            Self::Lifetime => f.write_str("signature that expires before its creation"),
            Self::Endorsement(label) => write!(
                f,
                "signature that covers {} without its components",
                label.as_str()
            ),
            Self::Insecure => f.write_str("signature sent without TLS"),
            Self::OtherAuthority => f.write_str("signature for another host"),
            Self::UnusableKey => f.write_str("the key is not usable for the signature"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Signature(error) => Some(error),
            Self::Agent(error) => Some(error),
            _ => None,
        }
    }
}

impl From<signatures::Error> for Error {
    fn from(error: signatures::Error) -> Self {
        Self::Signature(error)
    }
}

impl From<InvalidAgent> for Error {
    fn from(error: InvalidAgent) -> Self {
        Self::Agent(error)
    }
}

impl From<CryptoError> for Error {
    fn from(error: CryptoError) -> Self {
        Self::Signature(error.into())
    }
}

/// The component of the agent of the signature `label` (§5.2.1).
fn agent_component(label: &str) -> ComponentId {
    ComponentId::header(&SIGNATURE_AGENT).with_key(label)
}
