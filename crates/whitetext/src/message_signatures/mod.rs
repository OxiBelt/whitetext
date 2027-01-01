//! HTTP Message Signatures (RFC 9421) on requests and responses.
//!
//! [`MessageSigner`] signs messages and [`MessageVerifier`] checks their
//! signatures, over the sans-I/O [`signatures`]
//! module: they choose the covered components, take the time from the system
//! clock and tie the content to the signature through `Content-Digest` (RFC
//! 9530).
//!
//! # What is covered
//!
//! | Message | By default |
//! |---|---|
//! | Request | `@method`, `@target-uri` |
//! | Response | `@status`, and `@method` and `@target-uri` of the request (`req`), so that it cannot pass for the answer to another method or URI |
//! | Both, if the message has content | `content-digest` |
//! | Both, if present | `content-type`, `content-encoding` |
//!
//! Everything else that a message says is not signed, and whoever is on the
//! path can change it: name the other fields that matter with
//! [`MessageSigner::if_present`] or [`MessageSigner::components`], and
//! require them with [`MessageVerifier::required`].
//!
//! # Recorded messages
//!
//! Whoever is on the path can send a signed message again until the verifier
//! finds it too old ([`MessageVerifier::max_age`]). Of requests,
//! `server::RequireSignature` can accept each one once. A recorded response
//! passes for the answer to a later request with the same method and URI,
//! also if that has other content, unless [`MessageVerifier::ask_nonce`] is
//! on.
//!
//! # Content
//!
//! A signature covers the content through the digest in `Content-Digest`.
//! The signer adds the field for a body in memory. The digest of a streamed
//! body is not known when its head is signed: the caller sets
//! `Content-Digest`, or the signer refuses the message.
//!
//! The verifier refuses a message that has content if the signature does
//! not cover `content-digest`, and otherwise checks the digest while the
//! body is read, as [`Integrity`](crate::integrity::Integrity) does: content
//! that does not match ends the body with
//! [`ErrorKind::Integrity`](crate::ErrorKind) instead of its end, so nothing
//! of it is to be trusted before the end.
//!
//! # Behind a proxy
//!
//! `@target-uri` has the scheme and the authority that the client used. A
//! server that a gateway forwards to may see others, and sets what the
//! client sees with [`MessageVerifier::scheme`] and
//! [`MessageVerifier::authority`].
//!
//! ```
//! # #[cfg(feature = "rustcrypto")]
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use whitetext::message_signatures::{MessageSigner, MessageVerifier, VerifyKeys};
//! use whitetext::security::crypto::rustcrypto::provider;
//! use whitetext::security::crypto::{PrivateKeyFormat, SignatureAlgorithm};
//! use whitetext::{Body, Method, Request, RequestHead, Uri};
//!
//! let key = provider()
//!     .signature(SignatureAlgorithm::Ed25519)?
//!     .signing_key(PrivateKeyFormat::Raw, &[7; 32])?;
//! let keys = VerifyKeys::new().with_key("client-7", key.verifying_key());
//! let signer = MessageSigner::new(provider(), key).keyid("client-7");
//! let verifier = MessageVerifier::new(provider(), keys);
//!
//! let uri = Uri::from_bytes(b"https://example.com/orders")?;
//! let request = Request::new(RequestHead::from_uri(Method::POST, uri), Body::from("two"));
//! let request = signer.sign_request(request)?;
//! assert!(request.headers().contains("signature"));
//!
//! let (request, verified) = verifier.verify_request(request)?;
//! assert_eq!(verified.params().keyid(), Some("client-7"));
//! assert_eq!(request.body.collect().await?, b"two");
//! # Ok(())
//! # }
//! ```

use std::fmt;

use whitetext_core::sf::Key;
use whitetext_core::{Authority, HeaderMap, RequestHead, ResponseHead, Scheme};
use whitetext_security::crypto::CryptoProvider;
use whitetext_security::digest_fields;
use whitetext_security::signatures::{self, ComponentId, Derived, RequestContext};

mod keys;
mod signer;
mod verifier;

pub use keys::{SignatureKey, VerifyKeys};
pub use signer::MessageSigner;
#[cfg(feature = "web-bot-auth")]
pub(crate) use signer::add_digest;
pub use verifier::MessageVerifier;

/// Why a message could not be signed, or its signature not be accepted.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageSignatureError {
    /// The signature could not be made or does not verify.
    Signature(signatures::Error),
    /// The body is streamed and the message has no `Content-Digest`, so
    /// that the signature cannot cover the content.
    StreamedContent,
    /// The message already has a signature with the signer's label.
    LabelInUse(Key),
    /// `Content-Digest` could not be computed.
    Digest(digest_fields::Error),
    /// The signature covers a `Content-Digest` without a digest that can be
    /// checked, or one of content that the message does not have.
    ContentNotCovered,
    /// The signature of a response does not have the nonce that its request
    /// asked for.
    OtherNonce,
    /// The request could not be signed for an agent, or the signature of an
    /// agent is not valid ([`crate::web_bot_auth`]).
    #[cfg(feature = "web-bot-auth")]
    Agent(whitetext_security::web_bot_auth::Error),
}

impl fmt::Display for MessageSignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signature(error) => error.fmt(f),
            Self::StreamedContent => f.write_str("streamed content without content-digest"),
            Self::LabelInUse(label) => write!(f, "signature label {} in use", label.as_str()),
            Self::Digest(error) => write!(f, "content-digest: {error}"),
            Self::ContentNotCovered => {
                f.write_str("the signed content-digest is not that of the content")
            }
            Self::OtherNonce => f.write_str("signature without the nonce that was asked for"),
            #[cfg(feature = "web-bot-auth")]
            Self::Agent(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for MessageSignatureError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Signature(error) => Some(error),
            Self::Digest(error) => Some(error),
            #[cfg(feature = "web-bot-auth")]
            Self::Agent(error) => Some(error),
            _ => None,
        }
    }
}

impl From<signatures::Error> for MessageSignatureError {
    fn from(error: signatures::Error) -> Self {
        Self::Signature(error)
    }
}

#[cfg(feature = "web-bot-auth")]
impl From<whitetext_security::web_bot_auth::Error> for MessageSignatureError {
    fn from(error: whitetext_security::web_bot_auth::Error) -> Self {
        Self::Agent(error)
    }
}

/// How the client sees the target of a request, where that differs from
/// what its head says.
#[derive(Clone, Debug, Default)]
pub(crate) struct Target {
    pub(crate) scheme: Option<Scheme>,
    pub(crate) authority: Option<Authority>,
}

impl Target {
    /// `head` with the target as the client sees it. An HTTP/1.1 request
    /// has no scheme when it did not come over TLS.
    pub(crate) fn context<'a>(&'a self, head: &'a RequestHead) -> RequestContext<'a> {
        let scheme = self.scheme.as_ref().or(head.scheme.as_ref());
        let context = RequestContext::new(head).with_scheme(scheme.unwrap_or(&Scheme::HTTP));
        match &self.authority {
            Some(authority) => context.with_authority(authority),
            None => context,
        }
    }
}

/// The components of a request that are covered, or required, unless the
/// caller says otherwise.
fn request_components() -> Vec<ComponentId> {
    vec![
        ComponentId::derived(Derived::Method),
        ComponentId::derived(Derived::TargetUri),
    ]
}

/// The same of a response.
fn response_components() -> Vec<ComponentId> {
    vec![
        ComponentId::derived(Derived::Status),
        ComponentId::derived(Derived::Method).with_req(),
        ComponentId::derived(Derived::TargetUri).with_req(),
    ]
}

/// The label of signatures unless the caller says otherwise.
#[allow(clippy::expect_used)]
fn default_label() -> Key {
    Key::new("sig1").expect("a valid key")
}

/// A nonce of 16 random bytes in hexadecimal digits.
pub(crate) fn random_nonce(provider: &CryptoProvider) -> Result<String, MessageSignatureError> {
    let mut bytes = [0; 16];
    provider
        .random
        .fill(&mut bytes)
        .map_err(signatures::Error::from)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Whether the `head` of a response to `request` rules content out,
/// whatever its fields say (RFC 9110 §6.4.1).
fn has_no_content(request: &RequestHead, head: &ResponseHead) -> bool {
    request.method == whitetext_core::Method::HEAD
        || head.status.is_informational()
        || matches!(head.status.as_u16(), 204 | 304)
}

/// Whether one of the signatures in `headers` has `label`. Fields that do
/// not parse have none that a recipient could use.
fn has_label(headers: &HeaderMap, label: &Key) -> bool {
    [signatures::SIGNATURE_INPUT, signatures::SIGNATURE]
        .iter()
        .any(|name| {
            whitetext_core::sf::Dictionary::parse_lines(headers.get_all(name.as_str()))
                .is_ok_and(|members| members.get(label.as_str()).is_some())
        })
}

#[cfg(all(test, feature = "rustcrypto"))]
mod tests;
