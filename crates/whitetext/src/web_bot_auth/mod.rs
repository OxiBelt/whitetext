//! Web Bot Auth: requests that say which crawler or other agent they are
//! from (draft-ietf-webbotauth-httpsig-protocol-01).
//!
//! An agent publishes its public keys at an `https` URL and signs its
//! requests with one of them, naming the URL in `Signature-Agent`. The URL
//! then identifies the agent to every server, without an agreement with any.
//! The sans-I/O part is [`security::web_bot_auth`](web_bot_auth).
//!
//! [`BotSigner`] signs requests. With `h1` and `tls`,
//! `client::Builder::web_bot_auth` has it sign all that a client sends over
//! TLS. [`PublishedKeys`] answers requests for the keys of an agent, as
//! `server::PublishBotKeys` does.
//!
//! On the other side, [`BotVerifier`] verifies the signatures of requests,
//! as `server::VerifyBots` does for a service, and tells which agents they
//! are from. With `h1` and `tls`, `Directories` fetches and keeps the keys of
//! agents.
//!
//! ```
//! # #[cfg(feature = "rustcrypto")]
//! # fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use whitetext::security::crypto::rustcrypto::provider;
//! use whitetext::security::crypto::{PrivateKeyFormat, SignatureAlgorithm};
//! use whitetext::security::web_bot_auth::AgentUrl;
//! use whitetext::web_bot_auth::BotSigner;
//! use whitetext::{Body, Method, Request, RequestHead, Uri};
//!
//! let key = provider()
//!     .signature(SignatureAlgorithm::Ed25519)?
//!     .signing_key(PrivateKeyFormat::Raw, &[7; 32])?;
//! let agent = AgentUrl::parse("https://bot.example/keys")?;
//! let signer = BotSigner::new(provider(), key, agent);
//!
//! let uri = Uri::from_bytes(b"https://example.com/news")?;
//! let request = Request::new(RequestHead::from_uri(Method::GET, uri), Body::empty());
//! let request = signer.sign_request(request)?;
//! assert_eq!(
//!     request.headers().get("signature-agent").unwrap(),
//!     "bot=\"https://bot.example/keys\"",
//! );
//! # Ok(())
//! # }
//! # #[cfg(feature = "rustcrypto")]
//! # run().unwrap();
//! ```

#[cfg(doc)]
use whitetext_security::web_bot_auth;

#[cfg(all(feature = "h1", feature = "tls"))]
mod directories;
mod published;
mod signer;
mod verifier;

#[cfg(all(feature = "h1", feature = "tls"))]
pub use directories::{Directories, DirectoriesBuilder};
pub use published::PublishedKeys;
#[cfg(all(feature = "h1", feature = "tls"))]
pub(crate) use signer::Asked;
pub use signer::BotSigner;
pub use verifier::{
    BotCheck, BotIdentity, BotOutcome, BotVerifier, Bots, KeyUnavailable, VerifiedBot,
};
