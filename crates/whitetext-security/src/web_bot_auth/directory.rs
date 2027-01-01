//! Key directories, and the proof that their server has the keys (§5.5,
//! Appendix B).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::header::{HeaderName, HeaderValue};
use whitetext_core::sf::{Dictionary, Key};
use whitetext_core::{Authority, HeaderMap, Method, RequestHead, ResponseHead, StatusCode};

use super::{AgentUrl, DIRECTORY_MEDIA_TYPE, DIRECTORY_TAG, Error, verify};
use crate::crypto::{CryptoError, CryptoProvider, SigningKey};
use crate::digest_fields::{self, Digests, IntegrityField};
use crate::jwk::{Jwk, JwkSet, SetError};
use crate::signatures::{
    self, ComponentId, Config, Derived, Message, RequestContext, ResponseContext, SIGNATURE_INPUT,
    SignKey, SignatureField, SignatureInputField, SignatureParams, VerifyPolicy,
};

/// The thumbprints of keys whose private part is in a public document: the
/// asymmetric keys of RFC 9421 Appendix B.1, which the draft and many
/// examples use, and that of RFC 8037 Appendix A.
const TEST_KEYS: [&str; 5] = [
    // test-key-rsa
    "BHj8s0GPnMEQtkaULIM-PLgEhLBbuGUQ1vMxmBWZzEo",
    // test-key-rsa-pss
    "oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA",
    // test-key-ecc-p256
    "ydQXMtvbsOsZyFir-Y7A8t7fKEM1gbKPvyFkdpu4fvI",
    // test-key-ed25519
    "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U",
    "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
];

/// Whether `thumbprint` is that of a key that everyone has the private part
/// of, since it is an example in an RFC. [`BotPolicy`](super::BotPolicy)
/// refuses the signatures of these keys (§6.8).
pub fn is_test_key(thumbprint: &str) -> bool {
    TEST_KEYS.contains(&thumbprint)
}

/// Why a response or a text is not a key directory.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectoryError {
    /// The status is not 200 (OK). Redirects are not followed (§5.5).
    Status(StatusCode),
    /// The well-known URL has another media type than
    /// [`DIRECTORY_MEDIA_TYPE`].
    MediaType,
    /// The text is longer than allowed.
    TooLong,
    /// The text is not a JWK Set, or has too many keys.
    Set(SetError),
    /// The provider lacks SHA-256.
    Crypto(CryptoError),
    /// The URL is not a well-known one. Only the directories there can be
    /// redistributed (Appendix B).
    NotWellKnown,
    /// `Content-Digest` is missing, malformed or not that of the text.
    Digest,
    /// The fields of the signatures are malformed.
    Signature(signatures::Error),
}

impl fmt::Display for DirectoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(status) => write!(f, "key directory with status {status}"),
            Self::MediaType => f.write_str("key directory with another media type"),
            Self::TooLong => f.write_str("key directory that is too long"),
            Self::Set(error) => write!(f, "key directory: {error}"),
            Self::Crypto(error) => write!(f, "key directory: {error}"),
            Self::NotWellKnown => f.write_str("key directory that is not at the well-known URL"),
            Self::Digest => f.write_str("key directory without a valid Content-Digest"),
            Self::Signature(error) => write!(f, "key directory: {error}"),
        }
    }
}

impl core::error::Error for DirectoryError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Set(error) => Some(error),
            Self::Crypto(error) => Some(error),
            Self::Signature(error) => Some(error),
            _ => None,
        }
    }
}

impl From<SetError> for DirectoryError {
    fn from(error: SetError) -> Self {
        Self::Set(error)
    }
}

impl From<CryptoError> for DirectoryError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<signatures::Error> for DirectoryError {
    fn from(error: signatures::Error) -> Self {
        Self::Signature(error)
    }
}

/// What to accept as a key directory. Anyone can have a server read one, so
/// that it is bounded (§6.7).
#[derive(Clone, Debug)]
pub struct DirectoryOptions {
    max_len: usize,
    max_keys: usize,
    any_media_type: bool,
}

impl Default for DirectoryOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl DirectoryOptions {
    /// At most 64 KiB and 64 keys.
    pub fn new() -> Self {
        Self {
            max_len: 64 * 1024,
            max_keys: 64,
            any_media_type: false,
        }
    }

    /// The longest text that is read, in bytes, after decoding.
    pub fn with_max_len(mut self, bytes: usize) -> Self {
        self.max_len = bytes;
        self
    }

    /// The most keys that a directory may have.
    pub fn with_max_keys(mut self, keys: usize) -> Self {
        self.max_keys = keys;
        self
    }

    /// Whether to accept the well-known URL with another media type than the
    /// one that it must have (default no). Other URLs may have any.
    pub fn with_any_media_type(mut self, accept: bool) -> Self {
        self.any_media_type = accept;
        self
    }

    /// The longest text that is read, in bytes.
    pub fn max_len(&self) -> usize {
        self.max_len
    }
}

/// The times of the signature that proves the possession of a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proof {
    /// When the directory was signed. It is as recent as a directory that was
    /// fetched at that time (§4.4).
    pub created: i64,
    /// Until when the key can be taken for one of the URL.
    pub expires: i64,
}

/// A key of a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryKey {
    thumbprint: String,
    jwk: Jwk,
    proof: Option<Proof>,
}

impl DirectoryKey {
    /// The thumbprint, computed from the key.
    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    /// The key.
    pub fn jwk(&self) -> &Jwk {
        &self.jwk
    }

    /// The proof of possession that was verified, for keys from
    /// [`KeyDirectory::from_redistributed`].
    pub fn proof(&self) -> Option<Proof> {
        self.proof
    }

    /// Whether the key and its proof, if there is one, are valid at `now`.
    pub fn is_valid_at(&self, now: i64) -> bool {
        self.jwk.is_valid_at(now) && self.proof.is_none_or(|proof| now <= proof.expires)
    }
}

/// The keys that a URL provides, by their thumbprints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyDirectory {
    keys: Vec<DirectoryKey>,
    /// The identity of the agent that the proofs are for.
    proven_for: Option<String>,
}

impl KeyDirectory {
    /// The directory of `keys`, to publish it or because the keys are known
    /// in another way. Their `kid` becomes the thumbprint, as the well-known
    /// URL requires.
    pub fn new(
        provider: &CryptoProvider,
        keys: impl IntoIterator<Item = Jwk>,
    ) -> Result<Self, CryptoError> {
        let mut directory = Self::default();
        for jwk in keys {
            let thumbprint = jwk.thumbprint(provider)?;
            directory.push(DirectoryKey {
                jwk: jwk.with_kid(&*thumbprint),
                thumbprint,
                proof: None,
            });
        }
        Ok(directory)
    }

    /// The directory that `agent` provides in `body`.
    ///
    /// Left out are the entries that are malformed or that this crate cannot
    /// use, and at the well-known URL those whose `kid` is not their
    /// thumbprint (§5.5).
    pub fn parse(
        body: &[u8],
        agent: &AgentUrl,
        provider: &CryptoProvider,
        options: &DirectoryOptions,
    ) -> Result<Self, DirectoryError> {
        if body.len() > options.max_len {
            return Err(DirectoryError::TooLong);
        }
        let set = JwkSet::parse(body, options.max_keys)?;
        let mut directory = Self::default();
        for jwk in set.keys() {
            let thumbprint = jwk.thumbprint(provider)?;
            if agent.is_well_known() && jwk.kid().is_some_and(|kid| kid != thumbprint) {
                continue;
            }
            directory.push(DirectoryKey {
                jwk: jwk.clone(),
                thumbprint,
                proof: None,
            });
        }
        Ok(directory)
    }

    /// The directory in the response to a `GET` of [`AgentUrl::uri`], with
    /// `body` after any content coding was removed. The caller must not have
    /// followed redirects.
    pub fn from_response(
        head: &ResponseHead,
        body: &[u8],
        agent: &AgentUrl,
        provider: &CryptoProvider,
        options: &DirectoryOptions,
    ) -> Result<Self, DirectoryError> {
        if head.status != StatusCode::OK {
            return Err(DirectoryError::Status(head.status));
        }
        if agent.is_well_known() && !options.any_media_type && !has_media_type(&head.headers) {
            return Err(DirectoryError::MediaType);
        }
        Self::parse(body, agent, provider, options)
    }

    /// The directory in a response of `agent` that someone else fetched at
    /// some time and passed on (§5.5.3), with `body` as it was sent.
    ///
    /// It has those keys only that signed the response ([`sign_directory`]),
    /// and no longer than their signatures are valid. This shows that who has
    /// the keys meant them for this URL, so that nobody can pass them on as
    /// those of another. It does not show that the URL provides them: anyone
    /// can make a key and sign with it for any host. Take responses only from
    /// someone who is trusted to have fetched them from the host over TLS.
    pub fn from_redistributed(
        head: &ResponseHead,
        body: &[u8],
        agent: &AgentUrl,
        provider: &CryptoProvider,
        options: &DirectoryOptions,
        now: i64,
    ) -> Result<Self, DirectoryError> {
        if !agent.is_well_known() {
            return Err(DirectoryError::NotWellKnown);
        }
        let mut directory = Self::from_response(head, body, agent, provider, options)?;
        let digest = IntegrityField::Content
            .from_headers(&head.headers)
            .and_then(Result::ok)
            .ok_or(DirectoryError::Digest)?;
        let algorithms: Vec<_> = digest
            .algorithms()
            .filter(|algorithm| algorithm.hash_algorithm().is_some())
            .collect();
        let computed =
            Digests::compute(provider, &algorithms, body).map_err(|_| DirectoryError::Digest)?;
        digest
            .verify(&computed)
            .map_err(|_| DirectoryError::Digest)?;

        let request = RequestHead::from_uri(Method::GET, agent.uri().clone());
        let message = Message::Response(
            ResponseContext::new(head).with_request(RequestContext::new(&request)),
        );
        // One signature for each key.
        let config = Config::new().with_max_labels(options.max_keys);
        let policy = proof_components()
            .into_iter()
            .fold(VerifyPolicy::new(now), VerifyPolicy::with_required)
            .with_algorithms(&verify::asymmetric())
            .with_created_required()
            // A proof from the future would be newer than any fetch (B.1).
            .with_max_skew(0)
            .with_tag(DIRECTORY_TAG)
            .with_config(config.clone());
        let input = Dictionary::parse_lines(head.headers.get_all(SIGNATURE_INPUT))
            .map_err(signatures::Error::from)?;
        if input.len() > config.max_labels() {
            return Err(signatures::Error::TooManyLabels.into());
        }
        for (label, member) in input.iter() {
            let Some(params) = member.as_inner_list().and_then(|list| {
                SignatureParams::from_inner_list(list, config.max_components()).ok()
            }) else {
                continue;
            };
            let (Some(keyid), Some(created), Some(expires)) =
                (params.keyid(), params.created(), params.expires())
            else {
                continue;
            };
            let Some(key) = directory.keys.iter_mut().find(|key| {
                key.thumbprint == keyid && key.proof.is_none_or(|proof| proof.created < created)
            }) else {
                continue;
            };
            let verified = verify::verify_with(
                &message,
                label,
                &params,
                &key.jwk,
                provider,
                &verify::asymmetric(),
                &policy,
            );
            if verified.is_ok() {
                key.proof = Some(Proof { created, expires });
            }
        }
        directory.keys.retain(|key| key.proof.is_some());
        directory.proven_for = Some(agent.identity().into());
        Ok(directory)
    }

    /// Adds a key that is not there yet.
    fn push(&mut self, key: DirectoryKey) {
        if !self.keys.contains(&key) {
            self.keys.push(key);
        }
    }

    /// The key with the thumbprint `keyid` that is valid at `now`, in
    /// seconds since the Unix epoch.
    pub fn get(&self, keyid: &str, now: i64) -> Option<&Jwk> {
        self.keys
            .iter()
            .find(|key| key.thumbprint == keyid && key.is_valid_at(now))
            .map(DirectoryKey::jwk)
    }

    /// The keys, in order.
    pub fn keys(&self) -> &[DirectoryKey] {
        &self.keys
    }

    /// Drops the keys that `other` does not have. Tells whether there were
    /// any.
    pub(super) fn keep_common(&mut self, other: &Self) -> bool {
        let before = self.keys.len();
        let is_there = |key: &DirectoryKey| {
            let mut keys = other.keys.iter();
            keys.any(|other| other.thumbprint == key.thumbprint)
        };
        self.keys.retain(is_there);
        self.keys.len() < before
    }

    /// Whether the keys have proofs that they are of `agent`.
    pub(super) fn is_proven_for(&self, agent: &AgentUrl) -> bool {
        self.proven_for.as_deref() == Some(agent.identity())
    }

    /// Whether there are no keys.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The directory as the JWK Set that its URL serves, with the media type
    /// [`DIRECTORY_MEDIA_TYPE`] at the well-known URL.
    pub fn to_json(&self) -> String {
        let keys = self.keys.iter().map(|key| key.jwk.clone());
        JwkSet::new(keys).to_value().to_json()
    }
}

/// Whether the media type is that of key directories, with or without
/// parameters.
fn has_media_type(headers: &HeaderMap) -> bool {
    let mut lines = headers.get_all(HeaderName::CONTENT_TYPE);
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return false;
    };
    let essence = line.as_bytes().split(|byte| *byte == b';').next();
    essence.is_some_and(|essence| {
        essence
            .trim_ascii()
            .eq_ignore_ascii_case(DIRECTORY_MEDIA_TYPE.as_bytes())
    })
}

/// The fields with which the server of a directory proves that it has the
/// keys (Appendix B.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryProof {
    /// `Content-Digest`.
    pub content_digest: HeaderValue,
    /// `Signature-Input`, with one signature for each key.
    pub signature_input: HeaderValue,
    /// `Signature`.
    pub signature: HeaderValue,
}

/// Signs the response with `body` to a request for the well-known URL at
/// `authority`, once with each of `keys`.
///
/// The signatures are good for anyone who has the response until `expires`.
/// They cover the authority, so that no other host can take the keys for its
/// own, but not the path: keys of another URL than the well-known one must not
/// be signed in this way, or others could pass them on as those of the host.
pub fn sign_directory<'a>(
    authority: &Authority,
    body: &[u8],
    keys: impl IntoIterator<Item = &'a dyn SigningKey>,
    created: i64,
    expires: i64,
    provider: &CryptoProvider,
) -> Result<DirectoryProof, Error> {
    if expires < created {
        return Err(Error::Lifetime);
    }
    let agent = AgentUrl::well_known(authority)?;
    let content_digest = Digests::compute(provider, &[digest_fields::Algorithm::Sha256], body)
        .and_then(|digests| digests.to_header_value())
        .map_err(|_| CryptoError::Unsupported)?;
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers
        .insert(IntegrityField::Content.name(), content_digest.clone());
    let request = RequestHead::from_uri(Method::GET, agent.uri().clone());
    let message =
        Message::Response(ResponseContext::new(&head).with_request(RequestContext::new(&request)));
    let mut input = SignatureInputField::new();
    let mut signatures = SignatureField::new();
    for (index, key) in keys.into_iter().enumerate() {
        let label = Key::new(alloc::format!("key{index}"))
            .map_err(|_| signatures::Error::InvalidField("invalid label"))?;
        let thumbprint = Jwk::from_key(&*key.verifying_key())?.thumbprint(provider)?;
        let params = SignatureParams::new(proof_components())
            .with_created(created)
            .with_expires(expires)
            .with_keyid(&thumbprint)
            .with_tag(DIRECTORY_TAG);
        let key = SignKey::Asymmetric(key);
        signatures::sign(&message, label, params, key, &Config::new())?
            .add_to(&mut input, &mut signatures)?;
    }
    Ok(DirectoryProof {
        content_digest,
        signature_input: input.to_header_value()?,
        signature: signatures.to_header_value()?,
    })
}

/// What the proof covers.
fn proof_components() -> [ComponentId; 2] {
    [
        ComponentId::derived(Derived::Authority).with_req(),
        ComponentId::header(&IntegrityField::Content.name()),
    ]
}
