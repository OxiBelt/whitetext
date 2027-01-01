//! Signing requests as an agent.

use std::sync::Arc;
use std::time::Duration;

use whitetext_core::sf::Key;
use whitetext_core::{HeaderMap, HeaderName, Request, RequestHead};
use whitetext_security::crypto::{CryptoProvider, SigningKey};
use whitetext_security::digest_fields::CONTENT_DIGEST;
use whitetext_security::signatures::{
    ComponentId, Config, RequestContext, SignatureInputField, SignatureParams, SignatureRequest,
};
use whitetext_security::web_bot_auth::{AgentUrl, BotSignature, requested};

use crate::body::Body;
use crate::clock;
use crate::message_signatures::{MessageSignatureError, add_digest, random_nonce};

/// The longest nonce that a server can have sent back to it, in bytes.
const MAX_NONCE: usize = 1024;

/// Signs requests as those of one agent, with one key.
///
/// A signature covers `@method`, `@authority`, `@path` and `@query`, so that
/// it is good for one request only, and what of `Content-Type`,
/// `Content-Encoding` and `Content-Digest` the request has. It is valid for 5
/// minutes and has a random nonce, by which a server can accept it once
/// only.
///
/// A body in memory is covered through the `Content-Digest` that the signer
/// adds. The content of a streamed body is not covered, unless the caller
/// sets the field.
#[derive(Clone, Debug)]
pub struct BotSigner {
    provider: &'static CryptoProvider,
    key: Arc<dyn SigningKey>,
    agent: AgentUrl,
    label: Key,
    components: Option<Vec<ComponentId>>,
    if_present: Vec<ComponentId>,
    cover_content: bool,
    lifetime: Duration,
    nonce: bool,
    name_algorithm: bool,
    config: Config,
}

impl BotSigner {
    /// Signs with `key`, whose public part `agent` provides
    /// ([`KeyDirectory`]), under the label `bot`. Shared secrets are not
    /// possible: nobody else has the key.
    ///
    /// [`KeyDirectory`]: whitetext_security::web_bot_auth::KeyDirectory
    #[allow(clippy::expect_used)]
    pub fn new(
        provider: &'static CryptoProvider,
        key: Box<dyn SigningKey>,
        agent: AgentUrl,
    ) -> Self {
        Self {
            provider,
            key: key.into(),
            agent,
            label: Key::new("bot").expect("a valid key"),
            components: None,
            if_present: vec![
                ComponentId::header(&HeaderName::CONTENT_TYPE),
                ComponentId::header(&HeaderName::CONTENT_ENCODING),
            ],
            cover_content: true,
            lifetime: Duration::from_secs(5 * 60),
            nonce: true,
            name_algorithm: false,
            config: Config::new(),
        }
    }

    /// The label of the signature among those of the request, which are all
    /// different.
    pub fn label(mut self, label: Key) -> Self {
        self.label = label;
        self
    }

    /// Covers `components` in the place of `@method`, `@authority`, `@path`
    /// and `@query`. A request that lacks one of them is an error, and so is
    /// a list with neither `@authority` nor `@target-uri`. With less, whoever
    /// sees a request can use its signature for others.
    pub fn components(mut self, components: impl IntoIterator<Item = ComponentId>) -> Self {
        self.components = Some(components.into_iter().collect());
        self
    }

    /// Also covers those of `fields` that a request has.
    pub fn if_present(mut self, fields: impl IntoIterator<Item = ComponentId>) -> Self {
        self.if_present.extend(fields);
        self
    }

    /// Whether signatures cover the content through `Content-Digest`, which
    /// is added for a body in memory (default yes).
    pub fn cover_content(mut self, cover: bool) -> Self {
        self.cover_content = cover;
        self
    }

    /// How long signatures are valid (default 5 minutes). The draft
    /// recommends at most a day; whoever sees a request can send it again in
    /// that time.
    pub fn expires_after(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// Whether signatures have a random nonce (default yes). One that a
    /// server asks for is used in any case.
    pub fn nonce(mut self, nonce: bool) -> Self {
        self.nonce = nonce;
        self
    }

    /// Whether signatures name their algorithm in `alg` (default no). The
    /// server knows it from the key, unless that is an RSA key without `alg`.
    pub fn name_algorithm(mut self, name: bool) -> Self {
        self.name_algorithm = name;
        self
    }

    /// The types of Structured Fields and the bounds of the sans-I/O layer.
    pub fn config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }

    /// The URL of the agent.
    pub fn agent(&self) -> &AgentUrl {
        &self.agent
    }

    /// Signs `request`, which must be as it is sent, over TLS: what comes
    /// later must not change a covered component.
    pub fn sign_request(
        &self,
        request: Request<Body>,
    ) -> Result<Request<Body>, MessageSignatureError> {
        let (mut head, body) = request.into_parts();
        self.sign_head(&mut head, &body)?;
        Ok(Request::new(head, body))
    }

    /// Signs `request` in the way that `Accept-Signature` among `headers`, of
    /// an earlier response of the same origin, asks for: with that label and
    /// nonce, and covering what it asks for besides what the signer covers
    /// by itself. Of several such requests, the first that the signer can
    /// fulfill counts, and without one the signature is that of
    /// [`sign_request`](Self::sign_request).
    pub fn answer_request(
        &self,
        headers: &HeaderMap,
        request: Request<Body>,
    ) -> Result<Request<Body>, MessageSignatureError> {
        let (mut head, body) = request.into_parts();
        let asked = Asked::from_headers(headers, self);
        if self.answer_head(&mut head, &body, &asked)?.is_none() {
            self.sign_head(&mut head, &body)?;
        }
        Ok(Request::new(head, body))
    }

    /// Adds the signature that the signer makes by itself to `head`.
    pub(crate) fn sign_head(
        &self,
        head: &mut RequestHead,
        body: &Body,
    ) -> Result<SignatureParams, MessageSignatureError> {
        let signature = self.signature(head, body)?;
        self.append(head, &signature)
    }

    /// Adds the first signature of those that `asked` has which can be made
    /// to `head`. Tells its parameters, if there is one.
    pub(crate) fn answer_head(
        &self,
        head: &mut RequestHead,
        body: &Body,
        asked: &Asked,
    ) -> Result<Option<SignatureParams>, MessageSignatureError> {
        if asked.0.is_empty() {
            return Ok(None);
        }
        let signature = self.signature(head, body)?;
        for (label, wanted) in &asked.0 {
            // What cannot be made is something that the request does not
            // have, or a label that is in use.
            let answer = signature
                .clone()
                .answer(label, wanted, &*self.key, self.provider);
            if let Some(answer) = answer
                && let Ok(params) = self.append(head, &answer)
            {
                return Ok(Some(params));
            }
        }
        Ok(None)
    }

    /// The signature for the request with `head` and `body`, to which it adds
    /// the digest of the content if that is to be covered.
    fn signature(
        &self,
        head: &mut RequestHead,
        body: &Body,
    ) -> Result<BotSignature, MessageSignatureError> {
        let created = clock::now().unix_secs();
        let lifetime = i64::try_from(self.lifetime.as_secs()).unwrap_or(i64::MAX);
        // The greatest Integer of a Structured Field (RFC 9651 §3.3.1).
        let expires = created.saturating_add(lifetime).min(999_999_999_999_999);
        let mut signature =
            BotSignature::new(self.label.clone(), self.agent.clone(), created, expires)
                .name_algorithm(self.name_algorithm)
                .config(self.config.clone());
        if let Some(components) = &self.components {
            signature = signature.components(components.iter().cloned());
        }
        for id in &self.if_present {
            if id.derived_component().is_none() && head.headers.contains(id.name()) {
                signature = signature.component(id.clone());
            }
        }
        if self.cover_content {
            let covers = match body.length() {
                Some(0) => head.headers.contains(CONTENT_DIGEST),
                _ => add_digest(self.provider, &mut head.headers, body)?,
            };
            if covers {
                signature = signature.component(ComponentId::header(&CONTENT_DIGEST));
            }
        }
        if self.nonce {
            signature = signature.nonce(random_nonce(self.provider)?);
        }
        Ok(signature)
    }

    fn append(
        &self,
        head: &mut RequestHead,
        signature: &BotSignature,
    ) -> Result<SignatureParams, MessageSignatureError> {
        let context = RequestContext::new(head);
        let fields = signature.sign(&context, &*self.key, self.provider)?;
        let input = SignatureInputField::parse_lines(
            [&fields.signature_input],
            self.config.max_labels(),
            self.config.max_components(),
        )?;
        let params = input.iter().next().map(|(_, params)| params.clone());
        fields.append_to(&mut head.headers);
        Ok(params.unwrap_or_else(|| SignatureParams::new([])))
    }
}

/// The signatures that a server asks for and a signer agrees to make.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Asked(Vec<(Key, SignatureRequest)>);

impl Asked {
    /// Those of the `Accept-Signature` in the `headers` of a response.
    pub(crate) fn from_headers(headers: &HeaderMap, signer: &BotSigner) -> Self {
        let asked = requested(headers, &signer.config).into_iter();
        Self(
            asked
                .filter(|(_, wanted)| wanted.nonce().is_none_or(|nonce| nonce.len() <= MAX_NONCE))
                .collect(),
        )
    }
}

/// What the client needs to know about them.
#[cfg(all(feature = "h1", feature = "tls"))]
impl Asked {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether a signature with `sent` is one of these, whatever its label
    /// is, so that another one would tell the server nothing more.
    pub(crate) fn has(&self, sent: &SignatureParams) -> bool {
        self.0.iter().any(|(_, wanted)| {
            wanted
                .nonce()
                .is_none_or(|nonce| sent.nonce() == Some(nonce))
                && wanted.components().iter().all(|id| {
                    id.name() == whitetext_security::web_bot_auth::SIGNATURE_AGENT.as_str()
                        || sent.components().contains(id)
                })
        })
    }

    /// The same without the nonces, each of which is good for once.
    pub(crate) fn lasting(&self) -> Self {
        let asked = self.0.iter().cloned();
        Self(
            asked
                .map(|(label, wanted)| (label, wanted.without_nonce()))
                .collect(),
        )
    }
}
