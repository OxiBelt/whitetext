//! Signing requests and responses.

use std::time::Duration;

use whitetext_core::sf::Key;
use whitetext_core::{
    Authority, HeaderMap, HeaderName, Request, RequestHead, Response, ResponseHead, Scheme,
};
use whitetext_security::crypto::CryptoProvider;
use whitetext_security::digest_fields::{Algorithm, CONTENT_DIGEST, Digests};
use whitetext_security::signatures::{
    self, AcceptSignatureField, ComponentId, Config, Message, ResponseContext, SignatureParams,
    SignatureRequest,
};

use super::{
    MessageSignatureError, SignatureKey, Target, default_label, has_label, has_no_content,
    random_nonce, request_components, response_components,
};
use crate::body::Body;
use crate::clock;

/// Signs requests and responses with one key (RFC 9421 §3.1).
///
/// See the [module documentation](super) for what a signature covers. It
/// has the time of its creation, and the `keyid`, `expires`, `nonce` and
/// `tag` that the settings say.
///
/// ```
/// # #[cfg(feature = "rustcrypto")] {
/// use std::time::Duration;
/// use whitetext::message_signatures::MessageSigner;
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::security::crypto::{HashAlgorithm, HmacKey};
/// use whitetext::security::signatures::ComponentId;
///
/// let key = HmacKey::new(provider().hash(HashAlgorithm::Sha256)?, &[7; 32]);
/// let signer = MessageSigner::new(provider(), key)
///     .keyid("shared-1")
///     .tag("orders")
///     .if_present([ComponentId::field("authorization")])
///     .expires_after(Duration::from_secs(60))
///     .nonce(true);
/// # }
/// # Ok::<(), whitetext::security::crypto::CryptoError>(())
/// ```
#[derive(Clone, Debug)]
pub struct MessageSigner {
    provider: &'static CryptoProvider,
    key: SignatureKey,
    label: Key,
    keyid: Option<String>,
    tag: Option<String>,
    components: Option<Vec<ComponentId>>,
    if_present: Vec<ComponentId>,
    cover_content: bool,
    lifetime: Option<Duration>,
    nonce: bool,
    name_algorithm: bool,
    target: Target,
    config: Config,
}

impl MessageSigner {
    /// Signs with `key`, under the label `sig1`. `provider` computes
    /// `Content-Digest` and nonces.
    pub fn new(provider: &'static CryptoProvider, key: impl Into<SignatureKey>) -> Self {
        Self {
            provider,
            key: key.into(),
            label: default_label(),
            keyid: None,
            tag: None,
            components: None,
            if_present: vec![
                ComponentId::header(&HeaderName::CONTENT_TYPE),
                ComponentId::header(&HeaderName::CONTENT_ENCODING),
            ],
            cover_content: true,
            lifetime: None,
            nonce: false,
            name_algorithm: false,
            target: Target::default(),
            config: Config::new(),
        }
    }

    /// The label of the signature among those of the message, which are
    /// all different. It means nothing else (RFC 9421 §7.2.5).
    pub fn label(mut self, label: Key) -> Self {
        self.label = label;
        self
    }

    /// Names the key in the signature's `keyid`, by which the verifier
    /// finds its own.
    pub fn keyid(mut self, keyid: impl Into<String>) -> Self {
        self.keyid = Some(keyid.into());
        self
    }

    /// Names the application in the signature's `tag`, so that a signature
    /// made for one is not taken for that of another (RFC 9421 §7.2.7).
    pub fn tag(mut self, tag: impl Into<String>) -> Self {
        self.tag = Some(tag.into());
        self
    }

    /// Covers `components` in the place of the default ones of the [module
    /// documentation](super). A message that lacks one of them is an error.
    /// `content-digest` is up to [`cover_content`](Self::cover_content),
    /// and the fields of [`if_present`](Self::if_present) stay covered.
    pub fn components(mut self, components: impl IntoIterator<Item = ComponentId>) -> Self {
        self.components = Some(
            components
                .into_iter()
                .filter(|id| *id != ComponentId::header(&CONTENT_DIGEST))
                .collect(),
        );
        self
    }

    /// Also covers those of `fields` that a message has.
    pub fn if_present(mut self, fields: impl IntoIterator<Item = ComponentId>) -> Self {
        self.if_present.extend(fields);
        self
    }

    /// Whether signatures cover the content (default yes). Without it, the
    /// content can be changed on the way, and `Content-Digest` is neither
    /// added nor covered.
    pub fn cover_content(mut self, cover: bool) -> Self {
        self.cover_content = cover;
        self
    }

    /// Ends the validity of signatures `lifetime` after their creation. By
    /// default, only the verifier decides how old they may get.
    pub fn expires_after(mut self, lifetime: Duration) -> Self {
        self.lifetime = Some(lifetime);
        self
    }

    /// Whether signatures have a random nonce (default no), by which a
    /// verifier accepts each one only once (`server::RequireSignature`).
    pub fn nonce(mut self, nonce: bool) -> Self {
        self.nonce = nonce;
        self
    }

    /// Whether signatures name their algorithm in `alg` (default no). The
    /// verifier knows it from its key (RFC 9421 §7.3.6).
    pub fn name_algorithm(mut self, name: bool) -> Self {
        self.name_algorithm = name;
        self
    }

    /// The scheme of the requests as the client sees it, for signing
    /// responses to requests that a gateway forwarded.
    pub fn scheme(mut self, scheme: Scheme) -> Self {
        self.target.scheme = Some(scheme);
        self
    }

    /// The authority of the requests as the client sees it.
    pub fn authority(mut self, authority: Authority) -> Self {
        self.target.authority = Some(authority);
        self
    }

    /// The types of Structured Fields and the bounds of the sans-I/O layer.
    pub fn config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }

    /// Signs `request`, which must be as it is sent: what comes later must
    /// not change a covered component.
    pub fn sign_request(
        &self,
        request: Request<Body>,
    ) -> Result<Request<Body>, MessageSignatureError> {
        let (mut head, body) = request.into_parts();
        self.sign_request_head(&mut head, &body)?;
        Ok(Request::new(head, body))
    }

    /// Signs `response`, the answer to `request` as it was received.
    ///
    /// The signature is one that the `Accept-Signature` of `request` asks
    /// for, with that label, if the key, algorithm and tag are right. Unlike
    /// RFC 9421 §5.2 has it, it covers not only what the request asks for,
    /// and not that if the response lacks it, but in any case all that the
    /// signer covers by itself: a verifier cannot ask for a field that the
    /// response may have, and nobody can ask for less.
    pub fn sign_response(
        &self,
        request: &RequestHead,
        response: Response<Body>,
    ) -> Result<Response<Body>, MessageSignatureError> {
        let (mut head, body) = response.into_parts();
        self.sign_response_head(request, &mut head, &body)?;
        Ok(Response::new(head, body))
    }

    /// Adds a signature to the `head` of a request with `body`.
    pub(crate) fn sign_request_head(
        &self,
        head: &mut RequestHead,
        body: &Body,
    ) -> Result<(), MessageSignatureError> {
        self.refuse_label(&head.headers, &self.label)?;
        let has_content = body.length() != Some(0);
        let digest = self.cover(&mut head.headers, body, has_content)?;
        let required = self.must_cover(request_components, digest);
        let components = self.covered(required, &head.headers);
        let params = self.params(components)?;
        let message = Message::Request(self.target.context(head));
        let signature = self.sign(&message, self.label.clone(), params)?;
        append(&mut head.headers, signature);
        Ok(())
    }

    /// Adds a signature to the `head` of the response to `request` with
    /// `body`: one that the request's `Accept-Signature` asks for, if the
    /// signer agrees to it, or else one of its own.
    ///
    /// It covers what the signer covers in any case, so that nobody gets it
    /// to sign less, and what the request asks for on top of that if the
    /// response has it. RFC 9421 §5.2 has the same components as the request
    /// instead. But a verifier cannot ask for those that a response may
    /// have, and a second signature with these could be cut off on the way.
    pub(crate) fn sign_response_head(
        &self,
        request: &RequestHead,
        head: &mut ResponseHead,
        body: &Body,
    ) -> Result<(), MessageSignatureError> {
        let has_content = !has_no_content(request, head) && body.length() != Some(0);
        let digest = self.cover(&mut head.headers, body, has_content)?;
        let own = self.covered(self.must_cover(response_components, digest), &head.headers);
        let context = ResponseContext::new(head).with_request(self.target.context(request));
        let message = Message::Response(context);
        for (label, wanted) in self.wanted(request) {
            if has_label(&head.headers, &label) {
                continue;
            }
            let cover = |wanted: SignatureRequest| {
                own.iter()
                    .cloned()
                    .fold(wanted, SignatureRequest::with_component)
            };
            // The second one is for a request for something that the
            // response does not have, such as the digest of no content.
            let less = cover(wanted.clone().without_components());
            let signature = self
                .fulfill(&message, &label, &cover(wanted))
                .or_else(|_| self.fulfill(&message, &label, &less));
            if let Ok(signature) = signature {
                append(&mut head.headers, signature);
                return Ok(());
            }
        }
        self.refuse_label(&head.headers, &self.label)?;
        let params = self.params(own)?;
        let signature = self.sign(&message, self.label.clone(), params)?;
        append(&mut head.headers, signature);
        Ok(())
    }

    fn refuse_label(&self, headers: &HeaderMap, label: &Key) -> Result<(), MessageSignatureError> {
        if has_label(headers, label) {
            return Err(MessageSignatureError::LabelInUse(label.clone()));
        }
        Ok(())
    }

    /// Makes sure that `headers` has the digest of the content if that is
    /// to be covered. Tells whether the digest is.
    fn cover(
        &self,
        headers: &mut HeaderMap,
        body: &Body,
        has_content: bool,
    ) -> Result<bool, MessageSignatureError> {
        if !self.cover_content {
            return Ok(false);
        }
        if !has_content {
            return Ok(headers.contains(CONTENT_DIGEST));
        }
        if !add_digest(self.provider, headers, body)? {
            return Err(MessageSignatureError::StreamedContent);
        }
        Ok(true)
    }

    /// The components that every signature covers, with the digest of the
    /// content if there is one to cover.
    fn must_cover(&self, defaults: fn() -> Vec<ComponentId>, digest: bool) -> Vec<ComponentId> {
        let mut components = self.components.clone().unwrap_or_else(defaults);
        if digest {
            components.push(ComponentId::header(&CONTENT_DIGEST));
        }
        components
    }

    /// `components` and those that are covered if they are in `headers`.
    fn covered(&self, mut components: Vec<ComponentId>, headers: &HeaderMap) -> Vec<ComponentId> {
        for id in &self.if_present {
            if id.derived_component().is_none()
                && headers.contains(id.name())
                && !components.contains(id)
            {
                components.push(id.clone());
            }
        }
        components
    }

    fn params(
        &self,
        components: Vec<ComponentId>,
    ) -> Result<SignatureParams, MessageSignatureError> {
        let (created, expires) = self.times();
        let mut params = SignatureParams::new(components).with_created(created);
        if let Some(expires) = expires {
            params = params.with_expires(expires);
        }
        if self.nonce {
            params = params.with_nonce(&random_nonce(self.provider)?);
        }
        if self.name_algorithm {
            params = params.with_alg(self.key.as_sign_key().algorithm()?);
        }
        if let Some(keyid) = &self.keyid {
            params = params.with_keyid(keyid);
        }
        if let Some(tag) = &self.tag {
            params = params.with_tag(tag);
        }
        Ok(params)
    }

    fn times(&self) -> (i64, Option<i64>) {
        let created = clock::now().unix_secs();
        let expires = self.lifetime.map(|lifetime| {
            let seconds = i64::try_from(lifetime.as_secs()).unwrap_or(i64::MAX);
            // The greatest Integer of a Structured Field (RFC 9651 §3.3.1).
            created.saturating_add(seconds).min(999_999_999_999_999)
        });
        (created, expires)
    }

    /// The signatures that `request` asks for and the signer agrees to:
    /// with its key, algorithm and tag.
    fn wanted(&self, request: &RequestHead) -> Vec<(Key, SignatureRequest)> {
        let lines = request.headers.get_all(signatures::ACCEPT_SIGNATURE);
        let field = AcceptSignatureField::parse_lines(
            lines,
            self.config.max_labels(),
            self.config.max_components(),
        );
        let Ok(field) = field else {
            return Vec::new();
        };
        let algorithm = self.key.as_sign_key().algorithm().ok();
        field
            .iter()
            .filter(|(_, wanted)| {
                wanted
                    .keyid()
                    .is_none_or(|id| self.keyid.as_deref() == Some(id))
                    && wanted
                        .alg()
                        .is_none_or(|alg| algorithm.is_some_and(|own| own.name() == alg))
                    && wanted
                        .tag()
                        .is_none_or(|tag| self.tag.as_deref() == Some(tag))
                    && (!wanted.wants_expires() || self.lifetime.is_some())
            })
            .map(|(label, wanted)| (label.clone(), wanted.clone()))
            .collect()
    }

    /// The signature of `message` that `wanted` asks for, with the
    /// parameters that the signer adds to its own.
    fn fulfill(
        &self,
        message: &Message<'_>,
        label: &Key,
        wanted: &SignatureRequest,
    ) -> Result<Signature, MessageSignatureError> {
        let (created, expires) = self.times();
        let mut params = wanted.fulfill(Some(created), expires)?;
        if self.nonce && params.nonce().is_none() {
            params = params.with_nonce(&random_nonce(self.provider)?);
        }
        if let Some(keyid) = self.keyid.as_deref().filter(|_| params.keyid().is_none()) {
            params = params.with_keyid(keyid);
        }
        if let Some(tag) = self.tag.as_deref().filter(|_| params.tag().is_none()) {
            params = params.with_tag(tag);
        }
        self.sign(message, label.clone(), params)
    }

    fn sign(
        &self,
        message: &Message<'_>,
        label: Key,
        params: SignatureParams,
    ) -> Result<Signature, MessageSignatureError> {
        let key = self.key.as_sign_key();
        let signature = signatures::sign(message, label, params, key, &self.config)?;
        Ok(Signature {
            input: signature.signature_input()?,
            signature: signature.signature()?,
        })
    }
}

/// Makes sure that `headers` has the digest of the content of `body`. Tells
/// whether it does, which it cannot for streamed content.
pub(crate) fn add_digest(
    provider: &CryptoProvider,
    headers: &mut HeaderMap,
    body: &Body,
) -> Result<bool, MessageSignatureError> {
    if headers.contains(CONTENT_DIGEST) {
        return Ok(true);
    }
    let Some(data) = body.full_data() else {
        return Ok(false);
    };
    let value = Digests::compute(provider, &[Algorithm::Sha256], data)
        .and_then(|digests| digests.to_header_value())
        .map_err(MessageSignatureError::Digest)?;
    headers.insert(CONTENT_DIGEST, value);
    Ok(true)
}

/// The two field values of a signature.
struct Signature {
    input: whitetext_core::HeaderValue,
    signature: whitetext_core::HeaderValue,
}

/// Adds a signature after those that `headers` has.
fn append(headers: &mut HeaderMap, signature: Signature) {
    headers.append(signatures::SIGNATURE_INPUT, signature.input);
    headers.append(signatures::SIGNATURE, signature.signature);
}
