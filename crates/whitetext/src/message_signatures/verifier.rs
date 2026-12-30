//! Checking the signatures of requests and responses.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use whitetext_core::sf::Key;
use whitetext_core::{
    Authority, HeaderMap, HeaderValue, Method, Request, RequestHead, Response, ResponseHead, Scheme,
};
use whitetext_security::crypto::CryptoProvider;
use whitetext_security::digest_fields::{CONTENT_DIGEST, DigestHasher, IntegrityField};
use whitetext_security::signatures::{
    self, ACCEPT_SIGNATURE, AcceptSignatureField, Algorithm, ComponentId, Config, KeyLookup,
    Message, ResponseContext, SignatureRequest, Verified, VerifyPolicy,
};

use super::{
    MessageSignatureError, Target, default_label, has_no_content, random_nonce, request_components,
    response_components,
};
use crate::body::Body;
use crate::clock;
use crate::integrity::Integrity;

/// How old a signature may be unless the caller says otherwise.
const DEFAULT_MAX_AGE: Duration = Duration::from_secs(300);

/// Checks the signatures of requests and responses (RFC 9421 §3.2).
///
/// A message passes if one of its signatures is by a trusted key, covers
/// what the verifier requires, by default the components that a
/// [`MessageSigner`](super::MessageSigner) covers by default, and is at most
/// 5 minutes old. The [`Verified`] result says which one, and what it covers:
/// the application must not trust anything else in the message.
///
/// The verifier does not require the two fields that a signer covers only
/// if a message has them, `content-type` and `content-encoding`. One that
/// was signed cannot be changed or removed, but one can be added.
#[derive(Clone)]
pub struct MessageVerifier {
    provider: &'static CryptoProvider,
    keys: Arc<dyn KeyLookup + Send + Sync>,
    label: Option<Key>,
    required: Option<Vec<ComponentId>>,
    algorithms: Vec<Algorithm>,
    max_age: Duration,
    max_skew: Duration,
    tag: Option<String>,
    cover_content: bool,
    ask_nonce: bool,
    target: Target,
    config: Config,
}

impl fmt::Debug for MessageVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageVerifier")
            .field("label", &self.label)
            .field("required", &self.required)
            .field("algorithms", &self.algorithms)
            .field("max_age", &self.max_age)
            .field("tag", &self.tag)
            .finish_non_exhaustive()
    }
}

impl MessageVerifier {
    /// Trusts the keys that `keys` knows. `provider` computes the digests of
    /// content.
    pub fn new(
        provider: &'static CryptoProvider,
        keys: impl KeyLookup + Send + Sync + 'static,
    ) -> Self {
        Self {
            provider,
            keys: Arc::new(keys),
            label: None,
            required: None,
            algorithms: Algorithm::ALL.to_vec(),
            max_age: DEFAULT_MAX_AGE,
            max_skew: Duration::from_secs(VerifyPolicy::DEFAULT_MAX_SKEW),
            tag: None,
            cover_content: true,
            ask_nonce: false,
            target: Target::default(),
            config: Config::new(),
        }
    }

    /// Checks the signature with `label` only. By default, any signature
    /// that passes will do.
    pub fn label(mut self, label: Key) -> Self {
        self.label = Some(label);
        self
    }

    /// Requires signatures to cover `components`, in the place of the
    /// default ones of the [module documentation](super). Content must be
    /// covered in any case ([`cover_content`](Self::cover_content)).
    ///
    /// Signers that do not use this crate often cover `@authority`, `@path`
    /// and `@query` rather than `@target-uri`: require what they agreed to,
    /// and enough to tell requests apart.
    pub fn required(mut self, components: impl IntoIterator<Item = ComponentId>) -> Self {
        self.required = Some(components.into_iter().collect());
        self
    }

    /// Accepts signatures of `algorithms` only. By default, the key decides.
    pub fn algorithms(mut self, algorithms: &[Algorithm]) -> Self {
        self.algorithms = algorithms.to_vec();
        self
    }

    /// Accepts signatures that were created at most `age` ago (default 5
    /// minutes). A signature without the time of its creation is refused.
    pub fn max_age(mut self, age: Duration) -> Self {
        self.max_age = age;
        self
    }

    /// How far ahead the clock of the signer may be (default 60 s).
    pub fn max_skew(mut self, skew: Duration) -> Self {
        self.max_skew = skew;
        self
    }

    /// Accepts signatures with this `tag` only, those for the application.
    pub fn tag(mut self, tag: impl Into<String>) -> Self {
        self.tag = Some(tag.into());
        self
    }

    /// Whether the signature must cover the content of a message that has
    /// some (default yes). Without it, the content is not checked at all.
    pub fn cover_content(mut self, cover: bool) -> Self {
        self.cover_content = cover;
        self
    }

    /// Whether responses must be signed with a nonce of their request
    /// (default no), so that no recorded one passes. The `Accept-Signature`
    /// for them then asks for a random nonce, and
    /// [`verify_response`](Self::verify_response) accepts only the signature
    /// with the label asked for, and with that nonce (RFC 9421 §7.2.2).
    /// Servers need not heed the field, so make sure that yours do.
    ///
    /// This does not tie the response to the content of the request, or to
    /// who sent it. Where that matters, [`required`](Self::required) also
    /// takes `"signature";req` if requests are signed, or
    /// `"content-digest";req` if all have content, next to the default
    /// components, which it replaces.
    pub fn ask_nonce(mut self, ask: bool) -> Self {
        self.ask_nonce = ask;
        self
    }

    /// The scheme of the requests as the client sees it, on a server that a
    /// gateway forwards them to.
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

    /// Checks the signature of a received `request`. The body of the
    /// returned one ends with an error if the content is not what was
    /// signed.
    pub fn verify_request(
        &self,
        request: Request<Body>,
    ) -> Result<(Request<Body>, Verified), MessageSignatureError> {
        let verified = self.check_request(&request)?;
        Ok((self.guard_request(request), verified))
    }

    /// Checks the signature of `response`, the answer to `request` as it
    /// was sent, whose content is then checked as that of a request.
    pub fn verify_response(
        &self,
        request: &RequestHead,
        response: Response<Body>,
    ) -> Result<(Response<Body>, Verified), MessageSignatureError> {
        if !self.ask_nonce {
            return self.check_response(request, response);
        }
        // Other signatures that the response may have are of no interest.
        let asked = self.clone().label(self.asked_label());
        let (response, verified) = asked.check_response(request, response)?;
        let nonce = verified.params().nonce();
        if nonce.is_none() || nonce != self.asked_nonce(request).as_deref() {
            return Err(MessageSignatureError::OtherNonce);
        }
        Ok((response, verified))
    }

    /// The nonce that the `Accept-Signature` of `request` asks for under
    /// the label of [`accept_signature`](Self::accept_signature).
    fn asked_nonce(&self, request: &RequestHead) -> Option<String> {
        let lines = request.headers.get_all(ACCEPT_SIGNATURE);
        let config = &self.config;
        AcceptSignatureField::parse_lines(lines, config.max_labels(), config.max_components())
            .ok()?
            .iter()
            .find(|(label, _)| **label == self.asked_label())
            .and_then(|(_, wanted)| wanted.nonce().map(str::to_owned))
    }

    fn asked_label(&self) -> Key {
        self.label.clone().unwrap_or_else(default_label)
    }

    fn check_response(
        &self,
        request: &RequestHead,
        response: Response<Body>,
    ) -> Result<(Response<Body>, Verified), MessageSignatureError> {
        let head: &ResponseHead = &response.head;
        let context = ResponseContext::new(head).with_request(self.target.context(request));
        if has_no_content(request, head) {
            // Its digest may be that of the content which it does not have.
            let unread = Self {
                cover_content: false,
                ..self.clone()
            };
            let verified = unread.check(context.into(), response_components, false)?;
            return Ok((response, verified));
        }
        let has_content = response.body.length() != Some(0);
        let verified = self.check(context.into(), response_components, has_content)?;
        let response = if self.cover_content && has_content {
            self.integrity().verify_response(&request.method, response)
        } else {
            response
        };
        Ok((response, verified))
    }

    /// The `Accept-Signature` with which a `method` request asks for a
    /// response that the verifier accepts (RFC 9421 §5).
    pub fn accept_signature_for_response(
        &self,
        method: &Method,
    ) -> Result<HeaderValue, MessageSignatureError> {
        let nonce = match self.ask_nonce {
            true => Some(random_nonce(self.provider)?),
            false => None,
        };
        self.accept_signature(response_components, *method != Method::HEAD, nonce)
    }

    /// The `Accept-Signature` with which a response asks for requests that
    /// the verifier accepts, with content or without.
    pub fn accept_signature_for_request(
        &self,
        has_content: bool,
    ) -> Result<HeaderValue, MessageSignatureError> {
        self.accept_signature(request_components, has_content, None)
    }

    fn accept_signature(
        &self,
        defaults: fn() -> Vec<ComponentId>,
        has_content: bool,
        nonce: Option<String>,
    ) -> Result<HeaderValue, MessageSignatureError> {
        let components = self.must_cover(defaults, has_content);
        let mut wanted = SignatureRequest::new(components).with_created();
        if let Some(tag) = &self.tag {
            wanted = wanted.with_tag(tag);
        }
        if let Some(nonce) = nonce {
            wanted = wanted.with_nonce(&nonce);
        }
        let mut field = AcceptSignatureField::new();
        field.insert(self.asked_label(), wanted);
        Ok(field.to_header_value()?)
    }

    /// Checks the signature of `request`, but not yet its content.
    pub(crate) fn check_request(
        &self,
        request: &Request<Body>,
    ) -> Result<Verified, MessageSignatureError> {
        let context = self.target.context(&request.head);
        let has_content = request.body.length() != Some(0);
        self.check(context.into(), request_components, has_content)
    }

    /// `request`, whose content is checked as it is read.
    pub(crate) fn guard_request(&self, request: Request<Body>) -> Request<Body> {
        if self.cover_content && request.body.length() != Some(0) {
            return self.integrity().verify_request(request);
        }
        request
    }

    #[cfg(feature = "h1")]
    pub(crate) fn provider(&self) -> &'static CryptoProvider {
        self.provider
    }

    /// How long after its creation a signature passes.
    #[cfg(feature = "h1")]
    pub(crate) fn longest_age(&self) -> Duration {
        self.max_age
    }

    /// What a signature must cover, with the content if there is some.
    fn must_cover(
        &self,
        defaults: fn() -> Vec<ComponentId>,
        has_content: bool,
    ) -> Vec<ComponentId> {
        let mut components = self.required.clone().unwrap_or_else(defaults);
        let digest = ComponentId::header(&CONTENT_DIGEST);
        if self.cover_content && has_content && !components.contains(&digest) {
            components.push(digest);
        }
        components
    }

    /// Checks the signature of `message`, which must cover its content if it
    /// `has_content`.
    fn check(
        &self,
        message: Message<'_>,
        defaults: fn() -> Vec<ComponentId>,
        has_content: bool,
    ) -> Result<Verified, MessageSignatureError> {
        let mut policy = VerifyPolicy::new(clock::now().unix_secs())
            .with_config(self.config.clone())
            .with_algorithms(&self.algorithms)
            .with_max_age(self.max_age.as_secs())
            .with_max_skew(self.max_skew.as_secs());
        if let Some(tag) = &self.tag {
            policy = policy.with_tag(tag);
        }
        for id in self.must_cover(defaults, has_content) {
            policy = policy.with_required(id);
        }
        let label = self.label.as_ref().map(Key::as_str);
        let verified = signatures::verify(&message, label, &*self.keys, &policy)?;
        if self.cover_content {
            self.check_digest(&verified, message.headers(), has_content)?;
        }
        Ok(verified)
    }

    /// Whether the `Content-Digest` that the signature covers is one that
    /// can be checked. It must be in the header section, since the trailers
    /// are not signed. A message without content is checked at once: a
    /// service might never read to the end of nothing, and not notice that
    /// the content was cut off.
    fn check_digest(
        &self,
        verified: &Verified,
        headers: &HeaderMap,
        has_content: bool,
    ) -> Result<(), MessageSignatureError> {
        let components = verified.params().components();
        if !components.contains(&ComponentId::header(&CONTENT_DIGEST)) {
            return Ok(());
        }
        let field = IntegrityField::Content
            .from_headers(headers)
            .and_then(Result::ok)
            .ok_or(MessageSignatureError::ContentNotCovered)?;
        let hasher = DigestHasher::for_field(self.provider, &field)
            .map_err(|_| MessageSignatureError::ContentNotCovered)?;
        if !has_content && field.verify(&hasher.finish()).is_err() {
            return Err(MessageSignatureError::ContentNotCovered);
        }
        Ok(())
    }

    fn integrity(&self) -> Integrity {
        Integrity::new(self.provider).require(IntegrityField::Content)
    }
}
