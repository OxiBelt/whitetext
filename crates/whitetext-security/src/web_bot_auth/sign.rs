//! Signing requests, and asking for signatures (§5.2, §5.3).

use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::header::HeaderValue;
use whitetext_core::sf::{Dictionary, Key};
use whitetext_core::{HeaderMap, RequestHead};

use super::{AgentUrl, Error, SIGNATURE_AGENT, SignatureAgentField, TAG, agent_component, endorse};
use crate::crypto::{CryptoProvider, SigningKey};
use crate::jwk::Jwk;
use crate::signatures::{
    self, ACCEPT_SIGNATURE, AcceptSignatureField, Algorithm, ComponentId, Config, Derived, Message,
    RequestContext, SIGNATURE, SIGNATURE_INPUT, SignKey, SignatureParams, SignatureRequest,
};

/// The three fields of a signature (§5.2.5), each with this signature alone:
/// they are appended to those that the request has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotFields {
    /// `Signature-Agent`.
    pub signature_agent: HeaderValue,
    /// `Signature-Input`.
    pub signature_input: HeaderValue,
    /// `Signature`.
    pub signature: HeaderValue,
}

impl BotFields {
    /// Adds the fields to the headers of the request that was signed.
    pub fn append_to(self, headers: &mut HeaderMap) {
        headers.append(SIGNATURE_AGENT, self.signature_agent);
        headers.append(SIGNATURE_INPUT, self.signature_input);
        headers.append(SIGNATURE, self.signature);
    }
}

/// A signature of an agent that is still to be made (§5.2).
///
/// It covers `@method`, `@authority`, `@path` and `@query`, so that it is good
/// for one request only, and the agent's member of `Signature-Agent`. The
/// scheme is always `https` and not covered, since a server behind a proxy
/// may see another.
#[derive(Clone, Debug)]
pub struct BotSignature {
    label: Key,
    agent: AgentUrl,
    created: i64,
    expires: i64,
    components: Vec<ComponentId>,
    endorsed: Vec<Key>,
    nonce: Option<String>,
    name_algorithm: bool,
    config: Config,
}

impl BotSignature {
    /// A signature with `label` by `agent`, created and to expire at these
    /// times in seconds since the Unix epoch. The draft recommends at most 24
    /// hours between them; whoever sees the request can send it again in that
    /// time, so minutes are better.
    pub fn new(label: Key, agent: AgentUrl, created: i64, expires: i64) -> Self {
        Self {
            label,
            agent,
            created,
            expires,
            components: [
                Derived::Method,
                Derived::Authority,
                Derived::Path,
                Derived::Query,
            ]
            .map(ComponentId::derived)
            .into(),
            endorsed: Vec::new(),
            nonce: None,
            name_algorithm: false,
            config: Config::new(),
        }
    }

    /// Covers `components` in the place of the default ones. One of them must
    /// be `@authority` or `@target-uri`. The agent is covered in any case.
    pub fn components(mut self, components: impl IntoIterator<Item = ComponentId>) -> Self {
        self.components = components.into_iter().collect();
        self
    }

    /// Covers `component` too, such as `content-digest`.
    pub fn component(mut self, component: ComponentId) -> Self {
        self.cover(component);
        self
    }

    /// Covers the signature `label` that the request already has, with
    /// everything that it covers (§5.2.2). This says that the request came
    /// with that signature, for example to a remote browser which sends it on.
    /// It does not make the other signature valid.
    pub fn endorse(mut self, label: Key) -> Self {
        self.endorsed.push(label);
        self
    }

    /// Gives the signature a `nonce`, which must be used once only.
    pub fn nonce(mut self, nonce: impl Into<String>) -> Self {
        self.nonce = Some(nonce.into());
        self
    }

    /// Whether the signature names its algorithm in `alg` (default no).
    pub fn name_algorithm(mut self, name: bool) -> Self {
        self.name_algorithm = name;
        self
    }

    /// The bounds of the signature.
    pub fn config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }

    /// Makes this the signature that `wanted`, a request with `label` from
    /// [`requested`], asks for: with that label and nonce, and with the
    /// components asked for besides its own. `None` if it asks for another
    /// key than `key` or another algorithm.
    pub fn answer(
        mut self,
        label: &Key,
        wanted: &SignatureRequest,
        key: &dyn SigningKey,
        provider: &CryptoProvider,
    ) -> Option<Self> {
        let algorithm = SignKey::Asymmetric(key).algorithm().ok()?;
        if wanted.alg().is_some_and(|alg| alg != algorithm.name()) {
            return None;
        }
        if let Some(keyid) = wanted.keyid()
            && keyid != thumbprint(key, provider).ok()?
        {
            return None;
        }
        self.label = label.clone();
        for component in wanted.components() {
            self.cover(component.clone());
        }
        if let Some(nonce) = wanted.nonce() {
            self.nonce = Some(nonce.into());
        }
        Some(self)
    }

    fn cover(&mut self, component: ComponentId) {
        if !self.components.contains(&component) {
            self.components.push(component);
        }
    }

    /// Signs `request` with `key`, whose public part the agent's URL
    /// provides.
    ///
    /// `request` is as it is sent, without the fields of this signature.
    pub fn sign(
        &self,
        request: &RequestContext<'_>,
        key: &dyn SigningKey,
        provider: &CryptoProvider,
    ) -> Result<BotFields, Error> {
        if self.expires < self.created {
            return Err(Error::Lifetime);
        }
        let headers = &request.head().headers;
        self.refuse_label(headers)?;
        let mut agent = SignatureAgentField::new();
        agent.insert(self.label.clone(), &self.agent);
        let signature_agent = agent.to_header_value()?;

        let mut this = self.clone();
        for label in &self.endorsed {
            for component in endorse::components_of(headers, label, &self.config)? {
                this.cover(component);
            }
        }
        this.cover(agent_component(self.label.as_str()));
        if !has_target(&this.components) {
            return Err(Error::MissingTarget);
        }
        endorse::check(headers, &this.components, &self.config)?;

        let key = SignKey::Asymmetric(key);
        let params = this.params(key.algorithm()?, self.keyid(key, provider)?);
        let mut head: RequestHead = request.head().clone();
        head.headers
            .append(SIGNATURE_AGENT, signature_agent.clone());
        let message = Message::Request(request.with_head(&head));
        let signature = signatures::sign(&message, self.label.clone(), params, key, &self.config)?;
        Ok(BotFields {
            signature_agent,
            signature_input: signature.signature_input()?,
            signature: signature.signature()?,
        })
    }

    fn keyid(&self, key: SignKey<'_>, provider: &CryptoProvider) -> Result<String, Error> {
        match key {
            SignKey::Asymmetric(key) => thumbprint(key, provider),
            // The draft forbids shared secrets (§6.4), and `sign` takes none.
            SignKey::Hmac(_) => Err(Error::UnusableKey),
        }
    }

    fn params(self, algorithm: Algorithm, keyid: String) -> SignatureParams {
        let mut params = SignatureParams::new(self.components)
            .with_created(self.created)
            .with_expires(self.expires)
            .with_keyid(&keyid);
        if self.name_algorithm {
            params = params.with_alg(algorithm);
        }
        if let Some(nonce) = &self.nonce {
            params = params.with_nonce(nonce);
        }
        params.with_tag(TAG)
    }

    /// Fails if a field of `headers` has the label, or does not parse, so
    /// that nothing can be added to it.
    fn refuse_label(&self, headers: &HeaderMap) -> Result<(), Error> {
        for name in [SIGNATURE_AGENT, SIGNATURE_INPUT, SIGNATURE] {
            let members = match Dictionary::parse_lines(headers.get_all(name.as_str())) {
                Ok(members) => members,
                Err(_) if name == SIGNATURE_AGENT => {
                    return Err(Error::LabelInUse(self.label.clone()));
                }
                Err(error) => return Err(signatures::Error::from(error).into()),
            };
            if members.contains_key(self.label.as_str()) {
                return Err(Error::LabelInUse(self.label.clone()));
            }
        }
        Ok(())
    }
}

/// The thumbprint of the public part of `key`.
fn thumbprint(key: &dyn SigningKey, provider: &CryptoProvider) -> Result<String, Error> {
    Ok(Jwk::from_key(&*key.verifying_key())?.thumbprint(provider)?)
}

/// Whether one of `components` binds the signature to a host (§5.2).
pub(super) fn has_target(components: &[ComponentId]) -> bool {
    [Derived::Authority, Derived::TargetUri]
        .iter()
        .any(|target| components.contains(&ComponentId::derived(*target)))
}

/// The signatures of agents that the `Accept-Signature` of a response asks
/// for (§5.3), with their labels. None if the field does not parse, and
/// without those that contradict the draft.
pub fn requested(headers: &HeaderMap, config: &Config) -> Vec<(Key, SignatureRequest)> {
    let lines = headers.get_all(ACCEPT_SIGNATURE);
    let field =
        AcceptSignatureField::parse_lines(lines, config.max_labels(), config.max_components());
    let Ok(field) = field else {
        return Vec::new();
    };
    field
        .iter()
        .filter(|(_, wanted)| wanted.tag() == Some(TAG))
        .map(|(label, wanted)| (label.clone(), wanted.clone()))
        .collect()
}

/// The `Accept-Signature` with which a server asks for the signature of an
/// agent (§5.3) that covers `components` and has `nonce`. `@authority` is
/// asked for if `components` have neither that nor `@target-uri`.
pub fn accept_signature(
    label: Key,
    components: impl IntoIterator<Item = ComponentId>,
    nonce: Option<&str>,
) -> Result<HeaderValue, Error> {
    let mut components: Vec<ComponentId> = components.into_iter().collect();
    if !has_target(&components) {
        components.push(ComponentId::derived(Derived::Authority));
    }
    let mut wanted = SignatureRequest::new(components)
        .with_component(agent_component(label.as_str()))
        .with_created()
        .with_expires();
    if let Some(nonce) = nonce {
        wanted = wanted.with_nonce(nonce);
    }
    let mut field = AcceptSignatureField::new();
    field.insert(label, wanted.with_tag(TAG));
    Ok(field.to_header_value()?)
}
