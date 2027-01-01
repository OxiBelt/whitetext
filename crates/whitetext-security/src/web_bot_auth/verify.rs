//! Reading and verifying the signatures of agents (§5.4).

use alloc::boxed::Box;
use alloc::vec::Vec;

use whitetext_core::sf::{Dictionary, Key, ListEntry};
use whitetext_core::{Authority, Scheme};

use super::sign::has_target;
use super::{
    AgentUrl, Error, SIGNATURE_AGENT, SignatureAgentField, TAG, THUMBPRINT_LEN, endorse,
    is_test_key,
};
use crate::crypto::{CryptoProvider, VerifyingKey};
use crate::jwk::Jwk;
use crate::signatures::{
    self, Algorithm, ComponentId, Config, KeyLookup, Message, RequestContext, SIGNATURE,
    SIGNATURE_INPUT, SignatureParams, Verified, VerifyKey, VerifyPolicy,
};

/// What a server asks of the signatures of agents, besides the requirements
/// of the draft.
#[derive(Clone, Debug)]
pub struct BotPolicy {
    now: i64,
    max_age: u64,
    max_skew: u64,
    algorithms: Vec<Algorithm>,
    required: Vec<ComponentId>,
    authorities: Option<Vec<Authority>>,
    legacy: bool,
    cleartext: bool,
    test_keys: bool,
    config: Config,
}

impl BotPolicy {
    /// How old a signature may be by default, in seconds: 24 hours, the
    /// longest lifetime that the draft recommends.
    pub const DEFAULT_MAX_AGE: u64 = 24 * 60 * 60;

    /// The policy at the time `now`, in seconds since the Unix epoch:
    /// signatures of at most 24 hours, over TLS, with any asymmetric
    /// algorithm, created up to 60 seconds in the future.
    pub fn new(now: i64) -> Self {
        Self {
            now,
            max_age: Self::DEFAULT_MAX_AGE,
            max_skew: VerifyPolicy::DEFAULT_MAX_SKEW,
            algorithms: asymmetric(),
            required: Vec::new(),
            authorities: None,
            legacy: false,
            cleartext: false,
            test_keys: false,
            config: Config::new(),
        }
    }

    /// The same policy at another time.
    pub fn with_now(mut self, now: i64) -> Self {
        self.now = now;
        self
    }

    /// Refuses signatures created more than `seconds` ago, also if they have
    /// not expired.
    pub fn with_max_age(mut self, seconds: u64) -> Self {
        self.max_age = seconds;
        self
    }

    /// How far ahead the clock of the agent may be, in seconds.
    pub fn with_max_skew(mut self, seconds: u64) -> Self {
        self.max_skew = seconds;
        self
    }

    /// Accepts signatures of `algorithms` only. Shared secrets are never
    /// accepted (§6.4).
    pub fn with_algorithms(mut self, algorithms: &[Algorithm]) -> Self {
        self.algorithms = algorithms
            .iter()
            .copied()
            .filter(|algorithm| *algorithm != Algorithm::HmacSha256)
            .collect();
        self
    }

    /// Requires signatures to cover `component`. The draft leaves it to the
    /// agents to cover more than the host.
    pub fn with_required(mut self, component: ComponentId) -> Self {
        self.required.push(component);
        self
    }

    /// Accepts signatures of requests for `authorities` only, the hosts of
    /// this server (by default for any). Otherwise another server can pass
    /// on a request that an agent made to it, unless something else refuses
    /// requests for other hosts.
    pub fn with_authorities(mut self, authorities: &[Authority]) -> Self {
        self.authorities = Some(authorities.to_vec());
        self
    }

    /// Whether to accept `Signature-Agent` in the form of earlier drafts, a
    /// String without a label (default no). A signature that covers the field
    /// then has that URL.
    pub fn with_legacy_agent(mut self, accept: bool) -> Self {
        self.legacy = accept;
        self
    }

    /// Whether to accept signatures of requests that did not come over TLS,
    /// or of which that is not known (default no). Anyone on the way can take
    /// such a signature and use it (§6.1).
    pub fn with_cleartext(mut self, accept: bool) -> Self {
        self.cleartext = accept;
        self
    }

    /// Whether to accept signatures of the example keys of RFCs, which anyone
    /// can make (default no, §6.8). See [`is_test_key`].
    pub fn with_test_keys(mut self, accept: bool) -> Self {
        self.test_keys = accept;
        self
    }

    /// The types of Structured Fields and the bounds on the work.
    pub fn with_config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }

    /// How old a signature may be, in seconds.
    pub fn max_age(&self) -> u64 {
        self.max_age
    }

    /// The components that signatures have to cover, besides those that the
    /// draft asks for.
    pub fn required(&self) -> &[ComponentId] {
        &self.required
    }

    fn to_verify_policy(&self) -> VerifyPolicy {
        let policy = VerifyPolicy::new(self.now)
            .with_config(self.config.clone())
            .with_algorithms(&self.algorithms)
            .with_max_age(self.max_age)
            .with_max_skew(self.max_skew)
            .with_tag(TAG);
        self.required
            .iter()
            .cloned()
            .fold(policy, VerifyPolicy::with_required)
    }
}

/// A signature that an agent claims to have made, which is well-formed and
/// neither too old nor expired, but not verified: its key is still to be had.
#[derive(Clone, Debug)]
pub struct Claim {
    label: Key,
    params: SignatureParams,
    agent: Option<AgentUrl>,
}

/// The signatures of agents in a request, in order: the label of each, and what
/// it claims or why it is invalid.
pub type Claims = Vec<(Key, Result<Claim, Error>)>;

/// The signatures of agents in `request`, those with the tag `web-bot-auth`,
/// each checked as far as it can be without its key.
///
/// Each signature stands for itself (§5.2.2): one that is invalid does not
/// matter to the others. Fails if a field does not parse, for which the draft
/// lets a server answer 400 (Bad Request).
pub fn read(request: &RequestContext<'_>, policy: &BotPolicy) -> Result<Claims, Error> {
    let headers = &request.head().headers;
    let max = policy.config.max_labels();
    let parse = |name: &str| {
        let members = Dictionary::parse_lines(headers.get_all(name))?;
        match members.len() > max {
            true => Err(signatures::Error::TooManyLabels),
            false => Ok(members),
        }
    };
    let input = parse(SIGNATURE_INPUT.as_str())?;
    let is_tagged = |member: &ListEntry| {
        let tag = member.params().get("tag");
        tag.and_then(|tag| tag.as_string()) == Some(TAG)
    };
    let tagged: Vec<_> = input
        .iter()
        .filter(|(_, member)| is_tagged(member))
        .collect();
    // Fields of others may be as they like.
    if tagged.is_empty() {
        return Ok(Vec::new());
    }
    let signatures = parse(SIGNATURE.as_str())?;
    let agents = SignatureAgentField::from_headers(headers, max)?.unwrap_or_default();
    Ok(tagged
        .into_iter()
        .map(|(label, member)| {
            let claim = match signatures.contains_key(label.as_str()) {
                true => Claim::read(request, label, member, &agents, policy),
                false => Err(signatures::Error::UnmatchedLabel.into()),
            };
            (label.clone(), claim)
        })
        .collect())
}

impl Claim {
    fn read(
        request: &RequestContext<'_>,
        label: &Key,
        member: &ListEntry,
        agents: &SignatureAgentField,
        policy: &BotPolicy,
    ) -> Result<Self, Error> {
        if !policy.cleartext && request.scheme() != Some(&Scheme::HTTPS) {
            return Err(Error::Insecure);
        }
        if let Some(authorities) = &policy.authorities
            && !signatures::is_for(request, authorities)
        {
            return Err(Error::OtherAuthority);
        }
        let list = member
            .as_inner_list()
            .ok_or(signatures::Error::InvalidField(
                "member is not an Inner List",
            ))?;
        let params = SignatureParams::from_inner_list(list, policy.config.max_components())?;
        policy.to_verify_policy().check_params(&params)?;
        let created = params.created().ok_or(Error::MissingParameter("created"))?;
        let expires = params.expires().ok_or(Error::MissingParameter("expires"))?;
        let keyid = params.keyid().ok_or(Error::MissingParameter("keyid"))?;
        if expires < created {
            return Err(Error::Lifetime);
        }
        if keyid.len() != THUMBPRINT_LEN {
            return Err(Error::KeyId);
        }
        if !has_target(params.components()) {
            return Err(Error::MissingTarget);
        }
        let headers = &request.head().headers;
        endorse::check(headers, params.components(), &policy.config)?;
        let agent = agent_of(label, params.components(), agents, policy.legacy)?;
        Ok(Self {
            label: label.clone(),
            params,
            agent,
        })
    }

    /// The label of the signature.
    pub fn label(&self) -> &Key {
        &self.label
    }

    /// The URL that the signature says its key is from. `None` if it covers
    /// no member of `Signature-Agent`, although it has to: a server that
    /// knows the key can still verify it, but it then belongs to the key and
    /// to no URL (§4.3).
    pub fn agent(&self) -> Option<&AgentUrl> {
        self.agent.as_ref()
    }

    /// The thumbprint of the key, among those of the URL.
    pub fn keyid(&self) -> &str {
        self.params.keyid().unwrap_or_default()
    }

    /// The parameters of the signature, with what it covers.
    pub fn params(&self) -> &SignatureParams {
        &self.params
    }

    /// Verifies the signature with `key`, which the caller found by the URL
    /// and the thumbprint. `request` and `policy` are those of [`read`].
    ///
    /// The algorithm is the `alg` of the signature, or that of the key. An RSA
    /// key without one is good for several: a signature by it that does not
    /// name its own is taken for the first of [`Jwk::algorithms`] that the
    /// policy allows, and is invalid if it was made with another.
    ///
    /// The request is from the agent at the URL if it is known that the URL
    /// provides the key (§4.4), which only the caller can tell.
    pub fn verify(
        &self,
        request: &RequestContext<'_>,
        key: &Jwk,
        provider: &CryptoProvider,
        policy: &BotPolicy,
    ) -> Result<Verified, Error> {
        if key.thumbprint(provider)? != self.keyid() {
            return Err(Error::KeyId);
        }
        let is_refused = is_test_key(self.keyid()) && !policy.test_keys;
        if is_refused || !key.is_valid_at(policy.now) {
            return Err(Error::UnusableKey);
        }
        verify_with(
            &(*request).into(),
            &self.label,
            &self.params,
            key,
            provider,
            &policy.algorithms,
            &policy.to_verify_policy(),
        )
    }
}

/// The algorithms with a public key.
pub(super) fn asymmetric() -> Vec<Algorithm> {
    Algorithm::ALL
        .into_iter()
        .filter(|algorithm| *algorithm != Algorithm::HmacSha256)
        .collect()
}

/// Verifies the signature `label` of `message`, whose parameters are
/// `params`, with `key`. The algorithm is the one of `allowed` that the
/// signature names, or else the first that the key is for.
pub(super) fn verify_with(
    message: &Message<'_>,
    label: &Key,
    params: &SignatureParams,
    key: &Jwk,
    provider: &CryptoProvider,
    allowed: &[Algorithm],
    policy: &VerifyPolicy,
) -> Result<Verified, Error> {
    let named = params.algorithm()?;
    let algorithm = key
        .algorithms()
        .iter()
        .filter_map(|algorithm| Algorithm::from_signature_algorithm(*algorithm))
        .filter(|algorithm| allowed.contains(algorithm))
        .find(|algorithm| named.is_none_or(|named| named == *algorithm))
        .and_then(Algorithm::signature_algorithm)
        .ok_or(Error::UnusableKey)?;
    let key = One(key.verifying_key(provider, algorithm)?);
    let verified = signatures::verify(message, Some(label.as_str()), &key, policy)?;
    // The caller gave another message than the one that was read.
    if verified.params() != params {
        return Err(signatures::Error::BadSignature.into());
    }
    Ok(verified)
}

/// The key that the caller found.
struct One(Box<dyn VerifyingKey>);

impl KeyLookup for One {
    fn lookup(&self, _: Option<&str>, _: Option<Algorithm>) -> Option<VerifyKey<'_>> {
        Some(VerifyKey::Asymmetric(&*self.0))
    }
}

/// The agent whose member of `Signature-Agent` a signature with `label`
/// covers.
///
/// An intermediary can change the label, but not the key of the member, since
/// the signature covers it (§6.6.1). A signature that covers one member only
/// is thus by that agent, whatever its label is.
fn agent_of(
    label: &Key,
    components: &[ComponentId],
    agents: &SignatureAgentField,
    legacy: bool,
) -> Result<Option<AgentUrl>, Error> {
    let covered = components
        .iter()
        .filter(|id| id.name() == SIGNATURE_AGENT.as_str());
    let mut keys = Vec::new();
    for id in covered {
        // Any other parameter makes it something else than the member.
        match (id.params().len(), id.params().get("key")) {
            (0, _) => {
                if let Some(url) = agents.legacy().filter(|_| legacy) {
                    return Ok(Some(AgentUrl::parse(url)?));
                }
            }
            (1, Some(key)) => keys.extend(key.as_string()),
            _ => {}
        }
    }
    let key = match keys.as_slice() {
        [] => return Ok(None),
        keys if keys.contains(&label.as_str()) => label.as_str(),
        [key] => key,
        _ => return Err(Error::AmbiguousAgent),
    };
    let url = agents.get(key);
    Ok(url.map(AgentUrl::parse).transpose()?)
}
