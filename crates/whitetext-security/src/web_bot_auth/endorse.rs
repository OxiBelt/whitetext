//! Signatures that cover other signatures (§5.2.2).

use alloc::vec::Vec;

use whitetext_core::HeaderMap;
use whitetext_core::sf::{Dictionary, Key};

use super::{Error, SIGNATURE_AGENT};
use crate::signatures::{self, ComponentId, Config, SIGNATURE, SIGNATURE_INPUT, SignatureParams};

/// What a signature that covers that of `label` has to cover: the signature,
/// its parameters and every component that it covers.
///
/// Fails if the signature is not there, or covers a whole field that another
/// signature is added to, which breaks it.
pub(super) fn components_of(
    headers: &HeaderMap,
    label: &Key,
    config: &Config,
) -> Result<Vec<ComponentId>, Error> {
    let params = params_of(headers, label, config)?;
    let mut components = Vec::new();
    for id in params.components() {
        let grows = [SIGNATURE_AGENT, SIGNATURE_INPUT, SIGNATURE]
            .iter()
            .any(|name| id.name() == name.as_str());
        if grows && !id.params().contains_key("key") {
            return Err(Error::Endorsement(label.clone()));
        }
        components.push(id.clone());
    }
    for name in [SIGNATURE_INPUT, SIGNATURE] {
        let id = ComponentId::header(&name).with_key(label.as_str());
        if !components.contains(&id) {
            components.push(id);
        }
    }
    Ok(components)
}

/// Checks that `components`, those of a signature, have everything that the
/// signatures cover which they cover.
pub(super) fn check(
    headers: &HeaderMap,
    components: &[ComponentId],
    config: &Config,
) -> Result<(), Error> {
    for id in components {
        if id.name() != SIGNATURE.as_str() {
            continue;
        }
        let Some(label) = id
            .params()
            .get("key")
            .and_then(|key| Key::new(key.as_string()?).ok())
        else {
            continue;
        };
        let input = ComponentId::header(&SIGNATURE_INPUT).with_key(label.as_str());
        let covered = |id: &ComponentId| components.contains(id);
        if !covered(&input)
            || !params_of(headers, &label, config)?
                .components()
                .iter()
                .all(covered)
        {
            return Err(Error::Endorsement(label));
        }
    }
    Ok(())
}

/// The parameters of the signature `label`.
fn params_of(headers: &HeaderMap, label: &Key, config: &Config) -> Result<SignatureParams, Error> {
    let input = Dictionary::parse_lines(headers.get_all(SIGNATURE_INPUT))
        .map_err(signatures::Error::from)?;
    let list = input
        .get(label.as_str())
        .and_then(|member| member.as_inner_list())
        .ok_or(signatures::Error::MissingSignature)?;
    Ok(SignatureParams::from_inner_list(
        list,
        config.max_components(),
    )?)
}
