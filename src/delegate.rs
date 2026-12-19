// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! Delegate SD-JWT chains (draft-ietf-oauth-delegate-sd-jwt).

use crate::disclosure::SDJWTDisclosure;
use crate::error::{Error, Result};
use crate::utils::{base64url_decode, jwt_payload_decode};
use crate::{
    SDJWTCommon, SDJWTDigestAlgorithm, CNF_KEY, COMBINED_SERIALIZATION_FORMAT_SEPARATOR,
    DELEGATE_PAYLOAD_KEY, DIGEST_ALG_KEY, ISSUER_JWT_HASH_KEY, JWT_SEPARATOR, KB_DIGEST_KEY,
    KB_SD_JWT_KB_TYP_HEADER, KB_SD_JWT_TYP_HEADER, MAX_DELEGATE_ALTERNATIVES, MAX_DELEGATION_DEPTH,
    SD_LIST_PREFIX,
};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

pub(crate) const JSON_CHAIN_UNSUPPORTED: &str =
    "Delegate SD-JWT is only supported in Compact serialization";

/// How a link binds to the component before it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ChainBindingMode {
    /// `sd_hash` over the preceding JWT and the Disclosures kept with it.
    #[default]
    SdHash,
    /// `issuer_jwt_hash` over the preceding JWT alone.
    IssuerJwtHash,
}

/// One KB-SD-JWT link with the Disclosures that follow it.
#[derive(Clone, Debug)]
pub(crate) struct ChainLink {
    pub jwt: String,
    pub payload: Map<String, Value>,
    pub disclosures: Vec<String>,
}

/// A compact dSD-JWT or dSD-JWT+KB split into its components.
#[derive(Clone, Debug)]
pub(crate) struct DelegationChain {
    pub issuer_jwt: String,
    pub issuer_disclosures: Vec<String>,
    pub links: Vec<ChainLink>,
    pub trailing_kb_jwt: Option<String>,
}

impl DelegationChain {
    /// Parses `input` as a chain; `Ok(None)` when it has no link (a plain SD-JWT or SD-JWT+KB).
    pub fn try_parse_compact(input: &str) -> Result<Option<Self>> {
        let tokens: Vec<&str> = input
            .split(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
            .collect();
        if tokens.len() < 2 || !is_jwt(tokens[0]) {
            return Ok(None);
        }
        let last = tokens.len() - 1;
        let trailing_tilde = tokens[last].is_empty();
        let final_kb_index = (!trailing_tilde && is_jwt(tokens[last])).then_some(last);

        // A Disclosure is base64url and never contains `.`, so every other JWT is a link.
        let link_indices: Vec<usize> = (1..tokens.len())
            .filter(|&i| is_jwt(tokens[i]) && Some(i) != final_kb_index)
            .collect();
        if link_indices.is_empty() {
            return Ok(None);
        }
        if !trailing_tilde && final_kb_index.is_none() {
            return Err(Error::ChainParseError(
                "a chain must end with `~` or with the final KB-JWT".to_string(),
            ));
        }
        if link_indices.len() > MAX_DELEGATION_DEPTH {
            return Err(Error::ChainDepthLimitExceeded(link_indices.len()));
        }

        // Empty components are allowed only right before a link and as the trailing one.
        for (i, t) in tokens.iter().enumerate() {
            let allowed =
                (trailing_tilde && i + 1 == tokens.len()) || link_indices.contains(&(i + 1));
            if t.is_empty() && !allowed {
                return Err(Error::ChainParseError(format!(
                    "unexpected empty component at index {i} (only allowed before a chain-link KB-SD-JWT)"
                )));
            }
        }
        for &i in &link_indices {
            if !tokens[i - 1].is_empty() {
                return Err(Error::ChainParseError(format!(
                    "missing mandatory empty component before chain-link KB-SD-JWT at index {i}"
                )));
            }
        }

        let disclosures = |from: usize, to: usize| -> Vec<String> {
            tokens[from..to]
                .iter()
                .filter(|t| !t.is_empty())
                .map(|t| (*t).to_owned())
                .collect()
        };
        let end = final_kb_index.unwrap_or(tokens.len());
        let mut links = Vec::with_capacity(link_indices.len());
        for (n, &start) in link_indices.iter().enumerate() {
            let next = link_indices.get(n + 1).copied().unwrap_or(end);
            let jwt = tokens[start];
            let body = jwt.split(JWT_SEPARATOR).nth(1).unwrap_or_default();
            links.push(ChainLink {
                jwt: jwt.to_owned(),
                payload: jwt_payload_decode(body)
                    .map_err(|e| Error::ChainParseError(e.to_string()))?,
                disclosures: disclosures(start + 1, next),
            });
        }

        Ok(Some(DelegationChain {
            issuer_jwt: tokens[0].to_owned(),
            issuer_disclosures: disclosures(1, link_indices[0]),
            links,
            trailing_kb_jwt: final_kb_index.map(|i| tokens[i].to_owned()),
        }))
    }

    /// The compact form, with an empty component before every link.
    pub fn serialize_compact(&self) -> String {
        let mut parts: Vec<&str> = vec![&self.issuer_jwt];
        parts.extend(self.issuer_disclosures.iter().map(String::as_str));
        for link in &self.links {
            parts.push("");
            parts.push(&link.jwt);
            parts.extend(link.disclosures.iter().map(String::as_str));
        }
        parts.push(self.trailing_kb_jwt.as_deref().unwrap_or(""));
        parts.join(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
    }
}

fn is_jwt(token: &str) -> bool {
    token.contains(JWT_SEPARATOR)
}

/// `sd_hash` over `<preceding_jwt>~<d1>~...~<dn>~`.
pub(crate) fn compute_sd_hash(
    preceding_jwt: &str,
    kept_disclosures: &[String],
    algorithm: SDJWTDigestAlgorithm,
) -> String {
    let mut input = String::from(preceding_jwt);
    for disclosure in kept_disclosures {
        input.push_str(COMBINED_SERIALIZATION_FORMAT_SEPARATOR);
        input.push_str(disclosure);
    }
    input.push_str(COMBINED_SERIALIZATION_FORMAT_SEPARATOR);
    algorithm.base64_hash(input.as_bytes())
}

/// `issuer_jwt_hash` over the preceding JWT alone.
pub(crate) fn compute_issuer_jwt_hash(
    preceding_jwt: &str,
    algorithm: SDJWTDigestAlgorithm,
) -> String {
    algorithm.base64_hash(preceding_jwt.as_bytes())
}

/// The component's `_sd_alg`, sha-256 when absent.
pub(crate) fn component_digest_algorithm(
    payload: &Map<String, Value>,
) -> Result<SDJWTDigestAlgorithm> {
    match payload.get(DIGEST_ALG_KEY) {
        None => Ok(SDJWTDigestAlgorithm::default()),
        Some(Value::String(name)) => SDJWTDigestAlgorithm::from_name(name),
        Some(_) => Err(Error::InvalidInput(
            "`_sd_alg` must be a string".to_string(),
        )),
    }
}

/// The link's binding claim: `sd_hash` when present, else `issuer_jwt_hash`.
pub(crate) fn link_binding_mode(link: &ChainLink) -> Option<ChainBindingMode> {
    if link.payload.contains_key(KB_DIGEST_KEY) {
        Some(ChainBindingMode::SdHash)
    } else if link.payload.contains_key(ISSUER_JWT_HASH_KEY) {
        Some(ChainBindingMode::IssuerJwtHash)
    } else {
        None
    }
}

/// The alternatives of a new link as array-element Disclosures.
pub(crate) struct LinkAlternatives {
    /// The link's `typ`: delegable when every alternative has `cnf`.
    pub typ: &'static str,
    /// One `{"...": digest}` stub per alternative, in order.
    pub stubs: Vec<Value>,
    /// One Disclosure per alternative, in order.
    pub disclosures: Vec<String>,
}

/// Checks the Delegate Payload alternatives and turns each into an array-element Disclosure.
pub(crate) fn link_alternatives(
    delegate_payloads: Vec<Value>,
    algorithm: SDJWTDigestAlgorithm,
) -> Result<LinkAlternatives> {
    if delegate_payloads.is_empty() {
        return Err(Error::InvalidDelegatePayload(
            "at least one Delegate Payload alternative is required".to_string(),
        ));
    }
    if delegate_payloads.len() > MAX_DELEGATE_ALTERNATIVES {
        return Err(Error::InvalidDelegatePayload(format!(
            "a link may have at most {MAX_DELEGATE_ALTERNATIVES} Delegate Payload alternatives"
        )));
    }
    let mut with_cnf = 0;
    for payload in &delegate_payloads {
        let object = payload.as_object().ok_or_else(|| {
            Error::InvalidDelegatePayload(
                "each Delegate Payload alternative must be a JSON object".to_string(),
            )
        })?;
        SDJWTCommon::check_for_sd_claim(payload)
            .map_err(|e| Error::InvalidDelegatePayload(e.to_string()))?;
        if object.contains_key(CNF_KEY) {
            if !binds_a_jwk(payload) {
                return Err(Error::InvalidDelegatePayload(
                    "a Delegate Payload alternative with `cnf` must bind a `cnf.jwk`".to_string(),
                ));
            }
            with_cnf += 1;
        }
    }
    let typ = if with_cnf == delegate_payloads.len() {
        KB_SD_JWT_KB_TYP_HEADER
    } else if with_cnf == 0 {
        KB_SD_JWT_TYP_HEADER
    } else {
        return Err(Error::InvalidDelegatePayload(
            "either every Delegate Payload alternative has `cnf` or none has".to_string(),
        ));
    };
    let mut stubs = Vec::with_capacity(delegate_payloads.len());
    let mut disclosures = Vec::with_capacity(delegate_payloads.len());
    for payload in delegate_payloads {
        let disclosure = SDJWTDisclosure::new(None, payload, algorithm);
        let mut stub = Map::new();
        stub.insert(SD_LIST_PREFIX.to_owned(), Value::String(disclosure.hash));
        stubs.push(Value::Object(stub));
        disclosures.push(disclosure.raw_b64);
    }
    Ok(LinkAlternatives {
        typ,
        stubs,
        disclosures,
    })
}

/// The digest of each `delegate_payload` element, `None` for an inline one.
pub(crate) fn delegate_payload_digests(link: &ChainLink) -> Result<Vec<Option<String>>> {
    let elements = link
        .payload
        .get(DELEGATE_PAYLOAD_KEY)
        .and_then(Value::as_array)
        .ok_or_else(|| {
            Error::InvalidDelegatePayload("`delegate_payload` must be an array".to_string())
        })?;
    Ok(elements
        .iter()
        .map(|element| match element.as_object() {
            Some(stub) if stub.len() == 1 => stub
                .get(SD_LIST_PREFIX)
                .and_then(Value::as_str)
                .map(str::to_owned),
            _ => None,
        })
        .collect())
}

/// Whether the link binds a key, i.e. its `typ` is `kb-sd-jwt+kb`.
pub(crate) fn link_binds_a_key(link: &ChainLink) -> Result<bool> {
    Ok(SDJWTCommon::parse_protected_header(&link.jwt)?.typ() == Some(KB_SD_JWT_KB_TYP_HEADER))
}

/// The digest of the `index`-th alternative that has a Disclosure in the link's segment, in array order, as a Verifier reports it; `None` for an inline one.
pub(crate) fn disclosed_alternative_digest(
    link: &ChainLink,
    index: usize,
) -> Result<Option<String>> {
    let algorithm = component_digest_algorithm(&link.payload)?;
    let digests = delegate_payload_digests(link)?;
    if digests.iter().any(Option::is_none) {
        return match (digests.len(), index) {
            (1, 0) => Ok(None),
            _ => Err(Error::InvalidInput(format!(
                "Delegate Payload alternative {index} does not exist; the link has one inline alternative"
            ))),
        };
    }
    let present: HashSet<String> = link
        .disclosures
        .iter()
        .map(|disclosure| algorithm.base64_hash(disclosure.as_bytes()))
        .collect();
    let disclosed: Vec<String> = digests
        .into_iter()
        .flatten()
        .filter(|digest| present.contains(digest))
        .collect();
    let count = disclosed.len();
    disclosed.into_iter().nth(index).map(Some).ok_or_else(|| {
        Error::InvalidInput(format!(
            "Delegate Payload alternative {index} does not exist; the link discloses {count}"
        ))
    })
}

/// Keeps only the Disclosure of the alternative `selected` (`None`: the inline one); a Disclosure matching no stub is refused.
pub(crate) fn narrow_to_digest(link: &mut ChainLink, selected: Option<&str>) -> Result<()> {
    let algorithm = component_digest_algorithm(&link.payload)?;
    let stubs: HashSet<String> = delegate_payload_digests(link)?
        .into_iter()
        .flatten()
        .collect();
    let mut found = selected.is_none();
    for disclosure in &link.disclosures {
        let digest = algorithm.base64_hash(disclosure.as_bytes());
        if !stubs.contains(&digest) {
            return Err(Error::InvalidInput(
                "The link has a Disclosure that matches none of its Delegate Payload alternatives"
                    .to_string(),
            ));
        }
        found |= Some(digest.as_str()) == selected;
    }
    if !found {
        return Err(Error::InvalidInput(
            "The selected Delegate Payload alternative has no Disclosure in the chain".to_string(),
        ));
    }
    link.disclosures.retain(|disclosure| {
        Some(algorithm.base64_hash(disclosure.as_bytes()).as_str()) == selected
    });
    Ok(())
}

/// Keeps only the `index`-th disclosed alternative of the link, counted as a Verifier reports them.
pub(crate) fn narrow_to_alternative(link: &mut ChainLink, index: usize) -> Result<()> {
    let selected = disclosed_alternative_digest(link, index)?;
    narrow_to_digest(link, selected.as_deref())
}

/// Whether the one alternative left in a narrowed link binds a key with `cnf.jwk`.
pub(crate) fn narrowed_alternative_binds_a_jwk(link: &ChainLink) -> Result<bool> {
    let alternative = match (
        delegate_payload_digests(link)?.as_slice(),
        link.disclosures.as_slice(),
    ) {
        ([None], []) => link
            .payload
            .get(DELEGATE_PAYLOAD_KEY)
            .and_then(Value::as_array)
            .and_then(|elements| elements.first())
            .cloned(),
        (_, [disclosure]) => base64url_decode(disclosure)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|decoded| decoded.as_array().and_then(|d| d.get(1)).cloned()),
        _ => None,
    };
    Ok(alternative.as_ref().is_some_and(binds_a_jwk))
}

/// Whether `payload` has `cnf.jwk` as a JSON object.
pub(crate) fn binds_a_jwk(payload: &Value) -> bool {
    payload
        .get(CNF_KEY)
        .and_then(|cnf| cnf.get("jwk"))
        .is_some_and(Value::is_object)
}

/// Fails unless every link discloses at most one Delegate Payload alternative.
pub(crate) fn ensure_narrowed(links: &[ChainLink]) -> Result<()> {
    for (n, link) in links.iter().enumerate() {
        let algorithm = component_digest_algorithm(&link.payload)?;
        let digests = delegate_payload_digests(link)?;
        let inline = digests.iter().filter(|digest| digest.is_none()).count();
        let stubs: HashSet<&String> = digests.iter().flatten().collect();
        let disclosed = link
            .disclosures
            .iter()
            .filter(|d| stubs.contains(&algorithm.base64_hash(d.as_bytes())))
            .count();
        if inline + disclosed > 1 {
            return Err(Error::InvalidInput(format!(
                "Chain link {n} still discloses more than one Delegate Payload alternative"
            )));
        }
    }
    Ok(())
}

/// One element of a received `delegate_payload` array.
enum PayloadElement<'a> {
    Stub(&'a str),
    Inline(&'a Map<String, Value>),
}

fn payload_element(n: usize, element: &Value) -> Result<PayloadElement<'_>> {
    let object = element.as_object().ok_or_else(|| {
        Error::InvalidDelegatePayload(format!(
            "chain link {n}: a `delegate_payload` element is not a JSON object"
        ))
    })?;
    if !object.contains_key(SD_LIST_PREFIX) {
        return Ok(PayloadElement::Inline(object));
    }
    match object.get(SD_LIST_PREFIX).and_then(Value::as_str) {
        Some(digest) if object.len() == 1 => Ok(PayloadElement::Stub(digest)),
        _ => Err(Error::InvalidDelegatePayload(format!(
            "chain link {n}: a `delegate_payload` digest must be `{{\"...\": <string>}}`"
        ))),
    }
}

/// A Delegate Payload alternative must not use selective disclosure.
fn checked_alternative(n: usize, alternative: &Map<String, Value>) -> Result<Map<String, Value>> {
    SDJWTCommon::check_for_sd_claim(&Value::Object(alternative.clone()))
        .map_err(|e| Error::InvalidDelegatePayload(format!("chain link {n}: {e}")))?;
    Ok(alternative.clone())
}

/// The alternatives of a received link disclosed by its own Disclosures, in array order.
///
/// RFC 9901 §7.1 steps 4 and 5 apply to the link's segment: no digest repeats,
/// here or in an earlier component (`seen` holds theirs), and every Disclosure
/// is referenced by one of the link's digests. Without `open`, exactly one
/// alternative must be disclosed; with it, at least one.
pub(crate) fn resolve_alternatives(
    n: usize,
    claims: &Map<String, Value>,
    disclosures: &[String],
    algorithm: SDJWTDigestAlgorithm,
    open: bool,
    seen: &mut HashSet<String>,
) -> Result<Vec<Map<String, Value>>> {
    let elements = claims
        .get(DELEGATE_PAYLOAD_KEY)
        .and_then(Value::as_array)
        .ok_or_else(|| {
            Error::InvalidDelegatePayload(format!(
                "chain link {n}: `delegate_payload` must be an array"
            ))
        })?;
    if elements.is_empty() {
        return Err(Error::InvalidDelegatePayload(format!(
            "chain link {n}: `delegate_payload` is empty"
        )));
    }
    if elements.len() > MAX_DELEGATE_ALTERNATIVES {
        return Err(Error::InvalidDelegatePayload(format!(
            "chain link {n}: `delegate_payload` may have at most {MAX_DELEGATE_ALTERNATIVES} elements"
        )));
    }
    let elements = elements
        .iter()
        .map(|element| payload_element(n, element))
        .collect::<Result<Vec<_>>>()?;
    let inline_count = elements
        .iter()
        .filter(|element| matches!(element, PayloadElement::Inline(_)))
        .count();
    if inline_count > 0 && elements.len() != 1 {
        return Err(Error::InvalidDelegatePayload(format!(
            "chain link {n}: an inline Delegate Payload must be the only element"
        )));
    }

    // The link's own segment, indexed by digest under the link's `_sd_alg`.
    let mut by_digest: HashMap<String, Value> = HashMap::new();
    for disclosure in disclosures {
        let decoded = base64url_decode(disclosure)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .ok_or_else(|| {
                Error::InvalidDisclosure(format!(
                    "chain link {n}: cannot decode Disclosure {disclosure}"
                ))
            })?;
        let digest = algorithm.base64_hash(disclosure.as_bytes());
        if by_digest.insert(digest.clone(), decoded).is_some() {
            return Err(Error::DuplicateDigestError(digest));
        }
    }

    let mut resolved = Vec::new();
    let mut referenced = HashSet::new();
    for element in &elements {
        let digest = match element {
            PayloadElement::Inline(object) => {
                resolved.push(checked_alternative(n, object)?);
                continue;
            }
            PayloadElement::Stub(digest) => *digest,
        };
        if !seen.insert(digest.to_owned()) {
            return Err(Error::DuplicateDigestError(digest.to_owned()));
        }
        let Some(disclosure) = by_digest.get(digest) else {
            continue;
        };
        referenced.insert(digest);
        let value = match disclosure.as_array().map(Vec::as_slice) {
            Some([_salt, value]) => value,
            _ => {
                return Err(Error::InvalidArrayDisclosureObject(format!(
                    "chain link {n}: an alternative Disclosure must be [salt, value]: {disclosure}"
                )))
            }
        };
        let object = value.as_object().ok_or_else(|| {
            Error::InvalidDelegatePayload(format!(
                "chain link {n}: a disclosed alternative is not a JSON object"
            ))
        })?;
        resolved.push(checked_alternative(n, object)?);
    }
    if resolved.is_empty() || (!open && resolved.len() != 1) {
        return Err(Error::InvalidDelegatePayload(format!(
            "chain link {n} must disclose exactly one Delegate Payload alternative{}, found {}",
            if open { " or more" } else { "" },
            resolved.len()
        )));
    }
    if let Some(digest) = by_digest
        .keys()
        .find(|digest| !referenced.contains(digest.as_str()))
    {
        return Err(Error::InvalidDisclosure(format!(
            "chain link {n}: Disclosure was not referenced by any digest of its link: {digest}"
        )));
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::MAX_DELEGATION_DEPTH;
    use serde_json::{json, Value};

    fn fake_jwt(tag: &str) -> String {
        // The tokenizer decodes each link's payload, so the body is base64url JSON.
        let body = crate::utils::base64url_encode(format!("{{\"tag\":\"{tag}\"}}").as_bytes());
        format!("hdr-{tag}.{body}.sig-{tag}")
    }

    #[test]
    fn parse_plain_sd_jwt_returns_none() {
        let s = format!("{}~", fake_jwt("issuer"));
        assert!(DelegationChain::try_parse_compact(&s).unwrap().is_none());
    }

    #[test]
    fn parse_plain_sd_jwt_kb_returns_none() {
        let s = format!("{}~D1~{}", fake_jwt("issuer"), fake_jwt("kb"));
        assert!(DelegationChain::try_parse_compact(&s).unwrap().is_none());
    }

    #[test]
    fn parse_single_delegation_no_final_kb() {
        let s = format!("{}~D1~~{}~D2~", fake_jwt("issuer"), fake_jwt("kbsd1"));
        let chain = DelegationChain::try_parse_compact(&s).unwrap().unwrap();
        assert_eq!(chain.issuer_jwt, fake_jwt("issuer"));
        assert_eq!(chain.issuer_disclosures, vec!["D1".to_string()]);
        assert_eq!(chain.links.len(), 1);
        assert_eq!(chain.links[0].jwt, fake_jwt("kbsd1"));
        assert_eq!(chain.links[0].disclosures, vec!["D2".to_string()]);
        assert_eq!(
            chain.links[0].payload.get("tag").and_then(Value::as_str),
            Some("kbsd1")
        );
        assert!(chain.trailing_kb_jwt.is_none());
    }

    #[test]
    fn parse_single_delegation_with_final_kb() {
        let s = format!(
            "{}~D1~~{}~D2~{}",
            fake_jwt("issuer"),
            fake_jwt("kbsd1"),
            fake_jwt("finalkb"),
        );
        let chain = DelegationChain::try_parse_compact(&s).unwrap().unwrap();
        assert_eq!(chain.links.len(), 1);
        assert_eq!(
            chain.trailing_kb_jwt.as_deref(),
            Some(fake_jwt("finalkb").as_str())
        );
    }

    #[test]
    fn parse_zero_issuer_disclosures_compact_form() {
        let s = format!("{}~~{}~", fake_jwt("issuer"), fake_jwt("kbsd1"));
        let chain = DelegationChain::try_parse_compact(&s).unwrap().unwrap();
        assert!(chain.issuer_disclosures.is_empty());
        assert_eq!(chain.links.len(), 1);
    }

    #[test]
    fn parse_two_hop_delegation() {
        let s = format!(
            "{}~D1~~{}~D2~~{}~D3~",
            fake_jwt("issuer"),
            fake_jwt("kbsd1"),
            fake_jwt("kbsd2"),
        );
        let chain = DelegationChain::try_parse_compact(&s).unwrap().unwrap();
        assert_eq!(chain.links.len(), 2);
        assert_eq!(chain.links[0].disclosures, vec!["D2".to_string()]);
        assert_eq!(chain.links[1].disclosures, vec!["D3".to_string()]);
    }

    #[test]
    fn serialize_round_trip() {
        let s = format!(
            "{}~D1~~{}~D2~{}",
            fake_jwt("issuer"),
            fake_jwt("kbsd1"),
            fake_jwt("finalkb"),
        );
        let chain = DelegationChain::try_parse_compact(&s).unwrap().unwrap();
        assert_eq!(chain.serialize_compact(), s);
    }

    #[test]
    fn serialize_parse_round_trips() {
        let (i, l1, l2, kb) = (
            fake_jwt("issuer"),
            fake_jwt("l1"),
            fake_jwt("l2"),
            fake_jwt("kb"),
        );
        for s in [
            format!("{i}~D1~~{l1}~D2~"),
            format!("{i}~~{l1}~"),
            format!("{i}~~{l1}~D2~"),
            format!("{i}~D1~D2~~{l1}~"),
            format!("{i}~D1~~{l1}~D2~{kb}"),
            format!("{i}~~{l1}~{kb}"),
            format!("{i}~D1~~{l1}~D2~~{l2}~D3~"),
            format!("{i}~D1~~{l1}~~{l2}~"),
            format!("{i}~~{l1}~D2~D3~~{l2}~D4~{kb}"),
            format!("{i}~~{l1}~~{l2}~{kb}"),
        ] {
            let chain = DelegationChain::try_parse_compact(&s).unwrap().unwrap();
            assert_eq!(chain.serialize_compact(), s);
        }
    }

    #[test]
    fn reject_disclosure_after_final_kb_jwt() {
        let s = format!(
            "{}~~{}~D2~{}~D3",
            fake_jwt("issuer"),
            fake_jwt("kbsd1"),
            fake_jwt("finalkb"),
        );
        assert!(matches!(
            DelegationChain::try_parse_compact(&s).unwrap_err(),
            Error::ChainParseError(_)
        ));
    }

    #[test]
    fn reject_link_without_empty_component_taken_as_kb_jwt() {
        let s = format!(
            "{}~~{}~D2~{}~D3",
            fake_jwt("issuer"),
            fake_jwt("l1"),
            fake_jwt("l2"),
        );
        assert!(matches!(
            DelegationChain::try_parse_compact(&s).unwrap_err(),
            Error::ChainParseError(_)
        ));
    }

    #[test]
    fn reject_link_with_undecodable_payload() {
        let s = format!("{}~~hdr.!!notbase64!!.sig~", fake_jwt("issuer"));
        match DelegationChain::try_parse_compact(&s).unwrap_err() {
            Error::ChainParseError(msg) => assert!(!msg.is_empty()),
            other => panic!("expected ChainParseError, got {other:?}"),
        }
        let not_json = crate::utils::base64url_encode(b"not json");
        let s = format!("{}~~hdr.{not_json}.sig~", fake_jwt("issuer"));
        assert!(matches!(
            DelegationChain::try_parse_compact(&s).unwrap_err(),
            Error::ChainParseError(_)
        ));
    }

    #[test]
    fn reject_missing_mandatory_empty_component() {
        let s = format!("{}~D1~{}~D2~", fake_jwt("issuer"), fake_jwt("kbsd1"));
        match DelegationChain::try_parse_compact(&s).unwrap_err() {
            Error::ChainParseError(msg) => assert!(
                msg.contains("missing mandatory empty component"),
                "wrong message: {msg}"
            ),
            other => panic!("expected ChainParseError, got {other:?}"),
        }
    }

    #[test]
    fn reject_extra_empty_component() {
        let s = format!("{}~D1~~D2~~{}~D3~", fake_jwt("issuer"), fake_jwt("kbsd1"));
        match DelegationChain::try_parse_compact(&s).unwrap_err() {
            Error::ChainParseError(msg) => assert!(
                msg.contains("unexpected empty component"),
                "wrong message: {msg}"
            ),
            other => panic!("expected ChainParseError, got {other:?}"),
        }
    }

    #[test]
    fn depth_limit_enforced() {
        let mut s = fake_jwt("issuer");
        for i in 0..MAX_DELEGATION_DEPTH + 1 {
            s.push_str("~~");
            s.push_str(&fake_jwt(&format!("link{i}")));
        }
        s.push('~');
        assert!(matches!(
            DelegationChain::try_parse_compact(&s).unwrap_err(),
            Error::ChainDepthLimitExceeded(n) if n == MAX_DELEGATION_DEPTH + 1
        ));
    }

    #[test]
    fn depth_limit_allows_max_links() {
        let mut s = fake_jwt("issuer");
        for i in 0..MAX_DELEGATION_DEPTH {
            s.push_str("~~");
            s.push_str(&fake_jwt(&format!("link{i}")));
        }
        s.push('~');
        let chain = DelegationChain::try_parse_compact(&s).unwrap().unwrap();
        assert_eq!(chain.links.len(), MAX_DELEGATION_DEPTH);
    }

    #[test]
    fn compact_parse_stores_the_chain() {
        let s = format!(
            "{}~D1~~{}~D2~{}",
            fake_jwt("issuer"),
            fake_jwt("kbsd1"),
            fake_jwt("finalkb"),
        );
        let mut common = crate::SDJWTCommon::default();
        common.parse_compact_sd_jwt(s).unwrap();
        assert_eq!(common.unverified_sd_jwt, Some(fake_jwt("issuer")));
        assert_eq!(common.input_disclosures, vec!["D1"]);
        assert_eq!(
            common.unverified_input_key_binding_jwt,
            Some(fake_jwt("finalkb"))
        );
        assert_eq!(common.signatures.len(), 1);
        assert_eq!(common.delegation_chain.unwrap().links.len(), 1);
    }

    fn link_with(payload: Value) -> ChainLink {
        ChainLink {
            jwt: String::new(),
            payload: payload.as_object().unwrap().clone(),
            disclosures: Vec::new(),
        }
    }

    #[test]
    fn sd_hash_covers_jwt_and_disclosures_with_trailing_tilde() {
        // SHA-256 of "a.b.c~d1~d2~".
        assert_eq!(
            compute_sd_hash(
                "a.b.c",
                &["d1".to_owned(), "d2".to_owned()],
                SDJWTDigestAlgorithm::Sha256
            ),
            "zxswUJ6lJ0XpmqsbwWCNZOxd1KUTTbltxQIxxyElG0o"
        );
    }

    #[test]
    fn sd_hash_with_no_disclosures() {
        // SHA-256 of "a.b.c~".
        assert_eq!(
            compute_sd_hash("a.b.c", &[], SDJWTDigestAlgorithm::Sha256),
            "mtZPm-uzesrNn31WIGOrcYcVRLc5BUbyAHltKvZM1Zk"
        );
    }

    #[test]
    fn issuer_jwt_hash_covers_the_jwt_only() {
        // SHA-256 of "a.b.c".
        assert_eq!(
            compute_issuer_jwt_hash("a.b.c", SDJWTDigestAlgorithm::Sha256),
            "hF4wRIgJ4ryJWOsCW_x5UjXROwd6U9DDq70jhRcNybg"
        );
    }

    #[test]
    fn hashes_follow_the_digest_algorithm() {
        let disclosures = ["d1".to_owned(), "d2".to_owned()];
        let sha384 = compute_sd_hash("a.b.c", &disclosures, SDJWTDigestAlgorithm::Sha384);
        let sha512 = compute_sd_hash("a.b.c", &disclosures, SDJWTDigestAlgorithm::Sha512);
        assert_eq!(
            sha384,
            "4XGp119pebEsynMd4y0rPnpbJCoVqYue14a8dsOnAG4EblF-Q_k0wIdg8kbOw32E"
        );
        assert_eq!(
            sha512,
            "MhevNyephi2_-u_8xdAo4z2RiRiE41plV8wDQRjjUucYGQyRmtJyfpakEEu90ChY3YUY5A74-_ahkQ_lT6N1ZQ"
        );
        assert_ne!(sha384, sha512);
        assert_eq!(
            compute_issuer_jwt_hash("a.b.c", SDJWTDigestAlgorithm::Sha384),
            "FlIbRyvBm0Vg4IfYY0TYjsC5M7JaTWV6a8JnRCYTBaVcLTolEgVHscSOpClx-aMi"
        );
        assert_eq!(
            compute_issuer_jwt_hash("a.b.c", SDJWTDigestAlgorithm::Sha512),
            "c96wUZoMJ_Eupmo8pfvaQeNWn_GrUsIXM9FAmAeAJ6WzLQoXkNBEumuLubRhYfaUem_A8GCMhiaijHX4rSE00Q"
        );
    }

    #[test]
    fn component_digest_algorithm_reads_sd_alg() {
        let payload = |v: Value| v.as_object().unwrap().clone();
        assert_eq!(
            component_digest_algorithm(&payload(json!({}))).unwrap(),
            SDJWTDigestAlgorithm::Sha256
        );
        assert_eq!(
            component_digest_algorithm(&payload(json!({"_sd_alg": "sha-384"}))).unwrap(),
            SDJWTDigestAlgorithm::Sha384
        );
    }

    #[test]
    fn unknown_sd_alg_is_rejected() {
        for sd_alg in [json!("sha-1"), json!("SHA-256"), json!(256)] {
            let payload = json!({ "_sd_alg": sd_alg }).as_object().unwrap().clone();
            assert!(
                matches!(
                    component_digest_algorithm(&payload),
                    Err(Error::InvalidInput(_))
                ),
                "accepted `_sd_alg` {sd_alg}"
            );
        }
    }

    #[test]
    fn link_binding_mode_reads_the_binding_claim() {
        assert_eq!(
            link_binding_mode(&link_with(json!({"sd_hash": "x"}))),
            Some(ChainBindingMode::SdHash)
        );
        assert_eq!(
            link_binding_mode(&link_with(json!({"issuer_jwt_hash": "x"}))),
            Some(ChainBindingMode::IssuerJwtHash)
        );
        assert_eq!(
            link_binding_mode(&link_with(json!({"sd_hash": "x", "issuer_jwt_hash": "y"}))),
            Some(ChainBindingMode::SdHash)
        );
        assert_eq!(link_binding_mode(&link_with(json!({}))), None);
    }
}
