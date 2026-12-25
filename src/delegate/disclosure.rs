// SPDX-License-Identifier: Apache-2.0

use super::ambiguity::is_ambiguous;
use super::ChainBindingMode;
use crate::disclosure::SDJWTDisclosure;
use crate::error::{Error, Result};
use crate::utils::base64url_decode;
use crate::{SDJWTCommon, SDJWTDigestAlgorithm, DIGEST_ALG_KEY};
use serde_json::{Map, Value};
use std::collections::HashSet;

/// A Delegate Payload Array Disclosure and its nested Disclosures.
#[derive(Clone)]
pub struct DelegateDisclosure {
    pub(super) encoded: String,
    pub(super) disclosures: Vec<String>,
}

impl DelegateDisclosure {
    /// Create a salted Disclosure from a plaintext payload.
    pub fn new(payload: Value) -> Result<Self> {
        if !payload.is_object() {
            return Err(Error::InvalidDelegatePayload(
                "Expected a JSON object".into(),
            ));
        }
        SDJWTCommon::check_for_sd_claim(&payload)
            .map_err(|e| Error::InvalidDelegatePayload(e.to_string()))?;
        let encoded = SDJWTDisclosure::new(None, payload, SDJWTDigestAlgorithm::default()).raw_b64;
        Ok(Self {
            encoded,
            disclosures: vec![],
        })
    }

    /// Preserve the exact encoding. Digest references are checked before signing.
    ///
    /// No object may repeat a member (RFC 7519 §4), as it would be ambiguous what is signed.
    pub fn from_encoded(encoded: String, disclosures: Vec<String>) -> Result<Self> {
        let prepared = Self {
            encoded,
            disclosures,
        };
        prepared.payload()?;
        for raw in &prepared.disclosures {
            decode(raw)?;
        }
        for raw in std::iter::once(&prepared.encoded).chain(&prepared.disclosures) {
            if is_ambiguous(&base64url_decode(raw)?) {
                return Err(Error::InvalidDisclosure(
                    "Delegate Disclosure is ambiguous: an object repeats a member".into(),
                ));
            }
        }
        Ok(prepared)
    }

    pub fn as_str(&self) -> &str {
        &self.encoded
    }

    pub fn disclosures(&self) -> &[String] {
        &self.disclosures
    }

    /// The original payload with digest references intact.
    pub fn payload(&self) -> Result<Value> {
        match decode(&self.encoded)?.as_array().map(Vec::as_slice) {
            Some([Value::String(_), value @ Value::Object(_)]) => Ok(value.clone()),
            _ => Err(Error::InvalidDelegatePayload(
                "Expected [salt, object]".into(),
            )),
        }
    }
}

pub(super) fn decode(raw: &str) -> Result<Value> {
    let value: Value = base64url_decode(raw)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(|| Error::InvalidDisclosure("Cannot decode Delegate Disclosure".into()))?;
    match value.as_array().map(Vec::as_slice) {
        Some([Value::String(_), _]) => Ok(value),
        Some([Value::String(_), Value::String(name), _]) if name != DIGEST_ALG_KEY => Ok(value),
        _ => Err(Error::InvalidDisclosure(
            "Invalid Delegate Disclosure".into(),
        )),
    }
}

/// Which Issuer Disclosures a first delegation forwards.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum ClaimsToForward {
    /// No Disclosure: the chain shows only the claims the Issuer always discloses.
    #[default]
    None,
    /// The Disclosures of these claims, chosen as in [`crate::SDJWTHolder::create_presentation`].
    Selected(Map<String, Value>),
    /// Every Disclosure the Holder has.
    All,
}

/// Options for a new delegation link.
#[derive(Default)]
pub struct DelegationOptions {
    /// First delegation only: which Issuer Disclosures to forward.
    pub claims_to_disclose: ClaimsToForward,
    /// Re-delegation only: Disclosures to remove from the chain.
    pub drop_disclosures: Option<HashSet<String>>,
    pub binding_mode: ChainBindingMode,
    /// Defaults to the preceding component's algorithm.
    pub digest_algorithm: Option<SDJWTDigestAlgorithm>,
}
