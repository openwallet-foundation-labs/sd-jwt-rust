// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! Processing of the Disclosures against the Issuer-signed JWT payload
//! (RFC 9901 §7.1 steps 2d to 5), shared by the Holder and the Verifier.

use crate::error::{Error, Result};
use crate::{DIGEST_ALG_KEY, SD_DIGESTS_KEY, SD_LIST_PREFIX};
use log::debug;
use serde_json::{Map, Value};
use std::collections::HashMap;

/// The payload with every referenced Disclosure applied, after the checks of
/// RFC 9901 §7.1 steps 2d to 5, and every digest found; `disclosures` maps
/// digest to decoded Disclosure.
pub(crate) fn process_payload(
    payload: &Map<String, Value>,
    disclosures: &HashMap<String, Value>,
) -> Result<(Value, Vec<String>)> {
    let mut processor = DisclosureProcessor {
        disclosures,
        seen_digests: Vec::new(),
        depth: 0,
        max_depth: usize::MAX,
    };
    let unpacked = processor.process(payload)?;
    Ok((unpacked, processor.seen_digests))
}

/// Like [process_payload] for one Delegate Payload: `disclosures` may hold
/// unreferenced ones, and the nesting depth is limited.
#[cfg(feature = "delegate")]
pub(crate) fn process_delegate_payload(
    payload: &Map<String, Value>,
    disclosures: &HashMap<String, Value>,
) -> Result<(Value, Vec<String>)> {
    let mut processor = DisclosureProcessor {
        disclosures,
        seen_digests: Vec::new(),
        depth: 0,
        max_depth: MAX_DELEGATE_PAYLOAD_DEPTH,
    };
    let unpacked = processor.unpack_disclosed_claims_in_object(payload)?;
    Ok((unpacked, processor.seen_digests))
}

/// The combined nesting depth of a Delegate Payload and its Disclosures.
#[cfg(feature = "delegate")]
const MAX_DELEGATE_PAYLOAD_DEPTH: usize = 128;

struct DisclosureProcessor<'a> {
    disclosures: &'a HashMap<String, Value>,
    seen_digests: Vec<String>,
    depth: usize,
    max_depth: usize,
}

impl DisclosureProcessor<'_> {
    fn process(&mut self, payload: &Map<String, Value>) -> Result<Value> {
        let unpacked = self.unpack_disclosed_claims_in_object(payload)?;

        // RFC 9901 §7.1 step 5: if any presented Disclosure was not
        // referenced by digest value in the Issuer-signed JWT (directly or
        // recursively via other Disclosures), the SD-JWT MUST be rejected.
        // `seen_digests` accumulates every digest encountered during
        // the recursive unpack, so any disclosure whose hash is absent from
        // that list is unreferenced.
        for disclosure_hash in self.disclosures.keys() {
            if !self.seen_digests.contains(disclosure_hash) {
                return Err(Error::InvalidDisclosure(format!(
                    "Disclosure was not referenced by any digest in the SD-JWT: {}",
                    disclosure_hash
                )));
            }
        }

        Ok(unpacked)
    }

    fn validate_salt(salt: &Value) -> Result<()> {
        if !salt.is_string() {
            return Err(Error::InvalidDisclosure(
                "Disclosure salt must be a string".to_string(),
            ));
        }
        Ok(())
    }

    fn unpack_disclosed_claims(&mut self, sd_jwt_claims: &Value) -> Result<Value> {
        self.depth += 1;
        if self.depth >= self.max_depth {
            return Err(Error::InvalidDisclosure(
                "Payload nesting limit exceeded".to_string(),
            ));
        }
        let unpacked = self.unpack_nested_value(sd_jwt_claims)?;
        self.depth -= 1;
        Ok(unpacked)
    }

    fn unpack_nested_value(&mut self, sd_jwt_claims: &Value) -> Result<Value> {
        match sd_jwt_claims {
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                Ok(sd_jwt_claims.to_owned())
            }
            Value::Array(arr) => self.unpack_disclosed_claims_in_array(arr),
            // The root enters unpack_disclosed_claims_in_object directly.
            // Every object here is nested, including values from Disclosures.
            Value::Object(obj) if obj.contains_key(DIGEST_ALG_KEY) => {
                Err(Error::DataFieldMismatch(format!(
                    "`{DIGEST_ALG_KEY}` is only allowed at the top level of the SD-JWT payload"
                )))
            }
            Value::Object(obj) => self.unpack_disclosed_claims_in_object(obj),
        }
    }

    fn unpack_disclosed_claims_in_array(&mut self, arr: &Vec<Value>) -> Result<Value> {
        let mut claims = vec![];
        for value in arr {
            match value {
                // case for SD objects in arrays
                Value::Object(obj) if obj.contains_key(SD_LIST_PREFIX) => {
                    if obj.len() > 1 {
                        return Err(Error::InvalidDisclosure(
                            "Disclosed claim object in an array maust contain only one key"
                                .to_string(),
                        ));
                    }

                    let digest = obj.get(SD_LIST_PREFIX).unwrap();
                    let disclosed_claim = self.unpack_from_digest(digest)?;
                    if let Some(disclosed_claim) = disclosed_claim {
                        claims.push(disclosed_claim);
                    }
                }
                _ => {
                    let claim = self.unpack_disclosed_claims(value)?;
                    claims.push(claim);
                }
            }
        }
        Ok(Value::Array(claims))
    }

    fn unpack_disclosed_claims_in_object(
        &mut self,
        nested_sd_jwt_claims: &Map<String, Value>,
    ) -> Result<Value> {
        let mut disclosed_claims: Map<String, Value> = serde_json::Map::new();

        for (key, value) in nested_sd_jwt_claims {
            if key != SD_DIGESTS_KEY && key != DIGEST_ALG_KEY {
                disclosed_claims.insert(key.to_owned(), self.unpack_disclosed_claims(value)?);
            }
        }

        if let Some(sd) = nested_sd_jwt_claims.get(SD_DIGESTS_KEY) {
            let digest_of_disclosures = sd.as_array().ok_or_else(|| {
                Error::InvalidDisclosure("`_sd` must be an array of digest strings".to_string())
            })?;
            self.unpack_from_digests(&mut disclosed_claims, digest_of_disclosures)?;
        }

        Ok(Value::Object(disclosed_claims))
    }

    fn unpack_from_digests(
        &mut self,
        pre_output: &mut Map<String, Value>,
        digests_of_disclosures: &Vec<Value>,
    ) -> Result<()> {
        for digest in digests_of_disclosures {
            let digest = digest
                .as_str()
                .ok_or(Error::ConversionError("str".to_string()))?;
            if self.seen_digests.contains(&digest.to_string()) {
                return Err(Error::DuplicateDigestError(digest.to_string()));
            }
            self.seen_digests.push(digest.to_string());

            if let Some(value_for_digest) = self.disclosures.get(digest) {
                let disclosure =
                    value_for_digest
                        .as_array()
                        .ok_or(Error::InvalidArrayDisclosureObject(
                            value_for_digest.to_string(),
                        ))?;
                if disclosure.len() != 3 {
                    return Err(Error::InvalidDisclosure(format!(
                        "Object-property Disclosure must be a 3-element array [salt, name, value]: {}",
                        value_for_digest
                    )));
                }
                Self::validate_salt(&disclosure[0])?;
                let key = disclosure[1]
                    .as_str()
                    .ok_or(Error::ConversionError("str".to_string()))?
                    .to_owned();
                if key == SD_DIGESTS_KEY || key == SD_LIST_PREFIX || key == DIGEST_ALG_KEY {
                    return Err(Error::InvalidDisclosure(format!(
                        "Disclosure claim name must not be `_sd`, `...`, or `_sd_alg`: {}",
                        key
                    )));
                }
                let value = disclosure[2].clone();
                if pre_output.contains_key(&key) {
                    return Err(Error::DuplicateKeyError(key.to_string()));
                }
                let unpacked_value = self.unpack_disclosed_claims(&value)?;
                pre_output.insert(key, unpacked_value);
            } else {
                debug!("Digest {:?} skipped as decoy", digest)
            }
        }

        Ok(())
    }

    fn unpack_from_digest(&mut self, digest: &Value) -> Result<Option<Value>> {
        let digest = digest
            .as_str()
            .ok_or(Error::ConversionError("str".to_string()))?;
        if self.seen_digests.contains(&digest.to_string()) {
            return Err(Error::DuplicateDigestError(digest.to_string()));
        }
        self.seen_digests.push(digest.to_string());

        if let Some(value_for_digest) = self.disclosures.get(digest) {
            let disclosure =
                value_for_digest
                    .as_array()
                    .ok_or(Error::InvalidArrayDisclosureObject(
                        value_for_digest.to_string(),
                    ))?;
            if disclosure.len() != 2 {
                return Err(Error::InvalidArrayDisclosureObject(format!(
                    "Array-element Disclosure must be a 2-element array [salt, value]: {}",
                    value_for_digest
                )));
            }

            Self::validate_salt(&disclosure[0])?;
            let value = disclosure[1].clone();
            let unpacked_value = self.unpack_disclosed_claims(&value)?;
            return Ok(Some(unpacked_value));
        } else {
            debug!("Digest {:?} skipped as decoy", digest)
        }

        Ok(None)
    }
}
