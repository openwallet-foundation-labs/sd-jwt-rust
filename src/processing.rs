// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! Processing of the Disclosures against the Issuer-signed JWT payload
//! (RFC 9901 §7.1 steps 2d to 5), shared by the Holder and the Verifier.

use crate::error::{Error, Result};
use crate::{DIGEST_ALG_KEY, SD_DIGESTS_KEY, SD_LIST_PREFIX};
use log::debug;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

/// The payload with every referenced Disclosure applied, after the checks of
/// RFC 9901 §7.1 steps 2d to 5; `disclosures` maps digest to decoded Disclosure.
pub(crate) fn process_payload(
    payload: &Map<String, Value>,
    disclosures: &HashMap<String, Value>,
) -> Result<Value> {
    DisclosureProcessor {
        disclosures,
        seen_digests: HashSet::new(),
        depth: 0,
    }
    .process(payload)
}

/// Like [process_payload] for one Delegate Payload, with every digest found:
/// `disclosures` may hold unreferenced ones.
#[cfg(feature = "delegate")]
pub(crate) fn process_delegate_payload(
    payload: &Map<String, Value>,
    disclosures: &HashMap<String, Value>,
) -> Result<(Value, HashSet<String>)> {
    let mut processor = DisclosureProcessor {
        disclosures,
        seen_digests: HashSet::new(),
        depth: 0,
    };
    let unpacked = processor.unpack_disclosed_claims_in_object(payload)?;
    Ok((unpacked, processor.seen_digests))
}

/// The combined nesting depth of a payload and its Disclosures; one JSON text cannot exceed it.
const MAX_NESTING_DEPTH: usize = 128;

struct DisclosureProcessor<'a> {
    disclosures: &'a HashMap<String, Value>,
    seen_digests: HashSet<String>,
    depth: usize,
}

impl DisclosureProcessor<'_> {
    fn process(&mut self, payload: &Map<String, Value>) -> Result<Value> {
        let unpacked = self.unpack_disclosed_claims_in_object(payload)?;

        // RFC 9901 §7.1 step 5: if any presented Disclosure was not
        // referenced by digest value in the Issuer-signed JWT (directly or
        // recursively via other Disclosures), the SD-JWT MUST be rejected.
        // `seen_digests` accumulates every digest encountered during
        // the recursive unpack, so any disclosure whose hash is absent from
        // that set is unreferenced.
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
        if self.depth >= MAX_NESTING_DEPTH {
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
                            "Disclosed claim object in an array must contain only one key"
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
            if !self.seen_digests.insert(digest.to_string()) {
                return Err(Error::DuplicateDigestError(digest.to_string()));
            }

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
        if !self.seen_digests.insert(digest.to_string()) {
            return Err(Error::DuplicateDigestError(digest.to_string()));
        }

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

#[cfg(all(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
mod tests {
    use super::process_payload;
    use rstest::rstest;
    use serde_json::{json, Map, Value};
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    type Input = (Map<String, Value>, HashMap<String, Value>);

    /// A payload with `count` digests in `_sd`, and their Disclosures.
    fn properties(count: usize) -> Input {
        let digests: Vec<String> = (0..count).map(|i| format!("{i:043}")).collect();
        let disclosures = digests
            .iter()
            .map(|digest| (digest.clone(), json!(["salt", digest, true])))
            .collect();
        let payload = Map::from_iter([("_sd".to_owned(), json!(digests))]);
        (payload, disclosures)
    }

    /// A payload with `count` digests in an array, and their Disclosures.
    fn elements(count: usize) -> Input {
        let digests: Vec<String> = (0..count).map(|i| format!("{i:043}")).collect();
        let disclosures = digests
            .iter()
            .map(|digest| (digest.clone(), json!(["salt", true])))
            .collect();
        let stubs: Vec<Value> = digests.iter().map(|d| json!({ "...": d })).collect();
        let payload = Map::from_iter([("list".to_owned(), json!(stubs))]);
        (payload, disclosures)
    }

    /// The shortest of three runs, so that other work on the machine counts less.
    fn processing_time(inputs: &[Input]) -> Duration {
        (0..3)
            .map(|_| {
                let start = Instant::now();
                for (payload, disclosures) in inputs {
                    process_payload(payload, disclosures).unwrap();
                }
                start.elapsed()
            })
            .min()
            .unwrap()
    }

    #[rstest]
    #[case::object_properties(properties)]
    #[case::array_elements(elements)]
    fn processing_time_is_linear_in_the_number_of_digests(#[case] input: fn(usize) -> Input) {
        let one_large = processing_time(&[input(10_000)]);
        let many_small = processing_time(&(0..100).map(|_| input(100)).collect::<Vec<_>>());
        assert!(
            one_large < many_small * 5,
            "10,000 digests at once took {one_large:?}, in 100 payloads {many_small:?}"
        );
    }
}
