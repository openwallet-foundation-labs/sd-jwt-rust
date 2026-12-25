// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! Selects the Disclosures that `claims_to_disclose` asks for.

use crate::error::{Error, Result};
use crate::{DIGEST_ALG_KEY, SD_DIGESTS_KEY, SD_LIST_PREFIX};
use serde_json::{Map, Value};
use std::collections::HashMap;

/// Asks for a claim only if the SD-JWT carries it.
const OPTIONAL_CLAIM_MARKER: &str = "optional";

/// The digests of the Disclosures to present; `disclosures` maps digest to decoded Disclosure,
/// already processed with `payload` as in RFC 9901 §7.1.
pub(crate) fn select_digests<'a>(
    payload: &'a Map<String, Value>,
    disclosures: &'a HashMap<String, Value>,
    claims_to_disclose: &Map<String, Value>,
) -> Result<Vec<&'a str>> {
    let mut selection = Selection {
        disclosures,
        digests: Vec::new(),
        path: Vec::new(),
    };
    selection.select_members(payload, claims_to_disclose)?;
    Ok(selection.digests)
}

/// An object member or array element of the SD-JWT.
#[derive(Clone, Copy)]
struct Claim<'a> {
    value: &'a Value,
    /// `None` if the claim is always disclosed.
    digest: Option<&'a str>,
}

enum Step<'r> {
    Member(&'r str),
    Element(usize),
}

struct Selection<'a, 'r> {
    disclosures: &'a HashMap<String, Value>,
    digests: Vec<&'a str>,
    /// Where the current request is; only formatted for an error.
    path: Vec<Step<'r>>,
}

impl<'a, 'r> Selection<'a, 'r> {
    /// Selects in `object`; returns whether anything asked for is there.
    fn select_members(
        &mut self,
        object: &'a Map<String, Value>,
        requests: &'r Map<String, Value>,
    ) -> Result<bool> {
        let disclosable = self.disclosable_members(object);
        let mut found = false;
        for (name, request) in requests {
            let claim = match object.get(name) {
                // Not claims: a Verifier does not see them.
                Some(_) if name == SD_DIGESTS_KEY || name == DIGEST_ALG_KEY => None,
                Some(value) => Some(Claim {
                    value,
                    digest: None,
                }),
                None => disclosable.get(name.as_str()).copied(),
            };
            self.path.push(Step::Member(name));
            found |= self.select_claim(claim, request)?;
            self.path.pop();
        }
        Ok(found)
    }

    /// Like `select_members` for an array; positions do not count decoy digests.
    fn select_elements(&mut self, array: &'a [Value], requests: &'r [Value]) -> Result<bool> {
        let elements: Vec<Claim> = array.iter().filter_map(|e| self.element(e)).collect();
        let mut found = false;
        for (index, request) in requests.iter().enumerate() {
            self.path.push(Step::Element(index));
            found |= self.select_claim(elements.get(index).copied(), request)?;
            self.path.pop();
        }
        Ok(found)
    }

    /// Selects `claim`, and what `request` asks for in it; returns whether it is asked for and there.
    fn select_claim(&mut self, claim: Option<Claim<'a>>, request: &'r Value) -> Result<bool> {
        let value = claim.map(|claim| claim.value);
        let digest = claim.and_then(|claim| claim.digest);
        let found = match (request, value) {
            (Value::Null, _) => return Ok(false),
            (Value::Bool(false), Some(_)) if digest.is_none() => {
                return Err(Error::InvalidInput(format!(
                    "{:?} is always disclosed, so it cannot be withheld",
                    self.path()
                )))
            }
            (Value::Bool(false), _) => return Ok(false),
            (Value::Bool(true), _) => value.is_some(),
            (Value::String(marker), _) if marker == OPTIONAL_CLAIM_MARKER => value.is_some(),
            (Value::Object(requests), Some(Value::Object(object))) => {
                self.select_members(object, requests)? || is_required(request)
            }
            (Value::Array(requests), Some(Value::Array(array))) => {
                self.select_elements(array, requests)? || is_required(request)
            }
            (Value::Object(_) | Value::Array(_), _) => false,
            (Value::Number(_) | Value::String(_), _) => {
                return Err(Error::InvalidInput(format!(
                    "{:?} in `claims_to_disclose` must be true, false, null, \"optional\", an object or an array",
                    self.path()
                )))
            }
        };
        if found {
            self.digests.extend(digest);
        } else if is_required(request) {
            let path = self.path();
            return Err(match value {
                None => Error::InvalidState(format!("Requested claim {path:?} doesn't exist")),
                Some(_) => Error::InvalidInput(format!(
                    "{path:?} is not an {}",
                    if request.is_object() {
                        "object"
                    } else {
                        "array"
                    }
                )),
            });
        }
        Ok(found)
    }

    /// The path of the current request, such as `address.lines[0]`.
    fn path(&self) -> String {
        let mut path = String::new();
        for step in &self.path {
            match step {
                Step::Member(name) if path.is_empty() => path.push_str(name),
                Step::Member(name) => path.extend([".", name]),
                Step::Element(index) => path.push_str(&format!("[{index}]")),
            }
        }
        path
    }

    fn disclosable_members(&self, object: &'a Map<String, Value>) -> HashMap<&'a str, Claim<'a>> {
        let digests = object.get(SD_DIGESTS_KEY).and_then(Value::as_array);
        digests
            .into_iter()
            .flatten()
            .filter_map(|digest| {
                let digest = digest.as_str()?;
                let disclosure = self.disclosures.get(digest)?;
                let claim = Claim {
                    value: disclosure.get(2)?,
                    digest: Some(digest),
                };
                Some((disclosure.get(1)?.as_str()?, claim))
            })
            .collect()
    }

    /// `None` for a digest without a Disclosure, such as a decoy (RFC 9901 §4.2.5).
    fn element(&self, element: &'a Value) -> Option<Claim<'a>> {
        match element.get(SD_LIST_PREFIX).and_then(Value::as_str) {
            None => Some(Claim {
                value: element,
                digest: None,
            }),
            Some(digest) => Some(Claim {
                value: self.disclosures.get(digest)?.get(1)?,
                digest: Some(digest),
            }),
        }
    }
}

/// Whether the claim must be there: an object or array need not if it only asks for optional claims.
fn is_required(request: &Value) -> bool {
    match request {
        Value::String(marker) => marker != OPTIONAL_CLAIM_MARKER,
        Value::Object(requests) => asks_for_more_than_optional(requests.values()),
        Value::Array(requests) => asks_for_more_than_optional(requests.iter()),
        _ => true,
    }
}

/// Also true if nothing is asked for: then the object or array itself is.
fn asks_for_more_than_optional<'a>(requests: impl Iterator<Item = &'a Value>) -> bool {
    let mut asked = requests
        .filter(|request| !matches!(request, Value::Null | Value::Bool(false)))
        .peekable();
    asked.peek().is_none() || asked.any(is_required)
}

#[cfg(all(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
/// Asks for each claim in `claims`, at every level.
pub(crate) fn all_of(claims: &Value) -> Map<String, Value> {
    fn ask(claim: &Value) -> Value {
        match claim {
            Value::Object(members) => members.iter().map(|(k, v)| (k.clone(), ask(v))).collect(),
            Value::Array(elements) => elements.iter().map(ask).collect(),
            _ => Value::Bool(true),
        }
    }
    ask(claims).as_object().unwrap().clone()
}

#[cfg(all(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
mod tests {
    use super::select_digests;
    use serde_json::{json, Map, Value};
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    /// The time for this many entries in an array with a long name; the shortest of three runs.
    fn selection_time(entries: usize) -> Duration {
        let name = "a".repeat(1_000_000);
        let payload = Map::from_iter([(name.clone(), json!([]))]);
        let requests = Map::from_iter([(name, vec![Value::Null; entries].into())]);
        (0..3)
            .map(|_| {
                let start = Instant::now();
                select_digests(&payload, &HashMap::new(), &requests).unwrap();
                start.elapsed()
            })
            .min()
            .unwrap()
    }

    #[test]
    fn a_long_name_costs_nothing_for_each_entry_inside() {
        let (one, many) = (selection_time(1), selection_time(5_000));
        assert!(many < one * 100, "{many:?} instead of {one:?}");
    }
}
