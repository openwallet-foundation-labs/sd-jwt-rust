// SPDX-License-Identifier: Apache-2.0

//! OpenID4VP delegation transactions (Delegate SD-JWT §7.1).

use super::{
    component_digest_algorithm, link_binds_a_key, ChainLink, DelegateDisclosure, LinkAlternatives,
};
use crate::error::{Error, Result};
use crate::utils::{base64url_decode, base64url_encode};
use crate::{
    SDJWTDigestAlgorithm as Algorithm, DELEGATE_PAYLOAD_KEY, KB_SD_JWT_KB_TYP_HEADER,
    MAX_DELEGATE_ALTERNATIVES,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DelegateFormat {
    #[serde(rename = "dSD-JWT")]
    DsdJwt,
    #[serde(rename = "dSD-JWT+KB")]
    DsdJwtKb,
}

#[derive(Clone, Serialize, Deserialize)]
enum Kind {
    #[serde(rename = "delegate")]
    Delegate,
}

// Omitted arrays are optional, explicit null is malformed.
fn strings<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Vec<String>>, D::Error> {
    Vec::<String>::deserialize(d).map(Some)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateTransactionData {
    #[serde(rename = "type")]
    kind: Kind,
    pub credential_ids: Vec<String>,
    pub format: DelegateFormat,
    pub delegate_payload_disclosure: String,
    #[serde(
        default,
        deserialize_with = "strings",
        skip_serializing_if = "Option::is_none"
    )]
    pub delegate_disclosures: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "strings",
        skip_serializing_if = "Option::is_none"
    )]
    pub transaction_data_hashes_alg: Option<Vec<String>>,
}

fn invalid(message: &str) -> Error {
    Error::InvalidInput(format!("Invalid delegation transaction: {message}"))
}

fn mismatch(reason: impl Into<String>) -> Error {
    Error::TransactionMismatch(reason.into())
}

/// The error for a request that no algorithm of `tried` fits; a common reason is returned unchanged.
fn refusal(mut tried: Vec<(Algorithm, Error)>) -> Error {
    let reasons: Vec<String> = tried.iter().map(|(_, e)| e.to_string()).collect();
    if reasons.is_empty() {
        return invalid("no common hash algorithm");
    }
    if reasons.iter().all(|reason| *reason == reasons[0]) {
        return tried.swap_remove(0).1;
    }
    let named: Vec<String> = tried
        .iter()
        .zip(&reasons)
        .map(|((algorithm, _), reason)| format!("{}: {reason}", algorithm.name()))
        .collect();
    invalid(&named.join("; "))
}

impl DelegateTransactionData {
    pub fn new(
        credential_ids: Vec<String>,
        format: DelegateFormat,
        disclosure: DelegateDisclosure,
    ) -> Result<Self> {
        let data = Self {
            kind: Kind::Delegate,
            credential_ids,
            format,
            delegate_payload_disclosure: disclosure.encoded,
            delegate_disclosures: (!disclosure.disclosures.is_empty())
                .then_some(disclosure.disclosures),
            transaction_data_hashes_alg: None,
        };
        data.validate()?;
        Ok(data)
    }

    pub fn with_hash_algorithms(mut self, algorithms: Vec<String>) -> Result<Self> {
        self.transaction_data_hashes_alg = Some(algorithms);
        self.validate()?;
        Ok(self)
    }

    pub fn disclosure(&self) -> Result<DelegateDisclosure> {
        DelegateDisclosure::from_encoded(
            self.delegate_payload_disclosure.clone(),
            self.delegate_disclosures.clone().unwrap_or_default(),
        )
    }

    /// Checks each field on its own; whether the transaction can be signed is checked when it is encoded.
    pub fn validate(&self) -> Result<()> {
        if self.credential_ids.is_empty() || self.credential_ids.iter().any(String::is_empty) {
            return Err(invalid("missing credential IDs"));
        }
        if self
            .transaction_data_hashes_alg
            .as_ref()
            .is_some_and(|a| a.is_empty() || a.iter().any(String::is_empty))
        {
            return Err(invalid("empty hash algorithm list or name"));
        }
        self.disclosure()?;
        Ok(())
    }

    /// Fails if [`crate::SDJWTHolder`] could not sign the transaction.
    pub fn encode(&self) -> Result<EncodedDelegateTransaction> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| invalid("cannot serialize"))?;
        EncodedDelegateTransaction {
            encoded: base64url_encode(&bytes),
            transaction: self.clone(),
        }
        .if_signable()
    }

    fn allows(&self, algorithm: Algorithm) -> bool {
        match &self.transaction_data_hashes_alg {
            Some(names) => names.iter().any(|name| name == algorithm.name()),
            None => algorithm == Algorithm::Sha256,
        }
    }
}

/// The original string is the hash input, including any JSON formatting.
#[derive(Clone)]
pub struct EncodedDelegateTransaction {
    encoded: String,
    transaction: DelegateTransactionData,
}

impl EncodedDelegateTransaction {
    /// Fails if the transaction is malformed or [`crate::SDJWTHolder`] could not sign it, for example
    /// because a nested Disclosure is missing.
    pub fn parse(encoded: impl Into<String>) -> Result<Self> {
        let encoded = encoded.into();
        let bytes = base64url_decode(&encoded).map_err(|_| invalid("invalid base64url"))?;
        // Serde also accepts positional arrays for structs. Keep duplicate field checks.
        if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return Err(invalid("expected a JSON object"));
        }
        let transaction: DelegateTransactionData =
            serde_json::from_slice(&bytes).map_err(|_| invalid("invalid transaction object"))?;
        transaction.validate()?;
        Self {
            encoded,
            transaction,
        }
        .if_signable()
    }

    /// Prepares a request for this transaction alone, as signing would.
    fn if_signable(self) -> Result<Self> {
        let request = DelegateTransactionRequest {
            credential_id: self.transaction.credential_ids[0].clone(),
            transactions: vec![self.clone()],
            transaction_hashing: TransactionHashing::Disabled,
        };
        request.prepare(None)?;
        Ok(self)
    }

    pub fn as_str(&self) -> &str {
        &self.encoded
    }
    pub fn transaction(&self) -> &DelegateTransactionData {
        &self.transaction
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TransactionHashing {
    #[default]
    Disabled,
    /// OpenID4VP 1.0 Appendix B.3.3.1.
    OpenId4Vp,
}

/// The transactions for one OpenID4VP credential query.
#[derive(Clone)]
pub struct DelegateTransactionRequest {
    pub credential_id: String,
    pub transactions: Vec<EncodedDelegateTransaction>,
    pub transaction_hashing: TransactionHashing,
}

impl DelegateTransactionRequest {
    /// The payloads the Holder would delegate, one per transaction, with nested Disclosures resolved.
    ///
    /// Fails if the request is invalid and could not be signed.
    pub fn delegate_payloads(&self) -> Result<Vec<Map<String, Value>>> {
        Ok(self.prepare(None)?.1.payloads)
    }

    fn allowed(&self, algorithm: Algorithm) -> bool {
        self.transactions
            .iter()
            .all(|t| t.transaction.allows(algorithm))
    }

    fn alternatives(&self, algorithm: Algorithm) -> Result<LinkAlternatives> {
        if self.transactions.is_empty() || self.transactions.len() > MAX_DELEGATE_ALTERNATIVES {
            return Err(invalid("invalid transaction count"));
        }
        let mut disclosures = Vec::new();
        for t in &self.transactions {
            if !t.transaction.credential_ids.contains(&self.credential_id) {
                return Err(invalid("credential ID mismatch"));
            }
            disclosures.push(t.transaction.disclosure()?);
        }
        let alternatives = super::build_alternatives(disclosures, algorithm, true)?;
        if self.requires_key_binding() && alternatives.typ != KB_SD_JWT_KB_TYP_HEADER {
            return Err(invalid("format does not match key binding"));
        }
        Ok(alternatives)
    }

    /// Draft §6 allows either `typ` on the last link of a dSD-JWT, only `kb-sd-jwt+kb` for dSD-JWT+KB.
    fn requires_key_binding(&self) -> bool {
        self.transactions
            .iter()
            .any(|t| t.transaction.format == DelegateFormat::DsdJwtKb)
    }

    fn hashes(&self, algorithm: Algorithm) -> Vec<String> {
        self.transactions
            .iter()
            .map(|t| algorithm.base64_hash(t.encoded.as_bytes()))
            .collect()
    }

    fn hashes_match(&self, algorithm: Algorithm, received: &[Value]) -> bool {
        if received.len() != self.transactions.len() {
            return false;
        }
        let Some(mut actual) = received
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        let mut expected = self.hashes(algorithm);
        // Sorting preserves multiplicity without requiring request order.
        actual.sort_unstable();
        expected.sort_unstable();
        actual == expected
    }

    fn advertised(&self) -> bool {
        self.transactions
            .iter()
            .any(|t| t.transaction.transaction_data_hashes_alg.is_some())
    }

    pub(crate) fn prepare(
        &self,
        choice: Option<Algorithm>,
    ) -> Result<(Algorithm, LinkAlternatives, Map<String, Value>)> {
        let mut tried = Vec::new();
        // Nested digests may match only one of the allowed algorithms.
        for alg in [Algorithm::Sha256, Algorithm::Sha384, Algorithm::Sha512] {
            if choice.is_some_and(|selected| selected != alg) || !self.allowed(alg) {
                continue;
            }
            match self.alternatives(alg) {
                Err(e) => tried.push((alg, e)),
                Ok(alternatives) => {
                    let mut claims = Map::new();
                    if self.transaction_hashing == TransactionHashing::OpenId4Vp {
                        claims.insert("transaction_data_hashes".into(), self.hashes(alg).into());
                        if self.advertised() {
                            claims.insert("transaction_data_hashes_alg".into(), alg.name().into());
                        }
                    }
                    return Ok((alg, alternatives, claims));
                }
            }
        }
        Err(refusal(tried))
    }

    /// Matches the verified `n`-th link to this request, whose own mistakes are not a mismatch.
    pub(crate) fn check_link(&self, n: usize, link: &ChainLink) -> Result<()> {
        let digest_algorithm = component_digest_algorithm(&link.payload)?;
        self.prepare(None).map_err(|e| match e {
            Error::InvalidInput(_) => e,
            e => invalid(&e.to_string()),
        })?;
        if !self.allowed(digest_algorithm) {
            return Err(mismatch("the request does not allow its `_sd_alg`"));
        }
        let expected = self
            .alternatives(digest_algorithm)
            .map_err(|e| mismatch(format!("the request does not fit its `_sd_alg`: {e}")))?;
        let stubs = link
            .payload
            .get(DELEGATE_PAYLOAD_KEY)
            .and_then(Value::as_array)
            .ok_or_else(|| mismatch("missing alternatives"))?;
        if (self.requires_key_binding() && !link_binds_a_key(n, link)?)
            || !expected.stubs.iter().all(|stub| stubs.contains(stub))
            || link.disclosures.len() != expected.disclosures.len()
            || !expected
                .disclosures
                .iter()
                .all(|raw| link.disclosures.contains(raw))
        {
            return Err(mismatch("other Delegate Payloads, or none bound to a key"));
        }
        if self.transaction_hashing == TransactionHashing::OpenId4Vp {
            let algorithm = match link.payload.get("transaction_data_hashes_alg") {
                Some(Value::String(name)) => Algorithm::from_name(name).ok(),
                None if !self.advertised() => Some(Algorithm::Sha256),
                _ => None,
            }
            .ok_or_else(|| mismatch("missing or invalid `transaction_data_hashes_alg`"))?;
            let hashes = link
                .payload
                .get("transaction_data_hashes")
                .and_then(Value::as_array)
                .ok_or_else(|| mismatch("missing or invalid `transaction_data_hashes`"))?;
            if !self.allowed(algorithm) {
                return Err(mismatch(
                    "the request does not allow its `transaction_data_hashes_alg`",
                ));
            }
            if !self.hashes_match(algorithm, hashes) {
                return Err(mismatch("other `transaction_data_hashes`"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reject_invalid_transaction_fields() {
        let data = json!({"type":"delegate","format":"dSD-JWT","credential_ids":["car"],"delegate_payload_disclosure":base64url_encode(br#"["s",{}]"#)});
        let parse = |v: &Value| {
            EncodedDelegateTransaction::parse(base64url_encode(v.to_string().as_bytes()))
        };
        assert!(parse(&data).is_ok());
        for (key, value) in [
            ("unknown", json!(true)),
            ("type", json!("other")),
            ("format", json!("sd-jwt")),
            ("credential_ids", json!([])),
            ("delegate_payload_disclosure", json!("!")),
            ("delegate_disclosures", Value::Null),
            ("transaction_data_hashes_alg", json!([])),
        ] {
            let mut invalid = data.clone();
            invalid[key] = value;
            assert!(parse(&invalid).is_err(), "{key}");
        }
    }

    #[test]
    fn transaction_requires_an_object_with_unique_fields() {
        let disclosure = base64url_encode(br#"["s",{}]"#);
        let array = json!(["delegate", ["car"], "dSD-JWT", disclosure, [], ["sha-256"]]);
        let duplicate = format!(
            r#"{{"type":"delegate","type":"delegate","credential_ids":["car"],"format":"dSD-JWT","delegate_payload_disclosure":"{disclosure}"}}"#
        );
        for raw in ["null", "42", &duplicate, &array.to_string()] {
            assert!(
                EncodedDelegateTransaction::parse(base64url_encode(raw.as_bytes())).is_err(),
                "{raw}"
            );
        }
    }

    #[test]
    fn require_compatible_format_and_algorithm() {
        let data = DelegateTransactionData::new(
            vec!["id".into()],
            DelegateFormat::DsdJwt,
            DelegateDisclosure::new(json!({})).unwrap(),
        )
        .unwrap();
        let mut request = DelegateTransactionRequest {
            credential_id: "id".into(),
            transactions: vec![data.encode().unwrap()],
            transaction_hashing: TransactionHashing::OpenId4Vp,
        };
        assert!(request.prepare(Some(Algorithm::Sha512)).is_err());
        let mut wrong = data.clone();
        wrong.format = DelegateFormat::DsdJwtKb;
        assert!(wrong.encode().is_err());
        request.transactions[0] = data
            .with_hash_algorithms(vec!["unknown".into(), "sha-512".into()])
            .unwrap()
            .encode()
            .unwrap();
        assert_eq!(request.prepare(None).unwrap().0, Algorithm::Sha512);
        let second = DelegateTransactionData::new(
            vec!["id".into()],
            DelegateFormat::DsdJwt,
            DelegateDisclosure::new(json!({"scope":"read"})).unwrap(),
        )
        .unwrap();
        request.transactions.push(second.encode().unwrap());
        assert!(request.prepare(None).is_err());
    }
}
