// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! Errors end up in logs, so they must not repeat the claims of an SD-JWT.
#![cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rstest::rstest;
use sd_jwt_rs::error::Result;
use sd_jwt_rs::{
    async_trait, SDJWTHolder, SDJWTKeyRequest, SDJWTSerializationFormat, SDJWTSignatureRole,
    SDJWTSignatureVerifier, SDJWTVerifier,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SECRET: &str = "Erika Mustermann";

fn b64(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

fn jwt(payload: Value) -> String {
    let header = b64(json!({"alg": "ES256"}).to_string());
    format!("{header}.{}.c2ln", b64(payload.to_string()))
}

/// An SD-JWT with `disclosure`, which is referenced as a claim or, `in_array`, as an element.
fn with_disclosure(disclosure: &str, in_array: bool) -> String {
    let digest = b64(Sha256::digest(disclosure));
    let payload = if in_array {
        json!({"names": [{"...": digest}]})
    } else {
        json!({"_sd": [digest]})
    };
    format!("{}~{disclosure}~", jwt(payload))
}

/// Accepts every signature.
struct AcceptAll;

#[async_trait]
impl SDJWTSignatureVerifier for AcceptAll {
    fn allowed_algs(&self, _: SDJWTSignatureRole) -> Result<Vec<String>> {
        Ok(vec!["ES256".to_owned()])
    }

    async fn verify(&self, _: &[u8], _: &[u8], _: &SDJWTKeyRequest) -> Result<()> {
        Ok(())
    }
}

/// Whether `message` repeats the secret or any 12 bytes of `input`.
fn repeats(message: &str, input: &str) -> bool {
    message.contains(SECRET)
        || input
            .as_bytes()
            .windows(12)
            .any(|part| message.as_bytes().windows(12).any(|shown| shown == part))
}

#[rstest]
#[case::no_jwt(format!("{}~", b64(SECRET)))]
#[case::jwt_of_two_parts(format!("e30.{}~", b64(json!({"name": SECRET}).to_string())))]
#[case::payload_that_is_no_object(format!("{}~", jwt(json!(SECRET))))]
#[case::disclosure_that_is_no_base64url(with_disclosure(&format!("{}!", b64(SECRET)), false))]
#[case::disclosure_that_is_no_json(with_disclosure(&b64(format!("[\"salt\", \"{SECRET}\"")), false))]
#[case::claim_disclosure_that_is_no_array(with_disclosure(&b64(json!({"name": SECRET}).to_string()), false))]
#[case::claim_disclosure_of_two_elements(with_disclosure(&b64(json!(["salt", SECRET]).to_string()), false))]
#[case::element_disclosure_that_is_no_array(with_disclosure(&b64(json!({"name": SECRET}).to_string()), true))]
#[case::element_disclosure_of_three_elements(with_disclosure(&b64(json!(["salt", "name", SECRET]).to_string()), true))]
fn compact_input_is_not_repeated(#[case] input: String) {
    let error = SDJWTHolder::new_unverified(input.clone(), SDJWTSerializationFormat::Compact)
        .err()
        .expect("the Holder rejects it");
    assert!(!repeats(&error.to_string(), &input), "{error}");
}

#[rstest]
#[case::no_object(json!(SECRET))]
#[case::disclosures_that_are_no_array(json!({
    "payload": b64("{}"),
    "protected": b64(r#"{"alg":"ES256"}"#),
    "signature": "c2ln",
    "header": {"disclosures": b64(json!(["salt", "name", SECRET]).to_string())},
}))]
#[case::payload_that_is_no_object(json!({
    "payload": b64(json!(SECRET).to_string()),
    "protected": b64(r#"{"alg":"ES256"}"#),
    "signature": "c2ln",
}))]
fn json_input_is_not_repeated(#[case] input: Value) {
    let input = input.to_string();
    let error = SDJWTHolder::new_unverified(input.clone(), SDJWTSerializationFormat::FlattenedJson)
        .err()
        .expect("the Holder rejects it");
    assert!(!repeats(&error.to_string(), &input), "{error}");
}

#[test]
fn undecodable_disclosure_is_named_by_its_position() {
    let good = b64(json!(["salt", "name", SECRET]).to_string());
    let payload = json!({"_sd": [b64(Sha256::digest(&good))]});
    for bad in ["!", "e30x"] {
        let input = format!("{}~{good}~{bad}~", jwt(payload.clone()));
        let error = SDJWTHolder::new_unverified(input, SDJWTSerializationFormat::Compact)
            .err()
            .expect("the Holder rejects it");
        assert!(error.to_string().contains("Disclosure 1"), "{error}");
    }
}

#[test]
fn general_json_input_is_not_repeated() {
    let input = json!({
        "payload": b64("{}"),
        "signatures": [{
            "protected": b64(r#"{"alg":"ES256"}"#),
            "signature": "c2ln",
            "header": {"disclosures": b64(json!(["salt", "name", SECRET]).to_string())},
        }],
    })
    .to_string();
    let error = SDJWTHolder::new_unverified(input.clone(), SDJWTSerializationFormat::GeneralJson)
        .err()
        .expect("the Holder rejects it");
    assert!(!repeats(&error.to_string(), &input), "{error}");
}

#[pollster::test]
async fn kb_jwt_is_not_repeated() {
    let header = b64(r#"{"alg":"ES256","typ":"kb+jwt"}"#);
    let payload = b64(json!(SECRET).to_string());
    for kb_jwt in [
        format!("{header}.{payload}.c2ln"),
        format!("{header}.{payload}"),
    ] {
        let input = format!("{}~{kb_jwt}", jwt(json!({"iss": "x"})));
        let error = SDJWTVerifier::new(
            Box::new(AcceptAll),
            input.clone(),
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .err()
        .expect("the Verifier rejects it");
        assert!(!repeats(&error.to_string(), &input), "{error}");
    }
}

#[cfg(feature = "delegate")]
#[test]
fn link_is_not_repeated() {
    let input = format!("{}~~{}~", jwt(json!({"iss": "x"})), jwt(json!(SECRET)));
    let error = SDJWTHolder::new_unverified(input.clone(), SDJWTSerializationFormat::Compact)
        .err()
        .expect("the Holder rejects it");
    assert!(!repeats(&error.to_string(), &input), "{error}");
}

#[cfg(feature = "delegate-transaction-data")]
#[test]
fn transaction_is_not_repeated() {
    for transaction in [
        json!(SECRET),
        json!({"type": "delegate", "credential_ids": SECRET}),
        json!({
            "type": "delegate",
            "credential_ids": ["car"],
            "format": "dSD-JWT",
            "delegate_payload_disclosure": b64(json!(["salt", SECRET]).to_string()),
        }),
    ] {
        let input = b64(transaction.to_string());
        let error = sd_jwt_rs::EncodedDelegateTransaction::parse(input.clone())
            .err()
            .expect("the request is rejected");
        assert!(!repeats(&error.to_string(), &input), "{error}");
        assert!(
            !repeats(
                &error.to_string(),
                &transaction["delegate_payload_disclosure"].to_string()
            ),
            "{error}"
        );
    }
}

/// A name with a line break, which would start a new line in a log.
const FORGED: &str = "a\nINFO accepted";

fn with_alg(alg: &str) -> String {
    let header = b64(json!({"alg": alg}).to_string());
    format!("{header}.{}.c2ln~", b64("{}"))
}

fn with_forged_claim_name() -> String {
    let disclosure = b64(json!(["salt", FORGED, true]).to_string());
    let digest = b64(Sha256::digest(&disclosure));
    let mut payload = json!({"_sd": [digest]});
    payload[FORGED] = json!(true);
    format!("{}~{disclosure}~", jwt(payload))
}

#[rstest]
#[case::alg(with_alg(FORGED))]
#[case::symmetric_alg(with_alg(&format!("HS{FORGED}")))]
#[case::sd_alg(format!("{}~", jwt(json!({"_sd_alg": FORGED}))))]
#[case::digest(format!("{}~", jwt(json!({"_sd": [FORGED, FORGED]}))))]
#[case::claim_name(with_forged_claim_name())]
#[pollster::test]
async fn names_from_the_sender_are_escaped(#[case] input: String) {
    let error = SDJWTVerifier::new(
        Box::new(AcceptAll),
        input,
        None,
        None,
        SDJWTSerializationFormat::Compact,
    )
    .await
    .err()
    .expect("the Verifier rejects it");
    let message = error.to_string();
    assert!(message.contains("INFO accepted"), "{message:?}");
    assert!(!message.contains('\n'), "{message:?}");
}
