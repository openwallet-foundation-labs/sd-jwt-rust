// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! The synchronous API in `sd_jwt_rs::sync`.

#![cfg(all(
    feature = "sync",
    not(all(target_arch = "wasm32", target_os = "unknown"))
))]

use crate::utils::fixtures::{
    HOLDER_JWK_KEY, HOLDER_KEY, ISSUER_KEY, ISSUER_KEY_2, ISSUER_PUBLIC_KEY, ISSUER_PUBLIC_KEY_2,
};
use jsonwebtoken::{DecodingKey, EncodingKey};
use rstest::rstest;
use sd_jwt_rs::error::{Error, Result};
use sd_jwt_rs::issuer::ClaimsForSelectiveDisclosureStrategy;
use sd_jwt_rs::sync::{
    SDJWTHolder, SDJWTIssuer, SDJWTSignatureVerifier, SDJWTSigner, SDJWTVerifier,
};
use sd_jwt_rs::{
    KbJwtIatWindow, SDJWTKeyRequest, SDJWTKeyWithAlg, SDJWTSerializationFormat,
    SDJWTSignaturePolicy, SDJWTSignatureRole, SDJWTSignatureVerifierBuiltin, SDJWTSignerBuiltin,
    SDJWTSignerHeader, SDJWTVerifierOptions, DEFAULT_SIGNING_ALG,
};
use serde_json::{json, Map, Value};
use std::time::Duration;

mod utils;

const K1: &str = "issuer-key-1";
const K2: &str = "issuer-key-2";
const ALGS: &[&str] = &[DEFAULT_SIGNING_ALG];
const AUD: &str = "https://verifier.example.org";
const NONCE: &str = "1234567890";
const COMPACT: SDJWTSerializationFormat = SDJWTSerializationFormat::Compact;

fn signer(pem: &str, kid: Option<&str>) -> Box<dyn SDJWTSigner> {
    let signer = SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(
        EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
        DEFAULT_SIGNING_ALG,
    ))
    .unwrap();
    Box::new(match kid {
        Some(kid) => signer.with_kid(kid),
        None => signer,
    })
}

fn verifier(kids: &[&str]) -> Box<dyn SDJWTSignatureVerifier> {
    let mut verifier = SDJWTSignatureVerifierBuiltin::new(ALGS, Some(ALGS));
    for kid in kids {
        let pem = match *kid {
            K1 => ISSUER_PUBLIC_KEY,
            K2 => ISSUER_PUBLIC_KEY_2,
            _ => unreachable!(),
        };
        verifier = verifier
            .with_issuer_verifying_key_for_kid(
                kid,
                SDJWTKeyWithAlg::new(
                    DecodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
                    DEFAULT_SIGNING_ALG,
                ),
            )
            .unwrap();
    }
    Box::new(verifier)
}

/// A signer whose key store is unavailable.
struct FailingSigner;

impl SDJWTSigner for FailingSigner {
    fn header(&self) -> Result<SDJWTSignerHeader> {
        Ok(SDJWTSignerHeader::new(DEFAULT_SIGNING_ALG))
    }

    fn sign(&self, _: &[u8]) -> Result<Vec<u8>> {
        Err(Error::KeyNotFound("keystore unavailable".to_owned()))
    }
}

/// A signature verifier whose key store is unavailable.
struct FailingVerifier;

impl SDJWTSignatureVerifier for FailingVerifier {
    fn allowed_algs(&self, _: SDJWTSignatureRole) -> Result<Vec<String>> {
        Ok(vec![DEFAULT_SIGNING_ALG.to_owned()])
    }

    fn verify(&self, _: &[u8], _: &[u8], _: &SDJWTKeyRequest) -> Result<()> {
        Err(Error::KeyNotFound("verifier unavailable".to_owned()))
    }
}

fn claims() -> Value {
    json!({
        "iss": "https://issuer.example.com",
        "exp": 1883000000,
        "given_name": "John",
        "family_name": "Doe"
    })
}

fn given_name_only() -> Map<String, Value> {
    json!({"given_name": true}).as_object().unwrap().clone()
}

fn issue(signer: Box<dyn SDJWTSigner>, format: SDJWTSerializationFormat) -> Result<String> {
    SDJWTIssuer::new(signer).issue_sd_jwt(
        claims(),
        ClaimsForSelectiveDisclosureStrategy::TopLevel,
        Some(serde_json::from_str(HOLDER_JWK_KEY).unwrap()),
        false,
        format,
    )
}

fn issued_by_k1(format: SDJWTSerializationFormat) -> String {
    issue(signer(ISSUER_KEY, Some(K1)), format).unwrap()
}

/// Presents `given_name` with a Key Binding JWT.
fn present(sd_jwt: String, kids: &[&str], format: SDJWTSerializationFormat) -> String {
    SDJWTHolder::new(
        verifier(kids),
        Some(signer(HOLDER_KEY, None)),
        sd_jwt,
        format,
    )
    .unwrap()
    .create_presentation(
        given_name_only(),
        Some(NONCE.to_owned()),
        Some(AUD.to_owned()),
    )
    .unwrap()
}

fn verify(
    kids: &[&str],
    presentation: String,
    format: SDJWTSerializationFormat,
    options: SDJWTVerifierOptions,
) -> Result<Value> {
    SDJWTVerifier::new_with_options(
        verifier(kids),
        presentation,
        Some(AUD.to_owned()),
        Some(NONCE.to_owned()),
        format,
        options,
    )
    .map(|verifier| verifier.verified_claims)
}

fn assert_err_contains<T>(result: Result<T>, needle: &str) {
    match result {
        Ok(_) => panic!("expected an error containing {needle:?}"),
        Err(err) => assert!(err.to_string().contains(needle), "got: {err}"),
    }
}

#[rstest]
fn round_trip_with_key_binding(
    #[values(
        SDJWTSerializationFormat::Compact,
        SDJWTSerializationFormat::FlattenedJson,
        SDJWTSerializationFormat::GeneralJson
    )]
    format: SDJWTSerializationFormat,
) {
    let presentation = present(issued_by_k1(format.clone()), &[K1], format.clone());

    let verified = verify(&[K1], presentation, format, Default::default()).unwrap();

    assert_eq!(verified["given_name"], "John");
    assert_eq!(verified["iss"], "https://issuer.example.com");
    assert!(verified.get("family_name").is_none());
}

#[test]
fn issuer_builders_apply() {
    let sd_jwt = SDJWTIssuer::new(signer(ISSUER_KEY, Some(K1)))
        .with_typ("example+sd-jwt")
        .with_digest_algorithm(sd_jwt_rs::SDJWTDigestAlgorithm::Sha384)
        .with_selectively_disclosable_iat()
        .issue_sd_jwt(
            json!({"iss": "https://issuer.example.com", "iat": 1683000000, "sub": "user-1"}),
            ClaimsForSelectiveDisclosureStrategy::AllLevels,
            None,
            false,
            COMPACT,
        )
        .unwrap();

    let decode = |segment: &str| -> Value {
        serde_json::from_slice(&sd_jwt_rs::utils::base64url_decode(segment).unwrap()).unwrap()
    };
    let issuer_jwt = sd_jwt.split('~').next().unwrap();
    let mut segments = issuer_jwt.split('.');
    assert_eq!(decode(segments.next().unwrap())["typ"], "example+sd-jwt");
    let payload = decode(segments.next().unwrap());
    assert_eq!(payload["_sd_alg"], "sha-384");
    assert!(payload.get("iat").is_none());
}

#[test]
fn issuer_propagates_signer_error() {
    assert_err_contains(
        issue(Box::new(FailingSigner), COMPACT),
        "keystore unavailable",
    );
}

#[test]
fn add_signature_co_signs_and_policies_apply() {
    let format = SDJWTSerializationFormat::GeneralJson;
    let co_signed = SDJWTIssuer::new(signer(ISSUER_KEY_2, Some(K2)))
        .add_signature(&issued_by_k1(format.clone()))
        .unwrap();
    let presentation = present(co_signed, &[K1, K2], format.clone());

    let all = Default::default();
    assert!(verify(&[K1, K2], presentation.clone(), format.clone(), all).is_ok());
    let all = Default::default();
    assert_err_contains(verify(&[K1], presentation.clone(), format.clone(), all), K2);
    let any = SDJWTVerifierOptions::default().with_signature_policy(SDJWTSignaturePolicy::Any);
    assert!(verify(&[K2], presentation.clone(), format.clone(), any).is_ok());

    let with_policy = SDJWTVerifier::new_with_options(
        verifier(&[K1]),
        presentation,
        Some(AUD.to_owned()),
        Some(NONCE.to_owned()),
        format,
        SDJWTVerifierOptions::default().with_signature_policy(SDJWTSignaturePolicy::Any),
    );
    assert!(with_policy.is_ok());
}

#[test]
fn add_signature_propagates_signer_error() {
    let sd_jwt = issued_by_k1(SDJWTSerializationFormat::GeneralJson);

    let result = SDJWTIssuer::new(Box::new(FailingSigner)).add_signature(&sd_jwt);

    assert_err_contains(result, "keystore unavailable");
}

#[test]
fn holder_propagates_verifier_error() {
    let result = SDJWTHolder::new(
        Box::new(FailingVerifier),
        None,
        issued_by_k1(COMPACT),
        COMPACT,
    );

    assert_err_contains(result.map(|_| ()), "verifier unavailable");
}

#[test]
fn holder_new_with_policy_accepts_one_known_key() {
    let format = SDJWTSerializationFormat::GeneralJson;
    let co_signed = SDJWTIssuer::new(signer(ISSUER_KEY_2, Some(K2)))
        .add_signature(&issued_by_k1(format.clone()))
        .unwrap();

    let all = SDJWTHolder::new(verifier(&[K1]), None, co_signed.clone(), format.clone());
    assert!(all.is_err());
    let any = SDJWTHolder::new_with_policy(
        verifier(&[K1]),
        None,
        co_signed,
        format,
        SDJWTSignaturePolicy::Any,
    );
    assert!(any.is_ok());
}

#[test]
fn holder_new_unverified_presents_without_key_binding() {
    let presentation = SDJWTHolder::new_unverified(issued_by_k1(COMPACT), COMPACT)
        .unwrap()
        .create_presentation(given_name_only(), None, None)
        .unwrap();

    let verified = SDJWTVerifier::new(verifier(&[K1]), presentation, None, None, COMPACT)
        .unwrap()
        .verified_claims;
    assert_eq!(verified["given_name"], "John");
}

fn present_with_kb_signer(kb_signer: Option<Box<dyn SDJWTSigner>>) -> Result<String> {
    SDJWTHolder::new(verifier(&[K1]), kb_signer, issued_by_k1(COMPACT), COMPACT)?
        .create_presentation(
            given_name_only(),
            Some(NONCE.to_owned()),
            Some(AUD.to_owned()),
        )
}

#[test]
fn holder_propagates_kb_signer_error() {
    assert_err_contains(
        present_with_kb_signer(Some(Box::new(FailingSigner))),
        "keystore unavailable",
    );
}

#[test]
fn holder_requires_a_kb_signer_for_key_binding() {
    assert_err_contains(
        present_with_kb_signer(None),
        "Key Binding requires a Key Binding signer",
    );
}

#[test]
fn extra_kb_claims_arrive_verified() {
    let extra =
        json!({"transaction_data_hashes": ["fk3"], "transaction_data_hashes_alg": "sha-256"});
    let presentation = SDJWTHolder::new(
        verifier(&[K1]),
        Some(signer(HOLDER_KEY, None)),
        issued_by_k1(COMPACT),
        COMPACT,
    )
    .unwrap()
    .create_presentation_with_kb_claims(
        given_name_only(),
        NONCE.to_owned(),
        AUD.to_owned(),
        extra.as_object().unwrap().clone(),
    )
    .unwrap();

    let verified = SDJWTVerifier::new(
        verifier(&[K1]),
        presentation,
        Some(AUD.to_owned()),
        Some(NONCE.to_owned()),
        COMPACT,
    )
    .unwrap();

    let claims = verified.key_binding_claims.unwrap();
    assert_eq!(claims["transaction_data_hashes"], json!(["fk3"]));
    assert_eq!(claims["transaction_data_hashes_alg"], "sha-256");
    assert_eq!(claims["aud"], AUD);
    assert_eq!(claims["nonce"], NONCE);
}

#[test]
fn verifier_propagates_verifier_error() {
    let presentation = present(issued_by_k1(COMPACT), &[K1], COMPACT);

    let result = SDJWTVerifier::new(
        Box::new(FailingVerifier),
        presentation,
        Some(AUD.to_owned()),
        Some(NONCE.to_owned()),
        COMPACT,
    );

    assert_err_contains(result.map(|_| ()), "verifier unavailable");
}

#[test]
fn verifier_rejects_a_wrong_nonce_and_a_tampered_signature() {
    let presentation = present(issued_by_k1(COMPACT), &[K1], COMPACT);

    let wrong_nonce = SDJWTVerifier::new(
        verifier(&[K1]),
        presentation.clone(),
        Some(AUD.to_owned()),
        Some("another-nonce".to_owned()),
        COMPACT,
    );
    assert_err_contains(wrong_nonce.map(|_| ()), "Invalid nonce");

    let (signed, signature) = presentation.rsplit_once('.').unwrap();
    let flipped = if signature.starts_with('A') { "B" } else { "A" };
    let tampered = format!("{signed}.{flipped}{}", &signature[1..]);
    assert!(verify(&[K1], tampered, COMPACT, Default::default()).is_err());
}

#[test]
fn verifier_options_carry_the_kb_iat_window() {
    let presentation = present(issued_by_k1(COMPACT), &[K1], COMPACT);
    let wide = SDJWTVerifierOptions::default().with_kb_iat_window(KbJwtIatWindow::new(
        Duration::from_secs(3600),
        Duration::from_secs(0),
    ));
    assert!(verify(&[K1], presentation.clone(), COMPACT, wide).is_ok());

    std::thread::sleep(Duration::from_millis(1100));
    let zero_age = SDJWTVerifierOptions::default().with_kb_iat_window(KbJwtIatWindow::new(
        Duration::from_secs(0),
        Duration::from_secs(60),
    ));
    assert_err_contains(verify(&[K1], presentation, COMPACT, zero_age), "too old");
}

#[cfg(feature = "delegate")]
#[test]
fn sync_delegation_round_trips() {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;
    use sd_jwt_rs::{ChainBindingMode, ClaimsToForward};

    // The public JWK of a P-256 SPKI PEM: its last 64 bytes are `x` and `y`.
    let body: String = ISSUER_PUBLIC_KEY_2
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = STANDARD.decode(body).unwrap();
    let point = &der[der.len() - 64..];
    let delegate_jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(&point[..32]),
        "y": URL_SAFE_NO_PAD.encode(&point[32..]),
    });

    let mut holder = SDJWTHolder::new(
        verifier(&[K1]),
        Some(signer(HOLDER_KEY, None)),
        issued_by_k1(COMPACT),
        COMPACT,
    )
    .unwrap();
    let chain = holder
        .delegate(
            vec![json!({"scope": "read", "cnf": {"jwk": delegate_jwk}})],
            "https://delegate.example.org".to_owned(),
            "link-nonce-1".to_owned(),
            ClaimsToForward::All,
            None,
            ChainBindingMode::SdHash,
        )
        .unwrap();

    let mut delegate_holder = SDJWTHolder::new(
        verifier(&[K1]),
        Some(signer(ISSUER_KEY_2, None)),
        chain,
        COMPACT,
    )
    .unwrap();
    assert!(delegate_holder.is_delegated());
    let presentation = delegate_holder
        .create_presentation(Map::new(), Some(NONCE.to_owned()), Some(AUD.to_owned()))
        .unwrap();

    let verified = SDJWTVerifier::new_with_options(
        verifier(&[K1]),
        presentation,
        Some(AUD.to_owned()),
        Some(NONCE.to_owned()),
        COMPACT,
        SDJWTVerifierOptions::default().with_delegation(true),
    )
    .unwrap();
    let delegation = verified.delegation.unwrap();
    assert_eq!(delegation.delegate_payloads.len(), 1);
    assert_eq!(delegation.delegate_payloads[0][0]["scope"], "read");
    assert_eq!(delegation.cnfs.len(), 1);
    assert_eq!(verified.verified_claims["given_name"], "John");
    assert!(verified.verified_claims.get("scope").is_none());
}

#[cfg(feature = "delegate")]
#[test]
fn sync_prepared_disclosure_round_trips() {
    use sd_jwt_rs::{DelegateDisclosure, DelegationOptions};
    let mut holder = SDJWTHolder::new(
        verifier(&[K1]),
        Some(signer(HOLDER_KEY, None)),
        issued_by_k1(COMPACT),
        COMPACT,
    )
    .unwrap();
    let prepared = DelegateDisclosure::new(json!({"scope":"read"})).unwrap();
    let chain = holder
        .delegate_with_disclosures(
            vec![prepared],
            AUD.into(),
            NONCE.into(),
            DelegationOptions::default(),
        )
        .unwrap();
    let verified = SDJWTVerifier::verify_delegation(
        verifier(&[K1]),
        chain,
        Some(AUD.into()),
        Some(NONCE.into()),
        COMPACT,
        SDJWTVerifierOptions::default().with_delegation(true),
    )
    .unwrap();
    assert_eq!(
        verified.delegation.as_ref().unwrap().delegate_payloads[0][0]["scope"],
        "read"
    );
}

#[cfg(feature = "delegate-transaction-data")]
#[test]
fn sync_delegate_transaction_round_trip() {
    use sd_jwt_rs::{
        DelegateDisclosure, DelegateFormat, DelegateTransactionData, DelegateTransactionRequest,
        TransactionHashing,
    };
    let mut holder = SDJWTHolder::new(
        verifier(&[K1]),
        Some(signer(HOLDER_KEY, None)),
        issued_by_k1(COMPACT),
        COMPACT,
    )
    .unwrap();
    let transaction = DelegateTransactionData::new(
        vec!["id".into()],
        DelegateFormat::DsdJwt,
        DelegateDisclosure::new(json!({"scope":"read"})).unwrap(),
    )
    .unwrap()
    .encode()
    .unwrap();
    let request = DelegateTransactionRequest {
        credential_id: "id".into(),
        transactions: vec![transaction],
        transaction_hashing: TransactionHashing::OpenId4Vp,
    };
    let chain = holder
        .delegate_from_transaction_data(&request, AUD.into(), NONCE.into(), Default::default())
        .unwrap();
    let verified = SDJWTVerifier::verify_delegation_from_transaction_data(
        verifier(&[K1]),
        chain,
        AUD.into(),
        NONCE.into(),
        &request,
        Default::default(),
    )
    .unwrap();
    assert_eq!(
        verified.delegation.unwrap().delegate_payloads[0][0]["scope"],
        "read"
    );
}
