// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! End-to-end Delegate SD-JWT: Issuer, Holder, Delegate Holders, Verifier.

#![cfg(all(
    feature = "delegate",
    not(all(target_arch = "wasm32", target_os = "unknown"))
))]

use crate::utils::fixtures::{
    HOLDER_JWK_KEY, HOLDER_KEY, ISSUER_KEY, ISSUER_KEY_2, ISSUER_PUBLIC_KEY, ISSUER_PUBLIC_KEY_2,
};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey};
use rstest::rstest;
use sd_jwt_rs::error::{Error, Result, SDJWTComponent};
use sd_jwt_rs::issuer::ClaimsForSelectiveDisclosureStrategy;
use sd_jwt_rs::{
    async_trait, ChainBindingMode, ClaimsToForward, SDJWTDigestAlgorithm, SDJWTHolder, SDJWTIssuer,
    SDJWTKeyRequest, SDJWTKeyWithAlg, SDJWTSerializationFormat, SDJWTSignaturePolicy,
    SDJWTSignatureRole, SDJWTSignatureVerifier, SDJWTSignatureVerifierBuiltin, SDJWTSigner,
    SDJWTSignerBuiltin, SDJWTVerifier, SDJWTVerifierOptions, DEFAULT_SIGNING_ALG,
    MAX_DELEGATE_ALTERNATIVES, MAX_DELEGATION_DEPTH,
};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

mod utils;

const ALGS: &[&str] = &[DEFAULT_SIGNING_ALG];
const COMPACT: SDJWTSerializationFormat = SDJWTSerializationFormat::Compact;
const LINK_AUD: &str = "https://delegate.example.org";
const LINK_NONCE: &str = "link-nonce-1";
const AUD: &str = "https://verifier.example.org";
const NONCE: &str = "1234567890";
const JSON_CHAIN_ERROR: &str = "Delegate SD-JWT is only supported in Compact serialization";

// `exp` far in the past (2001-09-09), `nbf` far in the future (2100-01-01).
const PAST_EXP: i64 = 1_000_000_000;
const FUTURE_NBF: i64 = 4_102_444_800;

const ED25519_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIOeIDnHHMoPCUTiq206gR+FdCdNtc31SzF1nKX31hvhd\n-----END PRIVATE KEY-----";
const ED25519_JWK: &str =
    r#"{"kty":"OKP","crv":"Ed25519","x":"24QLWXJ18wtbg3k_MDGhGM17Xh39UftuxbwJZzRLzkA"}"#;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn signer(pem: &str) -> Box<dyn SDJWTSigner> {
    Box::new(
        SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(
            EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
            DEFAULT_SIGNING_ALG,
        ))
        .unwrap(),
    )
}

fn ed25519_signer() -> Box<dyn SDJWTSigner> {
    Box::new(
        SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(
            EncodingKey::from_ed_pem(ED25519_KEY.as_bytes()).unwrap(),
            "EdDSA",
        ))
        .unwrap(),
    )
}

/// A verifier trusting the Issuer key, with `kb_algs` as the Key Binding allowlist.
fn builtin_verifier(kb_algs: &[&str]) -> SDJWTSignatureVerifierBuiltin {
    SDJWTSignatureVerifierBuiltin::new(ALGS, Some(kb_algs))
        .with_issuer_verifying_key(SDJWTKeyWithAlg::new(
            DecodingKey::from_ec_pem(ISSUER_PUBLIC_KEY.as_bytes()).unwrap(),
            DEFAULT_SIGNING_ALG,
        ))
        .unwrap()
}

fn issuer_verifier() -> Box<dyn SDJWTSignatureVerifier> {
    Box::new(builtin_verifier(ALGS))
}

fn holder_jwk() -> Value {
    serde_json::from_str(HOLDER_JWK_KEY).unwrap()
}

/// The public JWK of a P-256 SPKI PEM: its last 64 bytes are `x` and `y`.
fn jwk_of(public_pem: &str) -> Value {
    let body: String = public_pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = STANDARD.decode(body).unwrap();
    let point = &der[der.len() - 64..];
    json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(&point[..32]),
        "y": URL_SAFE_NO_PAD.encode(&point[32..]),
    })
}

/// A Delegate Payload that binds the key of `ISSUER_KEY_2`.
fn bound_payload(name: &str) -> Value {
    bound_to(name, jwk_of(ISSUER_PUBLIC_KEY_2))
}

fn bound_to(name: &str, jwk: Value) -> Value {
    json!({"name": name, "cnf": {"jwk": jwk}})
}

fn terminal_payload(name: &str) -> Value {
    json!({"name": name, "scope": "read"})
}

async fn issue_bound_to(digest_algorithm: SDJWTDigestAlgorithm, jwk: Value) -> String {
    issue_in(digest_algorithm, jwk, COMPACT).await
}

async fn issue_in(
    digest_algorithm: SDJWTDigestAlgorithm,
    jwk: Value,
    format: SDJWTSerializationFormat,
) -> String {
    SDJWTIssuer::new(signer(ISSUER_KEY))
        .with_digest_algorithm(digest_algorithm)
        .issue_sd_jwt(
            json!({
                "iss": "https://issuer.example.com",
                "given_name": "John",
                "family_name": "Doe",
                "name": "John Doe"
            }),
            ClaimsForSelectiveDisclosureStrategy::TopLevel,
            Some(serde_json::from_value(jwk).unwrap()),
            false,
            format,
        )
        .await
        .unwrap()
}

async fn issue(digest_algorithm: SDJWTDigestAlgorithm) -> String {
    issue_bound_to(digest_algorithm, holder_jwk()).await
}

/// A Holder of `sd_jwt` whose Key Binding signer is `kb_pem`.
async fn holder(sd_jwt: String, kb_pem: Option<&str>) -> SDJWTHolder {
    SDJWTHolder::new(issuer_verifier(), kb_pem.map(signer), sd_jwt, COMPACT)
        .await
        .unwrap()
}

/// Forwards every Disclosure not in `drop_disclosures`.
async fn delegate_with(
    holder: &mut SDJWTHolder,
    payloads: Vec<Value>,
    drop_disclosures: Option<HashSet<String>>,
    binding_mode: ChainBindingMode,
) -> String {
    let claims_to_disclose = if holder.is_delegated() {
        ClaimsToForward::None
    } else {
        ClaimsToForward::All
    };
    holder
        .delegate(
            payloads,
            LINK_AUD.to_owned(),
            LINK_NONCE.to_owned(),
            claims_to_disclose,
            drop_disclosures,
            binding_mode,
        )
        .await
        .unwrap()
}

/// The Issuer's SD-JWT (digest `alg`) delegated once by its Holder.
async fn first_hop_with(
    alg: SDJWTDigestAlgorithm,
    payloads: Vec<Value>,
    binding_mode: ChainBindingMode,
) -> String {
    let mut holder = holder(issue(alg).await, Some(HOLDER_KEY)).await;
    delegate_with(&mut holder, payloads, None, binding_mode).await
}

async fn first_hop(payloads: Vec<Value>, binding_mode: ChainBindingMode) -> String {
    first_hop_with(SDJWTDigestAlgorithm::Sha256, payloads, binding_mode).await
}

/// `chain` re-delegated by the holder of `kb_pem`, which selects `select` first.
async fn next_hop(
    chain: String,
    kb_pem: &str,
    select: usize,
    payloads: Vec<Value>,
    binding_mode: ChainBindingMode,
) -> String {
    let mut delegate_holder = holder(chain, Some(kb_pem)).await;
    delegate_holder.select_delegate_alternative(select);
    delegate_with(&mut delegate_holder, payloads, None, binding_mode).await
}

/// `chain` presented with a final KB-JWT signed with `kb_pem`.
async fn present(chain: String, kb_pem: &str, select: usize) -> String {
    let mut delegate_holder = holder(chain, Some(kb_pem)).await;
    delegate_holder.select_delegate_alternative(select);
    delegate_holder
        .create_presentation(Map::new(), Some(NONCE.to_owned()), Some(AUD.to_owned()))
        .await
        .unwrap()
}

async fn verify_with(
    signature_verifier: Box<dyn SDJWTSignatureVerifier>,
    input: String,
    aud: Option<&str>,
    nonce: Option<&str>,
) -> Result<SDJWTVerifier> {
    SDJWTVerifier::new_with_options(
        signature_verifier,
        input,
        aud.map(str::to_owned),
        nonce.map(str::to_owned),
        COMPACT,
        accepting_delegation(),
    )
    .await
}

/// Options that accept a Delegate SD-JWT.
fn accepting_delegation() -> SDJWTVerifierOptions {
    SDJWTVerifierOptions::default().with_delegation(true)
}

const NOT_ACCEPTED: &str = "Delegate SD-JWT is not accepted; enable it in SDJWTVerifierOptions";

/// Verifies without expecting Key Binding.
async fn verify(input: String) -> Result<SDJWTVerifier> {
    verify_with(issuer_verifier(), input, None, None).await
}

/// Verifies expecting Key Binding to `AUD` and `NONCE`.
async fn verify_kb(input: String) -> Result<SDJWTVerifier> {
    verify_with(issuer_verifier(), input, Some(AUD), Some(NONCE)).await
}

async fn verify_delegation(
    input: String,
    aud: Option<&str>,
    nonce: Option<&str>,
) -> Result<SDJWTVerifier> {
    SDJWTVerifier::verify_delegation(
        issuer_verifier(),
        input,
        aud.map(str::to_owned),
        nonce.map(str::to_owned),
        COMPACT,
        SDJWTVerifierOptions::default(),
    )
    .await
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_part(jwt: &str, index: usize) -> Map<String, Value> {
    let part = jwt.split('.').nth(index).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

fn payload(jwt: &str) -> Map<String, Value> {
    decode_part(jwt, 1)
}

/// A compact JWS over `header` and `payload`, signed with the key `pem` under `alg`.
fn sign_jws(
    header: &Map<String, Value>,
    payload: &Map<String, Value>,
    pem: &str,
    alg: Algorithm,
) -> String {
    let message = format!(
        "{}.{}",
        b64(Value::Object(header.clone()).to_string().as_bytes()),
        b64(Value::Object(payload.clone()).to_string().as_bytes())
    );
    let key = match alg {
        Algorithm::EdDSA => EncodingKey::from_ed_pem(pem.as_bytes()).unwrap(),
        _ => EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
    };
    let signature = jsonwebtoken::crypto::sign(message.as_bytes(), &key, alg).unwrap();
    format!("{message}.{signature}")
}

/// `jwt` with its header and payload edited, re-signed with the ES256 key `pem`.
fn resign(
    jwt: &str,
    pem: &str,
    edit: impl FnOnce(&mut Map<String, Value>, &mut Map<String, Value>),
) -> String {
    let (mut header, mut claims) = (decode_part(jwt, 0), decode_part(jwt, 1));
    edit(&mut header, &mut claims);
    sign_jws(&header, &claims, pem, Algorithm::ES256)
}

/// A compact chain ending in `~` split at its empty components.
fn segments(chain: &str) -> Vec<Vec<String>> {
    let body = chain
        .strip_suffix('~')
        .expect("a chain without a final KB-JWT");
    body.split("~~")
        .map(|segment| segment.split('~').map(str::to_owned).collect())
        .collect()
}

/// Joins segments back into a compact chain ending in `~`.
fn join_segments(segments: &[Vec<String>]) -> String {
    let parts: Vec<String> = segments.iter().map(|segment| segment.join("~")).collect();
    format!("{}~", parts.join("~~"))
}

/// The JWT of link `n` (0-based).
fn link_jwt(chain: &str, n: usize) -> String {
    segments(chain)[n + 1][0].clone()
}

/// `chain` with the JWT of link `n` replaced by `jwt`.
fn with_link(chain: &str, n: usize, jwt: String) -> String {
    let mut parts = segments(chain);
    parts[n + 1][0] = jwt;
    join_segments(&parts)
}

/// `chain` with link `n` re-signed by the key it was signed with after `edit`.
fn edit_link(
    chain: &str,
    n: usize,
    pem: &str,
    edit: impl FnOnce(&mut Map<String, Value>, &mut Map<String, Value>),
) -> String {
    with_link(chain, n, resign(&link_jwt(chain, n), pem, edit))
}

fn as_map(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

fn jwk(value: Value) -> Jwk {
    serde_json::from_value(value).unwrap()
}

fn delegate_payloads(verifier: &SDJWTVerifier) -> &Vec<Vec<Map<String, Value>>> {
    &verifier.delegation.as_ref().unwrap().delegate_payloads
}

fn cnfs(verifier: &SDJWTVerifier) -> &Vec<Vec<Jwk>> {
    &verifier.delegation.as_ref().unwrap().cnfs
}

/// The single resolved alternative of link `n`.
fn link_payload(verifier: &SDJWTVerifier, n: usize) -> &Map<String, Value> {
    let alternatives = &delegate_payloads(verifier)[n];
    assert_eq!(alternatives.len(), 1);
    &alternatives[0]
}

/// The last link's single resolved alternative.
fn last_payload(verifier: &SDJWTVerifier) -> &Map<String, Value> {
    link_payload(verifier, delegate_payloads(verifier).len() - 1)
}

/// Asserts a `TransactionMismatch` whose reason contains `needle`.
#[cfg(feature = "delegate-transaction-data")]
fn assert_mismatch_reason(result: Result<SDJWTVerifier>, needle: &str) {
    match result {
        Err(Error::TransactionMismatch(reason)) => {
            assert!(reason.contains(needle), "{needle:?} not in {reason:?}")
        }
        other => panic!("expected TransactionMismatch, got {:?}", other.err()),
    }
}

#[cfg(feature = "delegate-transaction-data")]
fn assert_transaction_mismatch(result: Result<SDJWTVerifier>) {
    assert!(
        matches!(result, Err(Error::TransactionMismatch(_))),
        "{:?}",
        result.err()
    );
}

/// Asserts an `InvalidInput` whose message contains `needle`.
fn assert_input_error(result: Result<SDJWTVerifier>, needle: &str) {
    match result {
        Err(Error::InvalidInput(message)) => {
            assert!(message.contains(needle), "{needle:?} not in {message:?}")
        }
        other => panic!(
            "expected InvalidInput with {needle:?}, got {:?}",
            other.err()
        ),
    }
}

// ---- End-to-end flows ----

#[pollster::test]
async fn single_delegation_no_final_kb_round_trips() {
    let chain = first_hop(
        vec![json!({"scope": "purchase", "merchant": "merchant.example", "limit": 100})],
        ChainBindingMode::SdHash,
    )
    .await;
    let verifier = verify(chain).await.unwrap();

    assert_eq!(delegate_payloads(&verifier).len(), 1);
    assert_eq!(
        cnfs(&verifier),
        &vec![vec![]],
        "a terminal link binds no key"
    );
    assert_eq!(
        last_payload(&verifier),
        &as_map(json!({"scope": "purchase", "merchant": "merchant.example", "limit": 100}))
    );
    let claims = verifier.verified_claims.as_object().unwrap();
    assert_eq!(claims["given_name"], "John");
    assert_eq!(claims["iss"], "https://issuer.example.com");
    assert!(!claims.contains_key("scope"));
}

#[pollster::test]
async fn delegate_payload_appears_in_delegate_payloads() {
    let chain = first_hop(
        vec![json!({"scope": "read-only"})],
        ChainBindingMode::SdHash,
    )
    .await;
    let verifier = verify(chain.clone()).await.unwrap();
    assert_eq!(delegate_payloads(&verifier)[0][0]["scope"], "read-only");

    let received = verify_delegation(chain.clone(), None, None).await.unwrap();
    assert_eq!(delegate_payloads(&received).len(), 1);
    assert_eq!(delegate_payloads(&received)[0].len(), 1);
    assert_eq!(delegate_payloads(&received)[0][0]["scope"], "read-only");
    assert_eq!(cnfs(&received), &vec![vec![]]);

    // The Issuer signature is checked with the configured key only.
    let wrong_issuer_key = SDJWTSignatureVerifierBuiltin::new(ALGS, Some(ALGS))
        .with_issuer_verifying_key(SDJWTKeyWithAlg::new(
            DecodingKey::from_ec_pem(ISSUER_PUBLIC_KEY_2.as_bytes()).unwrap(),
            DEFAULT_SIGNING_ALG,
        ))
        .unwrap();
    let result = SDJWTVerifier::verify_delegation(
        Box::new(wrong_issuer_key),
        chain,
        None,
        None,
        COMPACT,
        SDJWTVerifierOptions::default(),
    )
    .await;
    assert!(
        matches!(
            result,
            Err(Error::SignatureVerificationFailed(
                SDJWTComponent::IssuerJwt
            ))
        ),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn issuer_jwt_hash_binding_mode_works() {
    let chain = first_hop(
        vec![json!({"purpose": "audit"})],
        ChainBindingMode::IssuerJwtHash,
    )
    .await;
    let verifier = verify(chain).await.unwrap();
    assert_eq!(delegate_payloads(&verifier).len(), 1);
    assert_eq!(last_payload(&verifier)["purpose"], "audit");
}

#[pollster::test]
async fn dsd_jwt_with_kb_proof_of_possession_round_trips() {
    let chain = first_hop(
        vec![json!({
            "scope": "view-account",
            "exp": now() + 3600,
            "cnf": {"jwk": jwk_of(ISSUER_PUBLIC_KEY_2)}
        })],
        ChainBindingMode::SdHash,
    )
    .await;
    let presentation = present(chain, ISSUER_KEY_2, 0).await;
    let verifier = verify_kb(presentation).await.unwrap();

    assert_eq!(delegate_payloads(&verifier).len(), 1);
    assert_eq!(
        cnfs(&verifier),
        &vec![vec![jwk(jwk_of(ISSUER_PUBLIC_KEY_2))]]
    );
    assert_eq!(last_payload(&verifier)["scope"], "view-account");
}

#[pollster::test]
async fn two_hop_delegation_round_trips() {
    let hop1 = first_hop(
        vec![
            json!({"hop": 1, "scope": "intermediate", "cnf": {"jwk": jwk_of(ISSUER_PUBLIC_KEY_2)}}),
        ],
        ChainBindingMode::SdHash,
    )
    .await;
    let hop2 = next_hop(
        hop1,
        ISSUER_KEY_2,
        0,
        vec![json!({"hop": 2, "scope": "leaf"})],
        ChainBindingMode::SdHash,
    )
    .await;
    let verifier = verify(hop2).await.unwrap();

    assert_eq!(delegate_payloads(&verifier).len(), 2);
    assert_eq!(
        cnfs(&verifier),
        &vec![vec![jwk(jwk_of(ISSUER_PUBLIC_KEY_2))], vec![]]
    );
    // Each link's Delegate Payload is reported for that link.
    assert_eq!(link_payload(&verifier, 0)["hop"], 1);
    assert_eq!(link_payload(&verifier, 1)["hop"], 2);
    assert_eq!(link_payload(&verifier, 1)["scope"], "leaf");
}

#[pollster::test]
async fn final_kb_jwt_signed_by_the_wrong_key_is_rejected() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    // ISSUER_KEY is bound by no component of the chain.
    let presentation = present(chain.clone(), ISSUER_KEY, 0).await;
    let result = verify_kb(presentation).await;
    assert!(
        matches!(
            result,
            Err(Error::SignatureVerificationFailed(
                SDJWTComponent::KeyBindingJwt
            ))
        ),
        "{:?}",
        result.err()
    );
    // Control: the bound key verifies.
    verify_kb(present(chain, ISSUER_KEY_2, 0).await)
        .await
        .unwrap();
}

#[pollster::test]
async fn final_kb_jwt_is_not_verified_against_the_issuers_cnf() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    // HOLDER_KEY is the key the Issuer bound; the last link binds ISSUER_KEY_2.
    let presentation = present(chain, HOLDER_KEY, 0).await;
    let result = verify_kb(presentation).await;
    assert!(
        matches!(
            result,
            Err(Error::SignatureVerificationFailed(
                SDJWTComponent::KeyBindingJwt
            ))
        ),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn final_kb_jwt_sd_hash_must_cover_the_last_link() {
    let chain_a = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let chain_b = first_hop(vec![bound_payload("b")], ChainBindingMode::SdHash).await;
    let presentation_b = present(chain_b, ISSUER_KEY_2, 0).await;
    let kb_jwt_b = presentation_b.rsplit('~').next().unwrap();
    // A KB-JWT by the right key, with the right aud and nonce, over another chain.
    let result = verify_kb(format!("{chain_a}{kb_jwt_b}")).await;
    assert!(
        matches!(result, Err(Error::InvalidSdHash)),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn redelegation_with_wrong_holder_key_fails() {
    let hop1 = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    // Link 1 binds ISSUER_KEY_2; the next link is signed with HOLDER_KEY.
    let hop2 = next_hop(
        hop1,
        HOLDER_KEY,
        0,
        vec![terminal_payload("b")],
        ChainBindingMode::SdHash,
    )
    .await;
    let result = verify(hop2).await;
    assert!(
        matches!(result, Err(Error::ChainSignatureFailed { link: 1, .. })),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn tamper_kb_sd_jwt_link_fails_verification() {
    let chain = first_hop(vec![json!({"scope": "purchase"})], ChainBindingMode::SdHash).await;
    let link = link_jwt(&chain, 0);
    let (signed, signature) = link.rsplit_once('.').unwrap();
    let mut bytes = URL_SAFE_NO_PAD.decode(signature).unwrap();
    bytes[0] ^= 1;
    let tampered = with_link(&chain, 0, format!("{signed}.{}", b64(&bytes)));
    let result = verify(tampered).await;
    assert!(
        matches!(
            &result,
            Err(Error::ChainSignatureFailed { link: 0, reason })
                if reason == "the signature does not verify"
        ),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn redelegation_can_drop_issuer_disclosures_when_link1_used_issuer_jwt_hash() {
    let hop1 = first_hop(vec![bound_payload("a")], ChainBindingMode::IssuerJwtHash).await;
    let dropped = segments(&hop1)[0][1].clone();
    let mut delegate_holder = holder(hop1, Some(ISSUER_KEY_2)).await;
    let hop2 = delegate_with(
        &mut delegate_holder,
        vec![terminal_payload("b")],
        Some(HashSet::from([dropped.clone()])),
        ChainBindingMode::SdHash,
    )
    .await;
    assert!(!hop2.split('~').any(|t| t == dropped));
    let verifier = verify(hop2).await.unwrap();
    assert_eq!(delegate_payloads(&verifier).len(), 2);
}

#[pollster::test]
async fn redelegation_narrows_multi_alternative_predecessor_link() {
    let hop1 = first_hop(
        vec![bound_payload("a"), bound_payload("b")],
        ChainBindingMode::SdHash,
    )
    .await;
    assert_eq!(segments(&hop1)[1].len(), 3, "two alternative Disclosures");
    let hop2 = next_hop(
        hop1,
        ISSUER_KEY_2,
        1,
        vec![terminal_payload("c")],
        ChainBindingMode::SdHash,
    )
    .await;
    let verifier = verify(hop2).await.unwrap();
    let payloads = delegate_payloads(&verifier);
    assert_eq!(payloads.len(), 2);
    assert_eq!(payloads[0].len(), 1);
    assert_eq!(payloads[0][0]["name"], "b");
}

#[pollster::test]
async fn multi_alternative_select_and_present_round_trips() {
    let chain = first_hop(
        vec![
            json!({"scope": "verifier-a"}),
            json!({"scope": "verifier-b"}),
        ],
        ChainBindingMode::SdHash,
    )
    .await;

    let mut delegate_holder = holder(chain.clone(), None).await;
    delegate_holder.select_delegate_alternative(1);
    let presentation = delegate_holder
        .create_presentation(Map::new(), None, None)
        .await
        .unwrap();
    let verifier = verify(presentation).await.unwrap();
    assert_eq!(delegate_payloads(&verifier).len(), 1);
    assert_eq!(last_payload(&verifier)["scope"], "verifier-b");

    // Without a selection the first alternative is presented.
    let default = holder(chain.clone(), None)
        .await
        .create_presentation(Map::new(), None, None)
        .await
        .unwrap();
    assert_eq!(
        last_payload(&verify(default).await.unwrap())["scope"],
        "verifier-a"
    );

    // The delegated chain itself discloses both and is no presentation.
    let result = verify(chain).await;
    assert!(
        matches!(result, Err(Error::InvalidDelegatePayload(_))),
        "{:?}",
        result.err()
    );
}

/// A two-link chain whose first link has alternatives `link0` (the one at
/// `select` carries on) and whose second link has `link1`; link 0's other
/// Disclosures are put back, which an `issuer_jwt_hash` binding allows.
async fn chain_open_at_every_link(
    link0: Vec<Value>,
    select: usize,
    next_pem: &str,
    link1: Vec<Value>,
) -> String {
    let hop1 = first_hop(link0, ChainBindingMode::SdHash).await;
    let link0_segment = segments(&hop1)[1].clone();
    let hop2 = next_hop(
        hop1,
        next_pem,
        select,
        link1,
        ChainBindingMode::IssuerJwtHash,
    )
    .await;
    let mut parts = segments(&hop2);
    parts[1] = link0_segment;
    join_segments(&parts)
}

#[pollster::test]
async fn delegate_holder_validates_open_alternatives_on_the_last_link() {
    let hop1 = first_hop(
        vec![json!({"mandate": "checkout", "cnf": {"jwk": jwk_of(ISSUER_PUBLIC_KEY_2)}})],
        ChainBindingMode::SdHash,
    )
    .await;
    let chain = next_hop(
        hop1,
        ISSUER_KEY_2,
        0,
        vec![
            bound_to("payment-card", jwk_of(ISSUER_PUBLIC_KEY)),
            bound_to("payment-bank", holder_jwk()),
        ],
        ChainBindingMode::SdHash,
    )
    .await;

    let received = verify_delegation(chain.clone(), None, None).await.unwrap();
    let payloads = delegate_payloads(&received);
    assert_eq!(payloads.len(), 2);
    assert_eq!(payloads[0].len(), 1);
    let names: HashSet<&str> = payloads[1]
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert_eq!(names, HashSet::from(["payment-card", "payment-bank"]));
    // Link 0's key, then the keys the last link's open alternatives bind.
    assert_eq!(
        cnfs(&received),
        &vec![
            vec![jwk(jwk_of(ISSUER_PUBLIC_KEY_2))],
            vec![jwk(jwk_of(ISSUER_PUBLIC_KEY)), jwk(holder_jwk())]
        ]
    );
    assert!(received.verified_claims.get("mandate").is_none());

    let result = verify(chain).await;
    assert!(
        matches!(result, Err(Error::InvalidDelegatePayload(_))),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn verify_delegation_rejects_open_alternatives_before_the_last_link() {
    let chain = chain_open_at_every_link(
        vec![
            bound_to("a", jwk_of(ISSUER_PUBLIC_KEY)),
            bound_to("b", jwk_of(ISSUER_PUBLIC_KEY_2)),
        ],
        1,
        ISSUER_KEY_2,
        vec![terminal_payload("c")],
    )
    .await;
    let result = verify_delegation(chain.clone(), None, None).await;
    assert!(
        matches!(&result, Err(Error::InvalidDelegatePayload(msg)) if msg.contains("chain link 0")),
        "{:?}",
        result.err()
    );
    // Control: the same chain with link 0 narrowed verifies.
    let mut parts = segments(&chain);
    parts[1].remove(1);
    verify_delegation(join_segments(&parts), None, None)
        .await
        .unwrap();
}

async fn delegate_with_lifetime(extra: Value) -> String {
    let mut alternative = json!({"scope": "x"});
    alternative.as_object_mut().unwrap().extend(as_map(extra));
    first_hop(vec![alternative], ChainBindingMode::SdHash).await
}

#[pollster::test]
async fn expired_delegate_payload_is_rejected() {
    let chain = delegate_with_lifetime(json!({"exp": PAST_EXP})).await;
    let result = verify(chain).await;
    assert!(
        matches!(&result, Err(Error::ChainExpired { component: SDJWTComponent::ChainLink(0), exp }) if *exp == PAST_EXP as f64),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn not_yet_valid_delegate_payload_is_rejected() {
    let chain = delegate_with_lifetime(json!({"nbf": FUTURE_NBF})).await;
    let result = verify(chain).await;
    assert!(
        matches!(&result, Err(Error::ChainNotYetValid { component: SDJWTComponent::ChainLink(0), nbf }) if *nbf == FUTURE_NBF as f64),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn valid_delegate_payload_lifetime_round_trips() {
    let chain = delegate_with_lifetime(json!({"exp": now() + 3600, "nbf": now() - 3600})).await;
    let verifier = verify(chain).await.unwrap();
    assert_eq!(delegate_payloads(&verifier).len(), 1);
    assert_eq!(last_payload(&verifier)["scope"], "x");
}

// ---- What a chain must be ----

#[pollster::test]
async fn link_only_chain_is_never_a_plain_sd_jwt() {
    let issued = issue(SDJWTDigestAlgorithm::Sha256).await;
    let bogus_link = format!(
        "{}.{}.c2ln",
        b64(br#"{"alg":"ES256","typ":"kb+sd-jwt"}"#),
        b64(br#"{"delegate_payload":[{"scope":"x"}]}"#)
    );
    let bogus_kb_jwt = format!(
        "{}.{}.c2ln",
        b64(br#"{"alg":"ES256","typ":"kb+jwt"}"#),
        b64(b"{}")
    );
    for input in [
        format!("{issued}~{bogus_link}~"),
        format!("{issued}~{bogus_link}~{bogus_kb_jwt}"),
    ] {
        let not_accepted =
            SDJWTVerifier::new(issuer_verifier(), input.clone(), None, None, COMPACT).await;
        assert_input_error(not_accepted, NOT_ACCEPTED);
        let result = verify(input).await;
        assert!(
            matches!(result, Err(Error::ChainSignatureFailed { link: 0, .. })),
            "{:?}",
            result.err()
        );
    }

    let chain = first_hop(vec![terminal_payload("a")], ChainBindingMode::SdHash).await;
    let verifier = verify(chain).await.unwrap();
    assert!(verifier.delegation.is_some());
    let plain = verify(issue(SDJWTDigestAlgorithm::Sha256).await)
        .await
        .unwrap();
    assert!(plain.delegation.is_none());
}

#[pollster::test]
async fn resigned_link_without_changes_verifies() {
    // Control for every test below that re-signs a link to change one thing.
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let resigned = edit_link(&chain, 0, HOLDER_KEY, |_, _| {});
    verify(resigned.clone()).await.unwrap();
    verify_kb(present(resigned, ISSUER_KEY_2, 0).await)
        .await
        .unwrap();
}

#[pollster::test]
async fn key_binding_expected_without_final_kb_jwt_is_rejected() {
    for payloads in [vec![bound_payload("a")], vec![terminal_payload("a")]] {
        let chain = first_hop(payloads, ChainBindingMode::SdHash).await;
        let result = verify_kb(chain).await;
        assert!(
            matches!(result, Err(Error::MissingKeyBinding)),
            "{:?}",
            result.err()
        );
    }
}

#[pollster::test]
async fn final_kb_jwt_after_a_terminal_link_is_rejected() {
    let chain = first_hop(vec![terminal_payload("a")], ChainBindingMode::SdHash).await;
    let kb_jwt = sign_jws(
        &as_map(json!({"alg": "ES256", "typ": "kb+jwt"})),
        &as_map(json!({"aud": AUD, "nonce": NONCE, "iat": now(), "sd_hash": "x"})),
        ISSUER_KEY_2,
        Algorithm::ES256,
    );
    for result in [
        verify(format!("{chain}{kb_jwt}")).await,
        verify_kb(format!("{chain}{kb_jwt}")).await,
    ] {
        assert!(
            matches!(result, Err(Error::ChainTypMismatch { link: 0, .. })),
            "{:?}",
            result.err()
        );
    }
}

#[pollster::test]
async fn final_kb_jwt_is_not_checked_without_expected_aud_and_nonce() {
    // As for a plain SD-JWT+KB: the KB-JWT is checked only when Key Binding is expected.
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let presentation = present(chain, ISSUER_KEY, 0).await;
    verify(presentation).await.unwrap();
}

#[pollster::test]
async fn outdated_delegable_typ_is_rejected() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let outdated = edit_link(&chain, 0, HOLDER_KEY, |header, _| {
        header.insert("typ".into(), json!("kb+sd-jwt+kb"));
    });
    let result = verify(outdated).await;
    assert!(
        matches!(result, Err(Error::ChainTypMismatch { link: 0, .. })),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn terminal_typ_in_the_middle_is_rejected() {
    let hop1 = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let hop2 = next_hop(
        hop1,
        ISSUER_KEY_2,
        0,
        vec![terminal_payload("b")],
        ChainBindingMode::SdHash,
    )
    .await;
    let tampered = edit_link(&hop2, 0, HOLDER_KEY, |header, _| {
        header.insert("typ".into(), json!("kb+sd-jwt"));
    });
    let result = verify(tampered).await;
    assert!(
        matches!(result, Err(Error::ChainTypMismatch { link: 0, .. })),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn delegable_typ_on_a_link_without_cnf_is_rejected() {
    let chain = first_hop(vec![terminal_payload("a")], ChainBindingMode::SdHash).await;
    let tampered = edit_link(&chain, 0, HOLDER_KEY, |header, _| {
        header.insert("typ".into(), json!("kb-sd-jwt+kb"));
    });
    let result = verify(tampered).await;
    assert!(
        matches!(result, Err(Error::InvalidDelegatePayload(_))),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn cnf_on_a_terminal_typ_binds_no_key() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let terminal = edit_link(&chain, 0, HOLDER_KEY, |header, _| {
        header.insert("typ".into(), json!("kb+sd-jwt"));
    });
    for result in [
        verify(terminal.clone()).await,
        verify_delegation(terminal.clone(), Some(LINK_AUD), Some(LINK_NONCE)).await,
    ] {
        let verifier = result.unwrap();
        assert_eq!(last_payload(&verifier), &as_map(bound_payload("a")));
        assert_eq!(cnfs(&verifier), &vec![Vec::<Jwk>::new()]);
    }
    let without_kb_jwt = verify_kb(terminal.clone()).await;
    assert!(
        matches!(without_kb_jwt, Err(Error::MissingKeyBinding)),
        "{:?}",
        without_kb_jwt.err()
    );

    // A KB-JWT signed with that key is still refused.
    let last = segments(&terminal)[1].join("~");
    let kb_jwt = sign_jws(
        &as_map(json!({"alg": "ES256", "typ": "kb+jwt"})),
        &as_map(json!({
            "aud": AUD,
            "nonce": NONCE,
            "iat": now(),
            "sd_hash": sha256(&format!("{last}~"))
        })),
        ISSUER_KEY_2,
        Algorithm::ES256,
    );
    let result = verify_kb(format!("{terminal}{kb_jwt}")).await;
    assert!(
        matches!(result, Err(Error::ChainTypMismatch { link: 0, .. })),
        "{:?}",
        result.err()
    );

    // The Delegate Holder can present the chain, but not with Key Binding or another link.
    let mut delegate_holder = holder(terminal, Some(ISSUER_KEY_2)).await;
    let presentation = delegate_holder
        .create_presentation(Map::new(), None, None)
        .await
        .unwrap();
    verify(presentation).await.unwrap();
    assert!(delegate_holder
        .create_presentation(Map::new(), Some(NONCE.into()), Some(AUD.into()))
        .await
        .is_err());
    assert!(delegate_holder
        .delegate(
            vec![terminal_payload("b")],
            LINK_AUD.into(),
            LINK_NONCE.into(),
            ClaimsToForward::None,
            None,
            ChainBindingMode::SdHash,
        )
        .await
        .is_err());
}

#[pollster::test]
async fn single_inline_alternative_is_accepted() {
    let chain = first_hop(vec![terminal_payload("a")], ChainBindingMode::SdHash).await;
    let mut parts = segments(&chain);
    parts[1].truncate(1);
    let without_disclosure = join_segments(&parts);

    let inline = edit_link(&without_disclosure, 0, HOLDER_KEY, |_, claims| {
        claims.insert("delegate_payload".into(), json!([{"scope": "inline"}]));
    });
    let verifier = verify(inline).await.unwrap();
    assert_eq!(
        delegate_payloads(&verifier),
        &vec![vec![as_map(json!({"scope": "inline"}))]]
    );
    assert!(verifier.verified_claims.get("scope").is_none());

    let two_inline = edit_link(&without_disclosure, 0, HOLDER_KEY, |_, claims| {
        claims.insert(
            "delegate_payload".into(),
            json!([{"scope": "a"}, {"scope": "b"}]),
        );
    });
    for result in [
        verify(two_inline.clone()).await,
        verify_delegation(two_inline, None, None).await,
    ] {
        assert!(
            matches!(result, Err(Error::InvalidDelegatePayload(_))),
            "{:?}",
            result.err()
        );
    }
}

#[rstest]
#[case::missing(None)]
#[case::not_an_array(Some(json!({"scope": "x"})))]
#[case::empty(Some(json!([])))]
#[case::not_an_object(Some(json!(["x"])))]
#[case::malformed_stub(Some(json!([{"...": 1}])))]
#[case::stub_with_other_keys(Some(json!([{"...": "abc", "scope": "x"}])))]
#[case::undisclosed_stub(Some(json!([{"...": "not-a-disclosed-digest"}])))]
#[case::sd_inside(Some(json!([{"scope": "x", "_sd": ["abc"]}])))]
#[pollster::test]
async fn malformed_delegate_payload_is_rejected(#[case] delegate_payload: Option<Value>) {
    let chain = first_hop(vec![terminal_payload("a")], ChainBindingMode::SdHash).await;
    let mut parts = segments(&chain);
    parts[1].truncate(1);
    let tampered = edit_link(&join_segments(&parts), 0, HOLDER_KEY, |_, claims| {
        match delegate_payload {
            Some(value) => claims.insert("delegate_payload".into(), value),
            None => claims.remove("delegate_payload"),
        };
    });
    let result = verify(tampered).await;
    assert!(
        matches!(result, Err(Error::InvalidDelegatePayload(_))),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn mixed_stubs_and_inline_alternative_are_rejected() {
    let chain = first_hop(vec![terminal_payload("a")], ChainBindingMode::SdHash).await;
    let tampered = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        claims["delegate_payload"]
            .as_array_mut()
            .unwrap()
            .push(json!({"scope": "inline"}));
    });
    let result = verify(tampered).await;
    assert!(
        matches!(result, Err(Error::InvalidDelegatePayload(_))),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn link_with_both_binding_claims_checks_sd_hash() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let issuer_jwt = segments(&chain)[0][0].clone();
    let valid_issuer_jwt_hash = {
        use sha2::{Digest, Sha256};
        b64(&Sha256::digest(issuer_jwt.as_bytes()))
    };

    let garbage_issuer_jwt_hash = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        claims.insert("issuer_jwt_hash".into(), json!("garbage"));
    });
    verify(garbage_issuer_jwt_hash).await.unwrap();

    let garbage_sd_hash = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        claims.insert("sd_hash".into(), json!("garbage"));
        claims.insert("issuer_jwt_hash".into(), json!(valid_issuer_jwt_hash));
    });
    let result = verify(garbage_sd_hash).await;
    assert!(
        matches!(result, Err(Error::InvalidChainBinding { link: 0 })),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn link_without_binding_is_rejected() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let unbound = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        claims.remove("sd_hash");
    });
    let result = verify(unbound).await;
    assert!(
        matches!(result, Err(Error::MissingChainBinding { link: 0 })),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn link_bound_to_other_issuer_disclosures_is_rejected() {
    // sd_hash covers the Issuer Disclosures as sent: dropping one breaks it.
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let mut parts = segments(&chain);
    parts[0].remove(1);
    let result = verify(join_segments(&parts)).await;
    assert!(
        matches!(result, Err(Error::InvalidChainBinding { link: 0 })),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn link_header_jwk_does_not_select_the_key() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let attacker_jwk = jwk_of(ISSUER_PUBLIC_KEY);
    let attacker = edit_link(&chain, 0, ISSUER_KEY, |header, _| {
        header.insert("jwk".into(), attacker_jwk.clone());
    });
    let result = verify(attacker).await;
    assert!(
        matches!(result, Err(Error::ChainSignatureFailed { link: 0, .. })),
        "{:?}",
        result.err()
    );

    // The bound key still verifies whatever `jwk` the header names.
    let honest = edit_link(&chain, 0, HOLDER_KEY, |header, _| {
        header.insert("jwk".into(), attacker_jwk);
    });
    verify(honest).await.unwrap();
}

#[pollster::test]
async fn link_iat_in_the_future_is_rejected() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let future = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        claims.insert("iat".into(), json!(now() + 3600));
    });
    let result = verify(future).await;
    assert_input_error(result, "`iat` is in the future");
}

#[pollster::test]
async fn old_link_iat_is_accepted() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let old = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        claims.insert("iat".into(), json!(now() - 365 * 24 * 3600));
    });
    verify(old).await.unwrap();
}

#[rstest]
#[case::missing_aud("aud", None, "must carry `aud`")]
#[case::missing_nonce("nonce", None, "must carry `nonce`")]
#[case::non_string_aud("aud", Some(json!(["https://delegate.example.org"])), "must carry `aud`")]
#[case::non_string_nonce("nonce", Some(json!(7)), "must carry `nonce`")]
#[case::missing_iat("iat", None, "has no `iat`")]
#[case::non_numeric_iat("iat", Some(json!("1700000000")), "`iat` is not a valid NumericDate")]
#[pollster::test]
async fn link_without_aud_or_nonce_is_rejected(
    #[case] claim: &str,
    #[case] value: Option<Value>,
    #[case] message: &str,
) {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let tampered = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        match value {
            Some(value) => claims.insert(claim.into(), value),
            None => claims.remove(claim),
        };
    });
    let result = verify(tampered).await;
    assert_input_error(result, message);
}

#[pollster::test]
async fn wrong_aud_and_nonce_name_the_last_link() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let chain = next_hop(
        chain,
        ISSUER_KEY_2,
        0,
        vec![terminal_payload("b")],
        ChainBindingMode::SdHash,
    )
    .await;
    let wrong_aud = verify_delegation(
        chain.clone(),
        Some("https://other.example.org"),
        Some(LINK_NONCE),
    )
    .await;
    assert!(
        matches!(
            &wrong_aud,
            Err(Error::InvalidAudience(SDJWTComponent::ChainLink(1)))
        ),
        "{:?}",
        wrong_aud.err()
    );
    let wrong_nonce = verify_delegation(chain, Some(LINK_AUD), Some("other-nonce")).await;
    assert!(
        matches!(
            &wrong_nonce,
            Err(Error::InvalidNonce(SDJWTComponent::ChainLink(1)))
        ),
        "{:?}",
        wrong_nonce.err()
    );
}

#[pollster::test]
async fn verify_delegation_checks_the_last_links_aud_and_nonce() {
    let chain = first_hop(
        vec![bound_payload("a"), bound_payload("b")],
        ChainBindingMode::SdHash,
    )
    .await;
    let received = verify_delegation(chain.clone(), Some(LINK_AUD), Some(LINK_NONCE))
        .await
        .unwrap();
    assert_eq!(delegate_payloads(&received)[0].len(), 2);

    let other_aud = Some("https://other.example.org");
    let wrong_aud = verify_delegation(chain.clone(), other_aud, Some(LINK_NONCE)).await;
    assert!(
        matches!(
            &wrong_aud,
            Err(Error::InvalidAudience(SDJWTComponent::ChainLink(0)))
        ),
        "{:?}",
        wrong_aud.err()
    );
    // The nonce is checked first, so it is the one reported when both are wrong.
    for aud in [Some(LINK_AUD), other_aud] {
        let wrong_nonce = verify_delegation(chain.clone(), aud, Some("other-nonce")).await;
        assert!(
            matches!(
                &wrong_nonce,
                Err(Error::InvalidNonce(SDJWTComponent::ChainLink(0)))
            ),
            "{:?}",
            wrong_nonce.err()
        );
    }
    for (aud, nonce) in [(Some(LINK_AUD), None), (None, Some(LINK_NONCE))] {
        let result = verify_delegation(chain.clone(), aud, nonce).await;
        assert_input_error(result, "Either both");
    }
}

#[pollster::test]
async fn verify_delegation_of_a_plain_sd_jwt() {
    let issued = issue(SDJWTDigestAlgorithm::Sha256).await;
    for (aud, nonce) in [(None, None), (Some(LINK_AUD), Some(LINK_NONCE))] {
        let result = verify_delegation(issued.clone(), aud, nonce).await;
        assert_input_error(result, "Not a Delegate SD-JWT");
    }
}

#[pollster::test]
async fn verify_delegation_rejects_a_final_kb_jwt() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let presentation = present(chain, ISSUER_KEY_2, 0).await;
    let result = verify_delegation(presentation, None, None).await;
    assert_input_error(result, "must not end with a Key Binding JWT");
}

#[pollster::test]
async fn sha384_chain_round_trips() {
    let hop1 = first_hop_with(
        SDJWTDigestAlgorithm::Sha384,
        vec![bound_payload("a")],
        ChainBindingMode::SdHash,
    )
    .await;
    let hop2 = next_hop(
        hop1,
        ISSUER_KEY_2,
        0,
        vec![bound_to("b", holder_jwk())],
        ChainBindingMode::SdHash,
    )
    .await;
    assert_eq!(payload(&link_jwt(&hop2, 1))["_sd_alg"], "sha-384");
    let presentation = present(hop2, HOLDER_KEY, 0).await;
    let verifier = verify_kb(presentation).await.unwrap();
    assert_eq!(delegate_payloads(&verifier).len(), 2);
    assert_eq!(last_payload(&verifier)["name"], "b");
}

#[pollster::test]
async fn link_sd_alg_mismatch_is_rejected() {
    let chain = first_hop_with(
        SDJWTDigestAlgorithm::Sha384,
        vec![bound_payload("a")],
        ChainBindingMode::SdHash,
    )
    .await;
    // Alternatives hashed with sha-384 do not resolve under the claimed sha-512.
    let other = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        claims.insert("_sd_alg".into(), json!("sha-512"));
    });
    let result = verify(other).await;
    assert!(
        matches!(result, Err(Error::InvalidDelegatePayload(_))),
        "{:?}",
        result.err()
    );

    let unsupported = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        claims.insert("_sd_alg".into(), json!("sha-1"));
    });
    let result = verify(unsupported).await;
    assert_input_error(result, "Unsupported SD-JWT hash algorithm");
}

#[pollster::test]
async fn link_alg_outside_the_allowlist_is_rejected() {
    let issued = issue_bound_to(
        SDJWTDigestAlgorithm::Sha256,
        serde_json::from_str(ED25519_JWK).unwrap(),
    )
    .await;
    let mut eddsa_holder =
        SDJWTHolder::new(issuer_verifier(), Some(ed25519_signer()), issued, COMPACT)
            .await
            .unwrap();
    let chain = delegate_with(
        &mut eddsa_holder,
        vec![terminal_payload("a")],
        None,
        ChainBindingMode::SdHash,
    )
    .await;

    let result = verify_with(Box::new(builtin_verifier(ALGS)), chain.clone(), None, None).await;
    assert!(
        matches!(
            result,
            Err(Error::AlgorithmNotAllowed {
                component: SDJWTComponent::ChainLink(0),
                ..
            })
        ),
        "{:?}",
        result.err()
    );
    verify_with(
        Box::new(builtin_verifier(&[DEFAULT_SIGNING_ALG, "EdDSA"])),
        chain,
        None,
        None,
    )
    .await
    .unwrap();
}

#[pollster::test]
async fn chain_in_json_serialization_is_rejected() {
    let flattened = issue_in(
        SDJWTDigestAlgorithm::Sha256,
        holder_jwk(),
        SDJWTSerializationFormat::FlattenedJson,
    )
    .await;
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let link = link_jwt(&chain, 0);
    let mut nested: Value = serde_json::from_str(&flattened).unwrap();
    nested["header"]["kb_jwt"] = json!(flattened.clone());
    let mut tilde: Value = serde_json::from_str(&flattened).unwrap();
    tilde["header"]["kb_jwt"] = json!(format!("{link}~"));
    let mut in_disclosures: Value = serde_json::from_str(&flattened).unwrap();
    in_disclosures["header"]["disclosures"]
        .as_array_mut()
        .unwrap()
        .push(json!(link));

    let general = issue_in(
        SDJWTDigestAlgorithm::Sha256,
        holder_jwk(),
        SDJWTSerializationFormat::GeneralJson,
    )
    .await;
    let mut general_nested: Value = serde_json::from_str(&general).unwrap();
    general_nested["signatures"][0]["header"]["kb_jwt"] = json!(flattened.clone());

    for (input, format) in [
        (nested, SDJWTSerializationFormat::FlattenedJson),
        (tilde, SDJWTSerializationFormat::FlattenedJson),
        (in_disclosures, SDJWTSerializationFormat::FlattenedJson),
        (general_nested, SDJWTSerializationFormat::GeneralJson),
    ] {
        for aud_nonce in [None, Some((AUD, NONCE))] {
            let result = SDJWTVerifier::new(
                issuer_verifier(),
                input.to_string(),
                aud_nonce.map(|(a, _)| a.to_owned()),
                aud_nonce.map(|(_, n)| n.to_owned()),
                format.clone(),
            )
            .await;
            assert!(
                matches!(&result, Err(Error::InvalidInput(msg)) if msg == JSON_CHAIN_ERROR),
                "{input}: {:?}",
                result.err()
            );
        }
    }

    let result = SDJWTVerifier::verify_delegation(
        issuer_verifier(),
        flattened.clone(),
        None,
        None,
        SDJWTSerializationFormat::FlattenedJson,
        SDJWTVerifierOptions::default(),
    )
    .await;
    assert!(
        matches!(&result, Err(Error::InvalidInput(msg)) if msg == JSON_CHAIN_ERROR),
        "{:?}",
        result.err()
    );

    // A plain SD-JWT in JSON still verifies.
    let verifier = SDJWTVerifier::new(
        issuer_verifier(),
        flattened,
        None,
        None,
        SDJWTSerializationFormat::FlattenedJson,
    )
    .await
    .unwrap();
    assert!(verifier.delegation.is_none());
}

#[pollster::test]
async fn thirty_two_links_verify() {
    let keys = [
        (HOLDER_KEY, holder_jwk()),
        (ISSUER_KEY_2, jwk_of(ISSUER_PUBLIC_KEY_2)),
    ];
    let mut chain = issue(SDJWTDigestAlgorithm::Sha256).await;
    for hop in 0..MAX_DELEGATION_DEPTH {
        let (signing_key, _) = &keys[hop % 2];
        let (_, next_jwk) = &keys[(hop + 1) % 2];
        let mut current = holder(chain, Some(*signing_key)).await;
        chain = delegate_with(
            &mut current,
            vec![bound_to(&format!("hop-{hop}"), next_jwk.clone())],
            None,
            ChainBindingMode::SdHash,
        )
        .await;
    }
    let verifier = verify(chain.clone()).await.unwrap();
    assert_eq!(delegate_payloads(&verifier).len(), MAX_DELEGATION_DEPTH);
    assert_eq!(cnfs(&verifier).len(), MAX_DELEGATION_DEPTH);
    assert_eq!(
        last_payload(&verifier)["name"],
        format!("hop-{}", MAX_DELEGATION_DEPTH - 1)
    );

    let (kb_key, _) = &keys[MAX_DELEGATION_DEPTH % 2];
    verify_kb(present(chain, kb_key, 0).await).await.unwrap();
}

// ---- Each component is processed with its own Disclosures ----

/// Asserts the result is `InvalidDisclosure`.
fn assert_invalid_disclosure(result: Result<SDJWTVerifier>) {
    assert!(
        matches!(result, Err(Error::InvalidDisclosure(_))),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn issuer_disclosure_in_a_link_segment_is_rejected() {
    // issuer_jwt_hash leaves the Issuer Disclosures out of the binding, so moving one keeps it valid.
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::IssuerJwtHash).await;
    let mut parts = segments(&chain);
    let moved = parts[0].remove(1);
    parts[1].push(moved);
    let moved_chain = join_segments(&parts);
    assert_invalid_disclosure(verify(moved_chain.clone()).await);
    assert_invalid_disclosure(verify_delegation(moved_chain, None, None).await);

    // Control: dropping it from the Issuer segment alone verifies.
    let mut parts = segments(&chain);
    parts[0].remove(1);
    verify(join_segments(&parts)).await.unwrap();
}

#[pollster::test]
async fn link_disclosure_in_the_issuer_segment_is_rejected() {
    let chain = first_hop(
        vec![bound_payload("a"), bound_payload("b")],
        ChainBindingMode::IssuerJwtHash,
    )
    .await;
    let mut parts = segments(&chain);
    // Alternative "b" is moved into the Issuer segment; "a" stays disclosed by its link.
    let moved = parts[1].remove(2);
    parts[0].push(moved);
    let moved_chain = join_segments(&parts);
    assert_invalid_disclosure(verify(moved_chain.clone()).await);
    assert_invalid_disclosure(verify_delegation(moved_chain, None, None).await);
}

#[pollster::test]
async fn unreferenced_disclosure_in_a_link_segment_is_rejected() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let stray = b64(br#"["c2FsdA", {"name": "stray"}]"#);
    let mut parts = segments(&chain);
    parts[1].push(stray);
    let tampered = join_segments(&parts);
    assert_invalid_disclosure(verify(tampered.clone()).await);
    assert_invalid_disclosure(verify_delegation(tampered, None, None).await);
}

#[pollster::test]
async fn same_disclosures_on_two_links_are_accepted() {
    use sd_jwt_rs::{DelegateDisclosure, DelegationOptions};
    let nested = b64(br#"["s1", "scope", "read"]"#);
    let mut payload = bound_payload("a");
    payload["_sd"] = json!([sha256(&nested)]);
    let outer = b64(json!(["s2", payload]).to_string().as_bytes());
    let prepared = DelegateDisclosure::from_encoded(outer.clone(), vec![nested.clone()]).unwrap();

    let mut chain = issue(SDJWTDigestAlgorithm::Sha256).await;
    for key in [HOLDER_KEY, ISSUER_KEY_2] {
        chain = holder(chain, Some(key))
            .await
            .delegate_with_disclosures(
                vec![prepared.clone()],
                LINK_AUD.into(),
                LINK_NONCE.into(),
                DelegationOptions::default(),
            )
            .await
            .unwrap();
    }
    let parts = segments(&chain);
    assert_eq!(parts[1][1..], [outer, nested.clone()]);
    assert_eq!(parts[2][1..], parts[1][1..]);

    let verifier = verify_kb(present(chain.clone(), ISSUER_KEY_2, 0).await)
        .await
        .unwrap();
    let mut expected = bound_payload("a");
    expected["scope"] = json!("read");
    assert_eq!(
        delegate_payloads(&verifier),
        &vec![vec![as_map(expected.clone())], vec![as_map(expected)]]
    );

    // Each link still needs its own copy: link 1's does not serve link 0.
    let mut moved = parts;
    moved[1].retain(|part| part != &nested);
    assert!(verify(join_segments(&moved)).await.is_err());

    // Withholding it would leave link 0's copy, which `sd_hash` covers.
    let mut delegate_holder = holder(chain, Some(ISSUER_KEY_2)).await;
    delegate_holder.withhold_disclosures(HashSet::from([nested]));
    assert!(delegate_holder
        .create_presentation(Map::new(), None, None)
        .await
        .is_err());
}

#[pollster::test]
async fn issuer_digest_on_a_link_is_an_undisclosed_alternative() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let issuer_digest = payload(&segments(&chain)[0][0])["_sd"][0].clone();
    let with_digest = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        claims["delegate_payload"]
            .as_array_mut()
            .unwrap()
            .push(json!({"...": issuer_digest}));
    });
    let verifier = verify(with_digest).await.unwrap();
    assert_eq!(last_payload(&verifier), &as_map(bound_payload("a")));
}

#[pollster::test]
async fn digest_repeated_within_a_link_is_rejected() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let repeated_alternative = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        let alternatives = claims["delegate_payload"].as_array_mut().unwrap();
        alternatives.push(alternatives[0].clone());
    });
    // Two alternatives that refer to the same undisclosed digest.
    let outer = |name: &str| {
        let payload = json!({"name": name, "_sd": [sha256("shared")]});
        b64(json!(["salt", payload]).to_string().as_bytes())
    };
    let (a, b) = (outer("a"), outer("b"));
    let mut parts = segments(&edit_link(&chain, 0, HOLDER_KEY, |header, claims| {
        header.insert("typ".into(), json!("kb+sd-jwt"));
        claims.insert(
            "delegate_payload".into(),
            json!([{"...": sha256(&a)}, {"...": sha256(&b)}]),
        );
    }));
    parts[1].truncate(1);
    parts[1].extend([a, b]);
    for result in [
        verify(repeated_alternative).await,
        verify_delegation(join_segments(&parts), None, None).await,
    ] {
        assert!(
            matches!(result, Err(Error::DuplicateDigestError(_))),
            "{:?}",
            result.err()
        );
    }
}

// ---- Claims, keys and hashes of a link ----

fn sha256(input: &str) -> String {
    use sha2::{Digest, Sha256};
    b64(&Sha256::digest(input.as_bytes()))
}

fn sha384(input: &str) -> String {
    use sha2::{Digest, Sha384};
    b64(&Sha384::digest(input.as_bytes()))
}

async fn issue_claims(
    digest_algorithm: SDJWTDigestAlgorithm,
    claims: Value,
    jwk: Option<Value>,
) -> String {
    SDJWTIssuer::new(signer(ISSUER_KEY))
        .with_digest_algorithm(digest_algorithm)
        .issue_sd_jwt(
            claims,
            ClaimsForSelectiveDisclosureStrategy::TopLevel,
            jwk.map(|jwk| serde_json::from_value(jwk).unwrap()),
            false,
            COMPACT,
        )
        .await
        .unwrap()
}

/// Claims of a hand-built link bound by `sd_hash`.
fn link_claims(delegate_payload: Value, sd_alg: &str, sd_hash: String) -> Map<String, Value> {
    as_map(json!({
        "delegate_payload": delegate_payload,
        "_sd_alg": sd_alg,
        "iat": now(),
        "aud": LINK_AUD,
        "nonce": LINK_NONCE,
        "sd_hash": sd_hash,
    }))
}

fn link_header(typ: &str) -> Map<String, Value> {
    as_map(json!({"alg": "ES256", "typ": typ}))
}

/// `issued` (ending in `~`) followed by one inline terminal link signed with HOLDER_KEY.
fn hand_built_terminal_chain(issued: &str) -> String {
    let link = sign_jws(
        &link_header("kb+sd-jwt"),
        &link_claims(json!([{"scope": "x"}]), "sha-256", sha256(issued)),
        HOLDER_KEY,
        Algorithm::ES256,
    );
    format!("{issued}~{link}~")
}

#[pollster::test]
async fn delegate_payload_cannot_override_issuer_claims() {
    let issuer_exp = now() + 3600;
    let status = json!({"status_list": {"idx": 1, "uri": "https://issuer.example.com/status"}});
    let issued = issue_claims(
        SDJWTDigestAlgorithm::Sha256,
        json!({
            "iss": "https://issuer.example.com",
            "exp": issuer_exp,
            "given_name": "John",
            "status": status.clone()
        }),
        Some(holder_jwk()),
    )
    .await;
    let holder_values = json!({
        "iss": "https://holder.example.com",
        "exp": now() + 7200,
        "given_name": "Mallory",
        "status": {"status_list": {"idx": 0, "uri": "https://holder.example.com/status"}},
        "scope": "everything"
    });
    let mut delegating = holder(issued, Some(HOLDER_KEY)).await;
    let chain = delegate_with(
        &mut delegating,
        vec![holder_values.clone()],
        None,
        ChainBindingMode::SdHash,
    )
    .await;

    let verifier = verify(chain).await.unwrap();
    let claims = verifier.verified_claims.as_object().unwrap();
    assert_eq!(claims["iss"], "https://issuer.example.com");
    assert_eq!(claims["exp"], issuer_exp);
    assert_eq!(claims["given_name"], "John");
    assert_eq!(claims["status"], status);
    assert!(!claims.contains_key("scope"));
    assert_eq!(link_payload(&verifier, 0), &as_map(holder_values));
}

#[pollster::test]
async fn issuer_cnf_stays_the_issuers_after_a_chain() {
    let hop1 = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let hop2 = next_hop(
        hop1,
        ISSUER_KEY_2,
        0,
        vec![bound_to("b", jwk_of(ISSUER_PUBLIC_KEY))],
        ChainBindingMode::SdHash,
    )
    .await;
    let verifier = verify(hop2).await.unwrap();
    assert_eq!(
        verifier.verified_claims["cnf"],
        json!({"jwk": holder_jwk()})
    );
    assert_eq!(
        cnfs(&verifier),
        &vec![
            vec![jwk(jwk_of(ISSUER_PUBLIC_KEY_2))],
            vec![jwk(jwk_of(ISSUER_PUBLIC_KEY))]
        ]
    );
}

/// Records every Key Binding request it is asked to verify.
struct RecordingVerifier {
    inner: SDJWTSignatureVerifierBuiltin,
    requests: Arc<Mutex<Vec<SDJWTKeyRequest>>>,
}

#[async_trait]
impl SDJWTSignatureVerifier for RecordingVerifier {
    fn allowed_algs(&self, role: SDJWTSignatureRole) -> Result<Vec<String>> {
        self.inner.allowed_algs(role)
    }

    async fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        request: &SDJWTKeyRequest,
    ) -> Result<()> {
        if request.role == SDJWTSignatureRole::KeyBindingJwt {
            self.requests.lock().unwrap().push(request.clone());
        }
        self.inner.verify(message, signature, request).await
    }
}

/// An ES256 signer that puts every key-identifying header parameter in its JWSs.
fn signer_with_header_hints(pem: &str) -> Box<dyn SDJWTSigner> {
    Box::new(
        SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(
            EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
            DEFAULT_SIGNING_ALG,
        ))
        .unwrap()
        .with_kid("hint-kid")
        .with_x5c(vec![vec![1, 2, 3]])
        .with_jku("https://keys.example.com/jwks")
        .with_x5u("https://keys.example.com/cert")
        .with_x5t(&b64(&[1; 20]))
        .with_x5t_s256(&b64(&[2; 32])),
    )
}

#[pollster::test]
async fn chain_key_requests_name_only_the_bound_key() {
    let mut delegating = SDJWTHolder::new(
        issuer_verifier(),
        Some(signer_with_header_hints(HOLDER_KEY)),
        issue(SDJWTDigestAlgorithm::Sha256).await,
        COMPACT,
    )
    .await
    .unwrap();
    let chain = delegate_with(
        &mut delegating,
        vec![bound_payload("a")],
        None,
        ChainBindingMode::SdHash,
    )
    .await;
    let presentation = SDJWTHolder::new(
        issuer_verifier(),
        Some(signer_with_header_hints(ISSUER_KEY_2)),
        chain,
        COMPACT,
    )
    .await
    .unwrap()
    .create_presentation(Map::new(), Some(NONCE.to_owned()), Some(AUD.to_owned()))
    .await
    .unwrap();

    let requests = Arc::new(Mutex::new(Vec::new()));
    let recording = RecordingVerifier {
        inner: builtin_verifier(ALGS),
        requests: requests.clone(),
    };
    verify_with(Box::new(recording), presentation, Some(AUD), Some(NONCE))
        .await
        .unwrap();
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2, "the link and the final KB-JWT");
    for (request, bound) in requests
        .iter()
        .zip([holder_jwk(), jwk_of(ISSUER_PUBLIC_KEY_2)])
    {
        assert_eq!(request.alg, DEFAULT_SIGNING_ALG);
        let key: Value = serde_json::from_str(request.jwk.as_deref().unwrap()).unwrap();
        assert_eq!(key, bound);
        assert!(request.iss.is_none() && request.kid.is_none() && request.x5c.is_none());
        assert!(request.jku.is_none() && request.x5u.is_none());
        assert!(request.x5t.is_none() && request.x5t_s256.is_none());
    }
}

#[pollster::test]
async fn delegate_refuses_too_many_alternatives() {
    let mut delegating = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    let alternatives = |count: usize| {
        (0..count)
            .map(|i| bound_payload(&format!("alt-{i}")))
            .collect::<Vec<_>>()
    };
    let result = delegating
        .delegate(
            alternatives(MAX_DELEGATE_ALTERNATIVES + 1),
            LINK_AUD.to_owned(),
            LINK_NONCE.to_owned(),
            ClaimsToForward::None,
            None,
            ChainBindingMode::SdHash,
        )
        .await;
    assert!(
        matches!(result, Err(Error::InvalidDelegatePayload(_))),
        "{result:?}"
    );
    let chain = delegate_with(
        &mut delegating,
        alternatives(MAX_DELEGATE_ALTERNATIVES),
        None,
        ChainBindingMode::SdHash,
    )
    .await;
    assert_eq!(segments(&chain)[1].len(), MAX_DELEGATE_ALTERNATIVES + 1);
}

#[pollster::test]
async fn too_many_alternatives_in_a_link_are_rejected() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let with_decoys = |decoys: usize| {
        edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
            let elements = claims["delegate_payload"].as_array_mut().unwrap();
            elements.extend((0..decoys).map(|i| json!({"...": format!("decoy-{i}")})));
        })
    };
    verify(with_decoys(MAX_DELEGATE_ALTERNATIVES - 1))
        .await
        .unwrap();
    let result = verify(with_decoys(MAX_DELEGATE_ALTERNATIVES)).await;
    assert!(
        matches!(&result, Err(Error::InvalidDelegatePayload(msg)) if msg.contains("at most")),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn link_with_alg_none_or_hmac_names_the_link() {
    let hop1 = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let chain = next_hop(
        hop1,
        ISSUER_KEY_2,
        0,
        vec![terminal_payload("b")],
        ChainBindingMode::SdHash,
    )
    .await;
    for (n, pem) in [(0, HOLDER_KEY), (1, ISSUER_KEY_2)] {
        for alg in ["none", "HS256"] {
            let edited = edit_link(&chain, n, pem, |header, _| {
                header.insert("alg".into(), json!(alg));
            });
            let result = verify(edited).await;
            assert!(
                matches!(
                    &result,
                    Err(Error::AlgorithmNotAllowed { component, .. })
                        if *component == SDJWTComponent::ChainLink(n)
                ),
                "{:?}",
                result.err()
            );
        }
    }
}

#[cfg(feature = "delegate-transaction-data")]
#[pollster::test]
async fn mistake_in_the_own_request_does_not_look_like_a_wrong_chain() {
    use sd_jwt_rs::{
        DelegateDisclosure, DelegateFormat, DelegateTransactionData, DelegateTransactionRequest,
        TransactionHashing,
    };
    let transaction = DelegateTransactionData::new(
        vec!["car".into()],
        DelegateFormat::DsdJwt,
        DelegateDisclosure::new(bound_payload("a")).unwrap(),
    )
    .unwrap()
    .encode()
    .unwrap();
    let request = |transactions| DelegateTransactionRequest {
        credential_id: "car".into(),
        transactions,
        transaction_hashing: TransactionHashing::Disabled,
    };
    let chain = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY))
        .await
        .delegate_from_transaction_data(
            &request(vec![transaction.clone()]),
            LINK_AUD.into(),
            LINK_NONCE.into(),
            Default::default(),
        )
        .await
        .unwrap();
    // A chain that repeats a digest is a `DuplicateDigestError`, too.
    let result = SDJWTVerifier::verify_delegation_from_transaction_data(
        issuer_verifier(),
        chain,
        LINK_AUD.into(),
        LINK_NONCE.into(),
        &request(vec![transaction.clone(), transaction]),
        SDJWTVerifierOptions::default(),
    )
    .await;
    assert_input_error(result, "Invalid delegation transaction: ");
}

#[pollster::test]
async fn verifier_without_holder_algorithms_does_not_blame_the_chain() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let issuer_only = SDJWTSignatureVerifierBuiltin::new(ALGS, None)
        .with_issuer_verifying_key(SDJWTKeyWithAlg::new(
            DecodingKey::from_ec_pem(ISSUER_PUBLIC_KEY.as_bytes()).unwrap(),
            DEFAULT_SIGNING_ALG,
        ))
        .unwrap();
    let result = verify_with(Box::new(issuer_only), chain, None, None).await;
    assert!(
        matches!(result, Err(Error::KeyNotFound(_))),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn chain_from_an_issuer_jwt_without_cnf_is_rejected() {
    let claims = json!({"iss": "https://issuer.example.com", "given_name": "John"});
    let unbound = issue_claims(SDJWTDigestAlgorithm::Sha256, claims.clone(), None).await;
    let result = verify(hand_built_terminal_chain(&unbound)).await;
    assert!(
        matches!(result, Err(Error::ChainSignatureFailed { link: 0, .. })),
        "{:?}",
        result.err()
    );
    // Control: the same link over an Issuer JWT binding HOLDER_KEY verifies.
    let bound = issue_claims(SDJWTDigestAlgorithm::Sha256, claims, Some(holder_jwk())).await;
    verify(hand_built_terminal_chain(&bound)).await.unwrap();
}

#[pollster::test]
async fn expired_issuer_jwt_with_valid_links_is_rejected() {
    let claims =
        |exp: i64| json!({"iss": "https://issuer.example.com", "given_name": "John", "exp": exp});
    let expired = issue_claims(
        SDJWTDigestAlgorithm::Sha256,
        claims(PAST_EXP),
        Some(holder_jwk()),
    )
    .await;
    let result = verify(hand_built_terminal_chain(&expired)).await;
    assert!(
        matches!(&result, Err(Error::Expired(SDJWTComponent::IssuerJwt))),
        "{:?}",
        result.err()
    );
    let valid = issue_claims(
        SDJWTDigestAlgorithm::Sha256,
        claims(now() + 3600),
        Some(holder_jwk()),
    )
    .await;
    verify(hand_built_terminal_chain(&valid)).await.unwrap();
}

/// Asserts that link 0 re-signed with `typ` (removed when `None`) is a `ChainTypMismatch`.
async fn assert_link_typ_rejected(typ: Option<&str>) {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let tampered = edit_link(&chain, 0, HOLDER_KEY, |header, _| {
        match typ {
            Some(typ) => header.insert("typ".into(), json!(typ)),
            None => header.remove("typ"),
        };
    });
    let result = verify(tampered).await;
    assert!(
        matches!(result, Err(Error::ChainTypMismatch { link: 0, .. })),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn link_without_typ_is_rejected() {
    assert_link_typ_rejected(None).await;
}

#[pollster::test]
async fn kb_jwt_typ_on_a_link_is_rejected() {
    assert_link_typ_rejected(Some("kb+jwt")).await;
}

#[pollster::test]
async fn expired_link_payload_is_rejected() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let expired = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        claims.insert("exp".into(), json!(PAST_EXP));
    });
    let result = verify(expired).await;
    assert!(
        matches!(&result, Err(Error::ChainExpired { component: SDJWTComponent::ChainLink(0), exp }) if *exp == PAST_EXP as f64),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn not_yet_valid_link_payload_is_rejected() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let early = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        claims.insert("nbf".into(), json!(FUTURE_NBF));
    });
    let result = verify(early).await;
    assert!(
        matches!(&result, Err(Error::ChainNotYetValid { component: SDJWTComponent::ChainLink(0), nbf }) if *nbf == FUTURE_NBF as f64),
        "{:?}",
        result.err()
    );
}

/// `chain` with its first two Issuer Disclosures swapped.
fn swap_issuer_disclosures(chain: &str) -> String {
    let mut parts = segments(chain);
    parts[0].swap(1, 2);
    join_segments(&parts)
}

#[pollster::test]
async fn reordered_issuer_disclosures_break_sd_hash() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let result = verify(swap_issuer_disclosures(&chain)).await;
    assert!(
        matches!(result, Err(Error::InvalidChainBinding { link: 0 })),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn reordered_issuer_disclosures_are_fine_under_issuer_jwt_hash() {
    // issuer_jwt_hash does not cover the Disclosures, and their order does not matter to the Issuer component.
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::IssuerJwtHash).await;
    verify(swap_issuer_disclosures(&chain)).await.unwrap();
}

#[pollster::test]
async fn added_issuer_disclosure_breaks_sd_hash() {
    let issued = issue(SDJWTDigestAlgorithm::Sha256).await;
    let mut delegating = holder(issued.clone(), Some(HOLDER_KEY)).await;
    let chain = delegating
        .delegate(
            vec![bound_payload("a")],
            LINK_AUD.to_owned(),
            LINK_NONCE.to_owned(),
            ClaimsToForward::Selected(as_map(json!({"given_name": true}))),
            None,
            ChainBindingMode::SdHash,
        )
        .await
        .unwrap();
    let mut parts = segments(&chain);
    let unforwarded = issued
        .trim_end_matches('~')
        .split('~')
        .skip(1)
        .find(|d| !parts[0].iter().any(|kept| kept == d))
        .unwrap()
        .to_owned();
    parts[0].push(unforwarded);
    let result = verify(join_segments(&parts)).await;
    assert!(
        matches!(result, Err(Error::InvalidChainBinding { link: 0 })),
        "{:?}",
        result.err()
    );
}

/// A sha-384 Issuer JWT, a hand-built sha-256 link bound with `binding_alg`, and a final KB-JWT.
async fn mixed_algorithm_chain(binding_alg: SDJWTDigestAlgorithm) -> String {
    let issued = issue(SDJWTDigestAlgorithm::Sha384).await;
    let disclosure = b64(json!(["c2FsdA", bound_payload("a")]).to_string().as_bytes());
    let binding = match binding_alg {
        SDJWTDigestAlgorithm::Sha256 => sha256(&issued),
        _ => sha384(&issued),
    };
    let link = sign_jws(
        &link_header("kb-sd-jwt+kb"),
        &link_claims(json!([{"...": sha256(&disclosure)}]), "sha-256", binding),
        HOLDER_KEY,
        Algorithm::ES256,
    );
    let kb_jwt = sign_jws(
        &as_map(json!({"alg": "ES256", "typ": "kb+jwt"})),
        &as_map(json!({
            "aud": AUD,
            "nonce": NONCE,
            "iat": now(),
            "sd_hash": sha256(&format!("{link}~{disclosure}~"))
        })),
        ISSUER_KEY_2,
        Algorithm::ES256,
    );
    format!("{issued}~{link}~{disclosure}~{kb_jwt}")
}

#[pollster::test]
async fn mixed_digest_algorithms_along_the_chain() {
    let verifier = verify_kb(mixed_algorithm_chain(SDJWTDigestAlgorithm::Sha384).await)
        .await
        .unwrap();
    assert_eq!(last_payload(&verifier)["name"], "a");

    let result = verify_kb(mixed_algorithm_chain(SDJWTDigestAlgorithm::Sha256).await).await;
    assert!(
        matches!(result, Err(Error::InvalidChainBinding { link: 0 })),
        "{:?}",
        result.err()
    );
}

// ---- Opting in ----

#[pollster::test]
async fn chain_is_rejected_unless_the_caller_opts_in() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let presentation = present(chain.clone(), ISSUER_KEY_2, 0).await;
    for input in [chain, presentation] {
        let (aud, nonce) = if input.ends_with('~') {
            (None, None)
        } else {
            (Some(AUD.to_owned()), Some(NONCE.to_owned()))
        };
        let results = [
            SDJWTVerifier::new(
                issuer_verifier(),
                input.clone(),
                aud.clone(),
                nonce.clone(),
                COMPACT,
            )
            .await,
            SDJWTVerifier::new_with_options(
                issuer_verifier(),
                input.clone(),
                aud.clone(),
                nonce.clone(),
                COMPACT,
                SDJWTVerifierOptions::default().with_signature_policy(SDJWTSignaturePolicy::Any),
            )
            .await,
            SDJWTVerifier::new_with_options(
                issuer_verifier(),
                input.clone(),
                aud.clone(),
                nonce.clone(),
                COMPACT,
                SDJWTVerifierOptions::default(),
            )
            .await,
        ];
        for result in results {
            assert_input_error(result, NOT_ACCEPTED);
        }
        let accepted = verify_with(issuer_verifier(), input, aud.as_deref(), nonce.as_deref())
            .await
            .unwrap();
        assert!(accepted.delegation.is_some());
    }
    // A plain SD-JWT needs no opt-in.
    let plain = SDJWTVerifier::new(
        issuer_verifier(),
        issue(SDJWTDigestAlgorithm::Sha256).await,
        None,
        None,
        COMPACT,
    )
    .await
    .unwrap();
    assert!(plain.delegation.is_none());
}

#[pollster::test]
async fn cnfs_align_with_links() {
    let hop1 = first_hop(vec![bound_payload("d")], ChainBindingMode::SdHash).await;
    let hop2 = next_hop(
        hop1,
        ISSUER_KEY_2,
        0,
        vec![terminal_payload("e")],
        ChainBindingMode::SdHash,
    )
    .await;
    let verifier = verify(hop2).await.unwrap();
    assert_eq!(delegate_payloads(&verifier).len(), 2);
    assert_eq!(
        cnfs(&verifier),
        &vec![vec![jwk(jwk_of(ISSUER_PUBLIC_KEY_2))], vec![]]
    );
}

#[pollster::test]
async fn verifier_returns_the_claims_of_every_link() {
    let hop1 = first_hop(vec![bound_payload("d")], ChainBindingMode::SdHash).await;
    let hop2 = next_hop(
        hop1,
        ISSUER_KEY_2,
        0,
        vec![terminal_payload("e")],
        ChainBindingMode::SdHash,
    )
    .await;
    let link_claims = verify(hop2.clone())
        .await
        .unwrap()
        .delegation
        .unwrap()
        .link_claims;
    assert_eq!(link_claims.len(), 2);
    assert_eq!(link_claims[0]["aud"], LINK_AUD);
    assert_eq!(link_claims[0]["nonce"], LINK_NONCE);
    assert!(link_claims.iter().all(|claims| claims["iat"].is_number()));
    // Each entry is the whole payload of that link's JWT.
    assert_eq!(link_claims[0], payload(&link_jwt(&hop2, 0)));
    assert_eq!(link_claims[1], payload(&link_jwt(&hop2, 1)));
}

// ---- Documented behaviour ----

#[pollster::test]
async fn link_used_as_the_final_kb_jwt_is_rejected() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let link = segments(&chain)[1].clone();
    let link_typed = sign_jws(
        &link_header("kb-sd-jwt+kb"),
        &as_map(json!({
            "aud": AUD,
            "nonce": NONCE,
            "iat": now(),
            "sd_hash": sha256(&format!("{}~{}~", link[0], link[1]))
        })),
        ISSUER_KEY_2,
        Algorithm::ES256,
    );
    let result = verify_kb(format!("{chain}{link_typed}")).await;
    assert_input_error(result, "Invalid header type");
}

/// `chain` with link 0 re-signed after setting `claim` to `value`.
fn with_link_claim(chain: &str, claim: &str, value: Value) -> String {
    edit_link(chain, 0, HOLDER_KEY, |_, claims| {
        claims.insert(claim.into(), value);
    })
}

#[pollster::test]
async fn fractional_link_iat_is_accepted() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    verify(with_link_claim(&chain, "iat", json!(now() as f64 - 10.5)))
        .await
        .unwrap();
}

#[pollster::test]
async fn huge_link_iat_is_rejected_as_future() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let result = verify(with_link_claim(&chain, "iat", json!(1e15))).await;
    assert_input_error(result, "`iat` is in the future");
}

#[pollster::test]
async fn negative_link_iat_is_accepted_as_not_in_the_future() {
    // A link `iat` is checked only for being in the future; there is no maximum age.
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    verify(with_link_claim(&chain, "iat", json!(-1)))
        .await
        .unwrap();
}

#[pollster::test]
async fn link_exp_as_a_string_is_rejected() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let result = verify(with_link_claim(&chain, "exp", json!("4102444800"))).await;
    assert_input_error(result, "`exp` is not a valid NumericDate");
}

#[pollster::test]
async fn issuer_jwt_hash_lets_a_holder_renarrow_the_preceding_link_only_to_an_alternative_binding_the_same_key(
) {
    // This follows from the draft's `issuer_jwt_hash`, which covers the preceding JWT and none of its Disclosures.
    let hop1 = first_hop(
        vec![
            bound_to("A", jwk_of(ISSUER_PUBLIC_KEY_2)),
            bound_to("B", jwk_of(ISSUER_PUBLIC_KEY)),
            bound_to("C", jwk_of(ISSUER_PUBLIC_KEY_2)),
        ],
        ChainBindingMode::SdHash,
    )
    .await;
    let alternatives = segments(&hop1)[1].clone();
    let hop2 = next_hop(
        hop1,
        ISSUER_KEY_2,
        0,
        vec![terminal_payload("t")],
        ChainBindingMode::IssuerJwtHash,
    )
    .await;
    let with_link0_disclosure = |disclosure: &str| {
        let mut parts = segments(&hop2);
        parts[1] = vec![parts[1][0].clone(), disclosure.to_owned()];
        join_segments(&parts)
    };
    assert_eq!(
        link_payload(&verify(hop2.clone()).await.unwrap(), 0)["name"],
        "A"
    );

    // Re-narrowed to C, which binds the key that signed link 1: still verifies.
    let renarrowed = verify(with_link0_disclosure(&alternatives[3]))
        .await
        .unwrap();
    assert_eq!(link_payload(&renarrowed, 0)["name"], "C");

    // Re-narrowed to B, which binds another key: link 1's signature no longer verifies.
    let result = verify(with_link0_disclosure(&alternatives[2])).await;
    assert!(
        matches!(result, Err(Error::ChainSignatureFailed { link: 1, .. })),
        "{:?}",
        result.err()
    );

    // A Disclosure for no stub of link 0 cannot stand in for its alternative.
    let substitute = b64(
        json!(["c2FsdA", bound_to("X", jwk_of(ISSUER_PUBLIC_KEY_2))])
            .to_string()
            .as_bytes(),
    );
    let result = verify(with_link0_disclosure(&substitute)).await;
    assert!(
        matches!(result, Err(Error::InvalidDelegatePayload(_))),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn verify_delegation_does_not_compare_the_last_links_key_with_the_callers() {
    // The caller holds HOLDER_KEY; the last link binds ISSUER_KEY_2. The caller must compare `delegation.cnfs` with its own key.
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let received = verify_delegation(chain, Some(LINK_AUD), Some(LINK_NONCE))
        .await
        .unwrap();
    let last_keys = cnfs(&received).last().unwrap();
    assert_eq!(last_keys, &vec![jwk(jwk_of(ISSUER_PUBLIC_KEY_2))]);
    assert!(!last_keys.contains(&jwk(holder_jwk())));
}

// ---- Alternative indices ----

/// A first link with alternatives "A" and "B" and a decoy stub before them.
async fn chain_with_a_leading_decoy() -> String {
    let chain = first_hop(
        vec![bound_payload("A"), bound_payload("B")],
        ChainBindingMode::SdHash,
    )
    .await;
    edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        claims["delegate_payload"]
            .as_array_mut()
            .unwrap()
            .insert(0, json!({"...": "decoy-digest"}));
    })
}

fn names(alternatives: &[Map<String, Value>]) -> Vec<&str> {
    alternatives
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect()
}

#[pollster::test]
async fn select_uses_the_index_a_verifier_reports() {
    let chain = chain_with_a_leading_decoy().await;
    let received = verify_delegation(chain.clone(), None, None).await.unwrap();
    assert_eq!(names(&delegate_payloads(&received)[0]), vec!["A", "B"]);

    for (select, expected) in [(None, "A"), (Some(1), "B")] {
        let mut delegate_holder = holder(chain.clone(), Some(ISSUER_KEY_2)).await;
        if let Some(index) = select {
            delegate_holder.select_delegate_alternative(index);
        }
        let presentation = delegate_holder
            .create_presentation(Map::new(), Some(NONCE.to_owned()), Some(AUD.to_owned()))
            .await
            .unwrap();
        let verifier = verify_kb(presentation).await.unwrap();
        assert_eq!(last_payload(&verifier)["name"], expected);
    }

    let mut delegate_holder = holder(chain, Some(ISSUER_KEY_2)).await;
    delegate_holder.select_delegate_alternative(2);
    let result = delegate_holder
        .create_presentation(Map::new(), None, None)
        .await;
    assert!(matches!(result, Err(Error::InvalidInput(_))), "{result:?}");
}

#[pollster::test]
async fn redelegation_selects_by_the_index_a_verifier_reports() {
    let chain = chain_with_a_leading_decoy().await;
    let redelegated = next_hop(
        chain,
        ISSUER_KEY_2,
        1,
        vec![terminal_payload("c")],
        ChainBindingMode::SdHash,
    )
    .await;
    let verifier = verify(redelegated).await.unwrap();
    assert_eq!(link_payload(&verifier, 0)["name"], "B");
}

#[pollster::test]
async fn narrowing_refuses_a_disclosure_that_matches_no_alternative() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let mut parts = segments(&chain);
    parts[1].push(b64(br#"["c2FsdA", {"name": "stray"}]"#));
    let stray = join_segments(&parts);

    let presentation = holder(stray.clone(), Some(ISSUER_KEY_2))
        .await
        .create_presentation(Map::new(), None, None)
        .await;
    assert!(
        matches!(&presentation, Err(Error::InvalidInput(msg)) if msg.contains("matches none")),
        "{presentation:?}"
    );

    let mut delegate_holder = holder(stray, Some(ISSUER_KEY_2)).await;
    let redelegated = delegate_holder
        .delegate(
            vec![terminal_payload("c")],
            LINK_AUD.to_owned(),
            LINK_NONCE.to_owned(),
            ClaimsToForward::None,
            None,
            ChainBindingMode::SdHash,
        )
        .await;
    assert!(
        matches!(&redelegated, Err(Error::InvalidInput(msg)) if msg.contains("matches none")),
        "{redelegated:?}"
    );
}

#[pollster::test]
async fn delegate_needs_a_cnf_jwk_before_it() {
    let issued = issue_claims(
        SDJWTDigestAlgorithm::Sha256,
        json!({"iss": "https://issuer.example.com", "given_name": "John", "cnf": {"kid": "holder-key-1"}}),
        None,
    )
    .await;
    let mut delegating = holder(issued, Some(HOLDER_KEY)).await;
    let result = delegating
        .delegate(
            vec![bound_payload("a")],
            LINK_AUD.to_owned(),
            LINK_NONCE.to_owned(),
            ClaimsToForward::None,
            None,
            ChainBindingMode::SdHash,
        )
        .await;
    assert!(
        matches!(&result, Err(Error::InvalidInput(msg)) if msg.contains("`cnf.jwk`")),
        "{result:?}"
    );

    // A preceding link whose selected alternative binds only a `kid`.
    let chain = first_hop(
        vec![json!({"name": "a", "cnf": {"jwk": jwk_of(ISSUER_PUBLIC_KEY_2)}})],
        ChainBindingMode::SdHash,
    )
    .await;
    let mut parts = segments(&chain);
    let disclosure = b64(json!(["c2FsdA", {"name": "a", "cnf": {"kid": "k"}}])
        .to_string()
        .as_bytes());
    parts[1][1] = disclosure.clone();
    let kid_only = edit_link(&join_segments(&parts), 0, HOLDER_KEY, |_, claims| {
        claims.insert(
            "delegate_payload".into(),
            json!([{"...": sha256(&disclosure)}]),
        );
    });
    let mut delegate_holder = holder(kid_only, Some(ISSUER_KEY_2)).await;
    let result = delegate_holder
        .delegate(
            vec![terminal_payload("c")],
            LINK_AUD.to_owned(),
            LINK_NONCE.to_owned(),
            ClaimsToForward::None,
            None,
            ChainBindingMode::SdHash,
        )
        .await;
    assert!(
        matches!(&result, Err(Error::InvalidInput(msg)) if msg.contains("`cnf.jwk`")),
        "{result:?}"
    );
}

#[cfg(feature = "sync")]
#[test]
fn sync_verifier_verifies_chains() {
    use sd_jwt_rs::sync;

    let chain = pollster::block_on(first_hop(
        vec![bound_payload("a"), bound_payload("b")],
        ChainBindingMode::SdHash,
    ));
    let received = sync::SDJWTVerifier::verify_delegation(
        Box::new(builtin_verifier(ALGS)),
        chain.clone(),
        Some(LINK_AUD.to_owned()),
        Some(LINK_NONCE.to_owned()),
        COMPACT,
        SDJWTVerifierOptions::default(),
    )
    .unwrap();
    assert_eq!(received.delegation.unwrap().delegate_payloads[0].len(), 2);

    let presentation = pollster::block_on(present(chain, ISSUER_KEY_2, 1));
    let not_accepted = sync::SDJWTVerifier::new(
        Box::new(builtin_verifier(ALGS)),
        presentation.clone(),
        Some(AUD.to_owned()),
        Some(NONCE.to_owned()),
        COMPACT,
    );
    assert!(
        matches!(&not_accepted, Err(Error::InvalidInput(msg)) if msg == NOT_ACCEPTED),
        "{:?}",
        not_accepted.err()
    );
    let verifier = sync::SDJWTVerifier::new_with_options(
        Box::new(builtin_verifier(ALGS)),
        presentation,
        Some(AUD.to_owned()),
        Some(NONCE.to_owned()),
        COMPACT,
        accepting_delegation(),
    )
    .unwrap();
    assert!(verifier.verified_claims.get("cnf").is_some());
    let delegation = verifier.delegation.unwrap();
    assert_eq!(delegation.delegate_payloads[0][0]["name"], "b");
    assert_eq!(delegation.cnfs.len(), 1);
}

#[pollster::test]
async fn prepared_nested_disclosures_survive_selection_and_redelegation() {
    use sd_jwt_rs::{DelegateDisclosure, DelegationOptions};
    let mut alice = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    let item = b64(br#"["s1", "drive"]"#);
    let scope = b64(json!(["s2","scope",[{"...":sha384(&item)}]])
        .to_string()
        .as_bytes());
    let mut payload = bound_payload("B");
    payload["_sd"] = json!([sha384(&scope)]);
    let outer = b64(format!(r#"[ "s3", {payload} ]"#).as_bytes());
    let prepared =
        DelegateDisclosure::from_encoded(outer.clone(), vec![item.clone(), scope.clone()]).unwrap();
    let chain = alice
        .delegate_with_disclosures(
            vec![
                DelegateDisclosure::new(bound_payload("A")).unwrap(),
                prepared,
            ],
            LINK_AUD.into(),
            LINK_NONCE.into(),
            DelegationOptions {
                digest_algorithm: Some(SDJWTDigestAlgorithm::Sha384),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let presentation = present(chain.clone(), ISSUER_KEY_2, 1).await;
    let (without_kb, _) = presentation.rsplit_once('~').unwrap();
    assert_eq!(
        &segments(&format!("{without_kb}~"))[1][1..],
        &[outer, item, scope]
    );
    let verified = verify_kb(presentation).await.unwrap();
    assert_eq!(link_payload(&verified, 0)["scope"], json!(["drive"]));
    let next = next_hop(
        chain,
        ISSUER_KEY_2,
        1,
        vec![terminal_payload("C")],
        ChainBindingMode::SdHash,
    )
    .await;
    assert_eq!(
        link_payload(&verify(next).await.unwrap(), 0)["scope"],
        json!(["drive"])
    );
}

#[pollster::test]
async fn prepared_disclosures_reject_invalid_or_unrelated_values() {
    use sd_jwt_rs::{DelegateDisclosure, DelegationOptions};
    let mut alice = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    for invalid in [json!([3, {}]), json!(["s", 42]), json!(["s", "key", {}])] {
        assert!(
            DelegateDisclosure::from_encoded(b64(invalid.to_string().as_bytes()), vec![]).is_err()
        );
    }
    let nested = b64(br#"["salt","scope","drive"]"#);
    let digest = sha256(&nested);
    for payload in [
        json!({}),
        json!({"_sd":[digest,digest]}),
        json!({"_sd":[digest],"scope":"read"}),
        json!({"_sd":[sha384(&nested)]}),
        json!({"_sd":[digest],"_sd_alg":"sha-256"}),
    ] {
        let encoded = b64(json!(["outer", payload]).to_string().as_bytes());
        let prepared = DelegateDisclosure::from_encoded(encoded, vec![nested.clone()]).unwrap();
        assert!(alice
            .delegate_with_disclosures(
                vec![prepared],
                LINK_AUD.into(),
                LINK_NONCE.into(),
                DelegationOptions::default()
            )
            .await
            .is_err());
    }
}

#[cfg(feature = "delegate-transaction-data")]
#[pollster::test]
async fn delegation_transaction_round_trip() {
    use sd_jwt_rs::{
        DelegateDisclosure, DelegateFormat, DelegateTransactionData, DelegateTransactionRequest,
        EncodedDelegateTransaction, TransactionHashing,
    };
    let outer = b64(format!(r#"[ "salt", {} ]"#, bound_payload("B")).as_bytes());
    let encoded = b64(format!(r#"{{ "type":"delegate","credential_ids":["car"],"format":"dSD-JWT+KB","delegate_payload_disclosure":"{outer}","transaction_data_hashes_alg":["sha-384"] }}"#).as_bytes());
    let request = DelegateTransactionRequest {
        credential_id: "car".into(),
        transactions: vec![EncodedDelegateTransaction::parse(&encoded).unwrap()],
        transaction_hashing: TransactionHashing::OpenId4Vp,
    };
    let mut alice = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    let chain = alice
        .delegate_from_transaction_data(
            &request,
            LINK_AUD.into(),
            LINK_NONCE.into(),
            Default::default(),
        )
        .await
        .unwrap();
    let parts = segments(&chain);
    let claims = decode_part(&parts[1][0], 1);
    assert_eq!(parts[1][1], outer);
    assert_eq!(claims["_sd_alg"], "sha-384");
    assert_eq!(claims["transaction_data_hashes_alg"], "sha-384");
    assert_eq!(claims["transaction_data_hashes"], json!([sha384(&encoded)]));
    let verify = |request| {
        SDJWTVerifier::verify_delegation_from_transaction_data(
            issuer_verifier(),
            chain.clone(),
            LINK_AUD.into(),
            LINK_NONCE.into(),
            request,
            SDJWTVerifierOptions::default(),
        )
    };
    let link_claims = verify(&request)
        .await
        .unwrap()
        .delegation
        .unwrap()
        .link_claims;
    assert_eq!(
        link_claims[0]["transaction_data_hashes"],
        json!([sha384(&encoded)])
    );
    let mut other = request.clone();
    other.transactions[0] = request.transactions[0].transaction().encode().unwrap();
    assert_transaction_mismatch(verify(&other).await);
    let mut different = request.clone();
    different.transactions[0] = DelegateTransactionData::new(
        vec!["car".into()],
        DelegateFormat::DsdJwtKb,
        DelegateDisclosure::new(bound_payload("other")).unwrap(),
    )
    .unwrap()
    .with_hash_algorithms(vec!["sha-384".into()])
    .unwrap()
    .encode()
    .unwrap();
    assert_transaction_mismatch(verify(&different).await);
}

#[cfg(feature = "delegate-transaction-data")]
#[pollster::test]
async fn transaction_alternatives_require_the_requested_disclosures() {
    use sd_jwt_rs::{
        DelegateDisclosure, DelegateFormat, DelegateTransactionData, DelegateTransactionRequest,
        TransactionHashing,
    };
    let nested = b64(br#"["s1","scope","drive"]"#);
    let outer = b64(json!(["s2",{"_sd":[sha256(&nested)]}])
        .to_string()
        .as_bytes());
    let make = |disclosure| {
        DelegateTransactionData::new(vec!["car".into()], DelegateFormat::DsdJwt, disclosure)
            .unwrap()
            .encode()
            .unwrap()
    };
    let request = DelegateTransactionRequest {
        credential_id: "car".into(),
        transactions: vec![
            make(DelegateDisclosure::from_encoded(outer.clone(), vec![nested]).unwrap()),
            make(DelegateDisclosure::new(terminal_payload("B")).unwrap()),
        ],
        transaction_hashing: TransactionHashing::Disabled,
    };
    let mut alice = holder(issue(SDJWTDigestAlgorithm::Sha384).await, Some(HOLDER_KEY)).await;
    let chain = alice
        .delegate_from_transaction_data(
            &request,
            LINK_AUD.into(),
            LINK_NONCE.into(),
            Default::default(),
        )
        .await
        .unwrap();
    let claims = decode_part(&segments(&chain)[1][0], 1);
    assert_eq!(claims["_sd_alg"], "sha-256");
    assert!(!claims.contains_key("transaction_data_hashes"));
    let verified = SDJWTVerifier::verify_delegation_from_transaction_data(
        issuer_verifier(),
        chain.clone(),
        LINK_AUD.into(),
        LINK_NONCE.into(),
        &request,
        SDJWTVerifierOptions::default(),
    )
    .await
    .unwrap();
    let delegation = verified.delegation.unwrap();
    assert_eq!(delegation.delegate_payloads[0].len(), 2);
    assert_eq!(delegation.delegate_payloads[0][0]["scope"], "drive");
    let mut partial = request.clone();
    partial.transactions.pop();
    let answers_another_request = SDJWTVerifier::verify_delegation_from_transaction_data(
        issuer_verifier(),
        chain,
        LINK_AUD.into(),
        LINK_NONCE.into(),
        &partial,
        SDJWTVerifierOptions::default(),
    )
    .await;
    assert_transaction_mismatch(answers_another_request);
    partial.transactions[0] = make(DelegateDisclosure::from_encoded(outer, vec![]).unwrap());
    assert!(alice
        .delegate_from_transaction_data(
            &partial,
            LINK_AUD.into(),
            LINK_NONCE.into(),
            Default::default()
        )
        .await
        .is_err());
    let mut wrong = request.clone();
    wrong.credential_id = "other".into();
    assert!(alice
        .delegate_from_transaction_data(
            &wrong,
            LINK_AUD.into(),
            LINK_NONCE.into(),
            Default::default()
        )
        .await
        .is_err());
}

#[cfg(feature = "delegate-transaction-data")]
#[rstest]
#[case::dsd_jwt(sd_jwt_rs::DelegateFormat::DsdJwt, true)]
#[case::dsd_jwt_kb(sd_jwt_rs::DelegateFormat::DsdJwtKb, false)]
#[pollster::test]
async fn transaction_response_may_be_terminal_only_for_dsd_jwt(
    #[case] format: sd_jwt_rs::DelegateFormat,
    #[case] accepted: bool,
) {
    use sd_jwt_rs::{
        DelegateDisclosure, DelegateTransactionData, DelegateTransactionRequest, TransactionHashing,
    };
    let request = DelegateTransactionRequest {
        credential_id: "car".into(),
        transactions: vec![DelegateTransactionData::new(
            vec!["car".into()],
            format,
            DelegateDisclosure::new(bound_payload("a")).unwrap(),
        )
        .unwrap()
        .encode()
        .unwrap()],
        transaction_hashing: TransactionHashing::Disabled,
    };
    let chain = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY))
        .await
        .delegate_from_transaction_data(
            &request,
            LINK_AUD.into(),
            LINK_NONCE.into(),
            Default::default(),
        )
        .await
        .unwrap();
    let terminal = edit_link(&chain, 0, HOLDER_KEY, |header, _| {
        header.insert("typ".into(), json!("kb+sd-jwt"));
    });
    for (input, expected) in [(chain, true), (terminal, accepted)] {
        let result = SDJWTVerifier::verify_delegation_from_transaction_data(
            issuer_verifier(),
            input,
            LINK_AUD.into(),
            LINK_NONCE.into(),
            &request,
            Default::default(),
        )
        .await;
        if expected {
            result.unwrap();
        } else {
            assert_transaction_mismatch(result);
        }
    }
}

#[cfg(feature = "delegate-transaction-data")]
#[rstest]
#[case::optional_binding(sd_jwt_rs::DelegateFormat::DsdJwt)]
#[case::required_binding(sd_jwt_rs::DelegateFormat::DsdJwtKb)]
#[pollster::test]
async fn transaction_hashes_match_in_any_order(#[case] format: sd_jwt_rs::DelegateFormat) {
    use sd_jwt_rs::{
        DelegateDisclosure, DelegateTransactionData, DelegateTransactionRequest, TransactionHashing,
    };
    use sha2::{Digest, Sha512};
    let transactions = ["A", "B"]
        .into_iter()
        .map(|name| {
            DelegateTransactionData::new(
                vec!["car".into()],
                format,
                DelegateDisclosure::new(bound_payload(name)).unwrap(),
            )
            .unwrap()
            .with_hash_algorithms(vec!["sha-512".into()])
            .unwrap()
            .encode()
            .unwrap()
        })
        .collect();
    let request = DelegateTransactionRequest {
        credential_id: "car".into(),
        transactions,
        transaction_hashing: TransactionHashing::OpenId4Vp,
    };
    let mut alice = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    let chain = alice
        .delegate_from_transaction_data(
            &request,
            LINK_AUD.into(),
            LINK_NONCE.into(),
            Default::default(),
        )
        .await
        .unwrap();
    let verify = |input| {
        SDJWTVerifier::verify_delegation_from_transaction_data(
            issuer_verifier(),
            input,
            LINK_AUD.into(),
            LINK_NONCE.into(),
            &request,
            Default::default(),
        )
    };
    verify(chain.clone()).await.unwrap();
    let hashes: Vec<_> = request
        .transactions
        .iter()
        .map(|t| b64(&Sha512::digest(t.as_str().as_bytes())))
        .collect();
    let claims = decode_part(&link_jwt(&chain, 0), 1);
    assert_eq!(claims["transaction_data_hashes_alg"], "sha-512");
    assert_eq!(claims["transaction_data_hashes"], json!(hashes));
    let decoy = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        claims
            .get_mut("delegate_payload")
            .unwrap()
            .as_array_mut()
            .unwrap()
            .push(json!({"...":b64(&Sha512::digest(b"decoy"))}));
    });
    verify(decoy).await.unwrap();
    let missing_alg = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
        claims.remove("transaction_data_hashes_alg");
    });
    assert_transaction_mismatch(verify(missing_alg).await);
    let replace_hashes = |value| {
        edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
            claims.insert("transaction_data_hashes".into(), value);
        })
    };
    for invalid in [
        json!([hashes[0]]),
        json!([hashes[0], hashes[0]]),
        json!([hashes[0], hashes[1], hashes[1]]),
        json!([hashes[0], null]),
    ] {
        assert_transaction_mismatch(verify(replace_hashes(invalid)).await);
    }
    verify(replace_hashes(json!([hashes[1], hashes[0]])))
        .await
        .unwrap();
    // The right hashes, but of an algorithm that the request does not allow.
    let sha256_hashes: Vec<_> = request
        .transactions
        .iter()
        .map(|t| sha256(t.as_str()))
        .collect();
    for (alg, needle) in [("sha-256", "not allow"), ("md5", "invalid")] {
        let other_alg = edit_link(&chain, 0, HOLDER_KEY, |_, claims| {
            claims.insert("transaction_data_hashes_alg".into(), json!(alg));
            claims.insert("transaction_data_hashes".into(), json!(sha256_hashes));
        });
        assert_mismatch_reason(verify(other_alg).await, needle);
    }
}

#[cfg(feature = "delegate-transaction-data")]
#[pollster::test]
async fn chain_with_a_digest_algorithm_the_request_does_not_allow_is_a_mismatch() {
    use sd_jwt_rs::{
        DelegateDisclosure, DelegateFormat, DelegateTransactionData, DelegateTransactionRequest,
        TransactionHashing,
    };
    let transaction = DelegateTransactionData::new(
        vec!["car".into()],
        DelegateFormat::DsdJwt,
        DelegateDisclosure::new(bound_payload("a")).unwrap(),
    )
    .unwrap();
    let request = |algorithm: &str| DelegateTransactionRequest {
        credential_id: "car".into(),
        transactions: vec![transaction
            .clone()
            .with_hash_algorithms(vec![algorithm.into()])
            .unwrap()
            .encode()
            .unwrap()],
        transaction_hashing: TransactionHashing::Disabled,
    };
    let chain = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY))
        .await
        .delegate_from_transaction_data(
            &request("sha-256"),
            LINK_AUD.into(),
            LINK_NONCE.into(),
            Default::default(),
        )
        .await
        .unwrap();
    let verify = |request| async {
        let request = request;
        SDJWTVerifier::verify_delegation_from_transaction_data(
            issuer_verifier(),
            chain.clone(),
            LINK_AUD.into(),
            LINK_NONCE.into(),
            &request,
            SDJWTVerifierOptions::default(),
        )
        .await
    };
    verify(request("sha-256")).await.unwrap();
    assert_transaction_mismatch(verify(request("sha-512")).await);

    // Allowed, but the nested digest of the request fits SHA-256 only.
    let nested = b64(br#"["salt","scope","drive"]"#);
    let outer = json!(["salt", {"name": "a", "_sd": [sha256(&nested)]}]);
    let disclosure =
        DelegateDisclosure::from_encoded(b64(outer.to_string().as_bytes()), vec![nested]).unwrap();
    let either = DelegateTransactionRequest {
        credential_id: "car".into(),
        transactions: vec![DelegateTransactionData::new(
            vec!["car".into()],
            DelegateFormat::DsdJwt,
            disclosure,
        )
        .unwrap()
        .with_hash_algorithms(vec!["sha-256".into(), "sha-512".into()])
        .unwrap()
        .encode()
        .unwrap()],
        transaction_hashing: TransactionHashing::Disabled,
    };
    let sha512_chain = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY))
        .await
        .delegate_from_transaction_data(
            &request("sha-512"),
            LINK_AUD.into(),
            LINK_NONCE.into(),
            Default::default(),
        )
        .await
        .unwrap();
    let result = SDJWTVerifier::verify_delegation_from_transaction_data(
        issuer_verifier(),
        sha512_chain,
        LINK_AUD.into(),
        LINK_NONCE.into(),
        &either,
        SDJWTVerifierOptions::default(),
    )
    .await;
    assert_mismatch_reason(result, "does not fit");

    // A mistake in the Verifier's own request is not a mismatch.
    let mut mistaken = request("sha-256");
    mistaken.credential_id = "other".into();
    let result = verify(mistaken).await;
    assert!(
        matches!(result, Err(Error::InvalidInput(_))),
        "{:?}",
        result.err()
    );
}

#[cfg(feature = "delegate-transaction-data")]
#[rstest]
#[case::sha256("sha-256", sha256)]
#[case::sha384("sha-384", sha384)]
#[pollster::test]
async fn request_shows_the_payloads_that_are_signed(
    #[case] algorithm: &str,
    #[case] hash: fn(&str) -> String,
) {
    use sd_jwt_rs::{
        DelegateDisclosure, DelegateFormat, DelegateTransactionData, DelegateTransactionRequest,
        TransactionHashing,
    };
    let city = b64(br#"["s1","city","Denver"]"#);
    let address = b64(json!(["s2", "address", {"_sd": [hash(&city)]}])
        .to_string()
        .as_bytes());
    let item = b64(br#"["s3","drive"]"#);
    let outer = b64(
        json!(["s4", {"_sd": [hash(&address)], "scopes": ["park", {"...": hash(&item)}]}])
            .to_string()
            .as_bytes(),
    );
    let make = |disclosure| {
        DelegateTransactionData::new(vec!["car".into()], DelegateFormat::DsdJwt, disclosure)
            .unwrap()
            .with_hash_algorithms(vec!["sha-256".into(), algorithm.into()])
            .unwrap()
            .encode()
            .unwrap()
    };
    let mut request = DelegateTransactionRequest {
        credential_id: "car".into(),
        transactions: vec![
            make(
                DelegateDisclosure::from_encoded(outer.clone(), vec![address.clone(), city, item])
                    .unwrap(),
            ),
            make(DelegateDisclosure::new(terminal_payload("B")).unwrap()),
        ],
        transaction_hashing: TransactionHashing::OpenId4Vp,
    };
    let shown = request.delegate_payloads().unwrap();
    assert_eq!(
        json!(shown),
        json!([
            {"address": {"city": "Denver"}, "scopes": ["park", "drive"]},
            terminal_payload("B"),
        ])
    );
    let mut alice = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    let chain = alice
        .delegate_from_transaction_data(
            &request,
            LINK_AUD.into(),
            LINK_NONCE.into(),
            Default::default(),
        )
        .await
        .unwrap();
    let verified = SDJWTVerifier::verify_delegation_from_transaction_data(
        issuer_verifier(),
        chain,
        LINK_AUD.into(),
        LINK_NONCE.into(),
        &request,
        Default::default(),
    )
    .await
    .unwrap();
    assert_eq!(verified.delegation.unwrap().delegate_payloads[0], shown);
    request.transactions[0] = make(DelegateDisclosure::from_encoded(outer, vec![address]).unwrap());
    assert!(request.delegate_payloads().is_err());
}

/// A terminal chain on an Issuer JWT with `extra` claims, followed by `disclosures`.
fn chain_on_issuer_claims(extra: Value, disclosures: &[String]) -> String {
    let mut claims = as_map(json!({
        "iss": "https://issuer.example.com",
        "cnf": {"jwk": holder_jwk()}
    }));
    claims.extend(as_map(extra));
    let mut issued = sign_jws(
        &as_map(json!({"alg": "ES256"})),
        &claims,
        ISSUER_KEY,
        Algorithm::ES256,
    );
    for disclosure in disclosures {
        issued = format!("{issued}~{disclosure}");
    }
    hand_built_terminal_chain(&format!("{issued}~"))
}

fn encode_disclosure(content: Value) -> String {
    b64(content.to_string().as_bytes())
}

#[rstest]
#[case::expired(json!(["s", "exp", 1000]))]
#[case::not_yet_valid(json!(["s", "nbf", 4102444800u64]))]
#[case::numeric_salt(json!([5, "name", "a"]))]
#[case::nested_sd_alg(json!(["s", "address", {"_sd_alg": "sha-256"}]))]
#[case::malformed_sd(json!(["s", "address", {"_sd": false}]))]
#[pollster::test]
async fn chain_with_an_invalid_issuer_disclosure_is_rejected(#[case] content: Value) {
    let chain = |content: Value| {
        let disclosure = encode_disclosure(content);
        chain_on_issuer_claims(json!({"_sd": [sha256(&disclosure)]}), &[disclosure])
    };
    assert!(verify(chain(content.clone())).await.is_err());
    assert!(verify_delegation(chain(content), None, None).await.is_err());

    // Control: a valid Disclosure in the same place verifies.
    let verified = verify(chain(json!(["s", "exp", now() + 3600])))
        .await
        .unwrap();
    assert!(verified.verified_claims["exp"].is_number());
}

#[pollster::test]
async fn required_claims_are_the_issuers_in_a_chain() {
    let verify_requiring = |chain: String, claim: &'static str| async move {
        SDJWTVerifier::new_with_options(
            issuer_verifier(),
            chain,
            None,
            None,
            COMPACT,
            accepting_delegation().with_required_claims(&[claim]),
        )
        .await
    };
    let chain = chain_on_issuer_claims(json!({"vct": "car"}), &[]);
    verify_requiring(chain.clone(), "vct").await.unwrap();
    // `scope` is only in the Delegate Payload.
    let result = verify_requiring(chain, "scope").await;
    assert!(
        matches!(&result, Err(Error::MissingRequiredClaim(c)) if c == "scope"),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn final_kb_jwt_with_an_aud_array_is_rejected() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let presentation = present(chain, ISSUER_KEY_2, 0).await;
    let (body, kb_jwt) = presentation.rsplit_once('~').unwrap();
    let with_aud = |aud: Value| {
        let kb_jwt = resign(kb_jwt, ISSUER_KEY_2, |_, claims| {
            claims.insert("aud".to_owned(), aud);
        });
        format!("{body}~{kb_jwt}")
    };
    verify_kb(with_aud(json!(AUD))).await.unwrap();
    let result = verify_kb(with_aud(json!([AUD]))).await;
    assert!(
        matches!(
            &result,
            Err(Error::InvalidAudience(SDJWTComponent::KeyBindingJwt))
        ),
        "{:?}",
        result.err()
    );
}

#[pollster::test]
async fn expired_final_kb_jwt_is_reported_as_expired() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let presentation = present(chain, ISSUER_KEY_2, 0).await;
    let (body, kb_jwt) = presentation.rsplit_once('~').unwrap();
    let with_exp = |exp: i64| {
        let kb_jwt = resign(kb_jwt, ISSUER_KEY_2, |_, claims| {
            claims.insert("exp".to_owned(), json!(exp));
        });
        format!("{body}~{kb_jwt}")
    };
    verify_kb(with_exp(now() + 3600)).await.unwrap();
    let result = verify_kb(with_exp(1)).await;
    assert!(
        matches!(&result, Err(Error::Expired(SDJWTComponent::KeyBindingJwt))),
        "{:?}",
        result.err()
    );
}

/// `chain` presented by the Delegate Holder of `ISSUER_KEY_2` with extra claims in the final KB-JWT.
async fn present_with_extra_kb_claims(chain: String) -> Result<String> {
    let extra =
        json!({"transaction_data_hashes": ["fk3"], "transaction_data_hashes_alg": "sha-256"});
    holder(chain, Some(ISSUER_KEY_2))
        .await
        .create_presentation_with_kb_claims(
            Map::new(),
            NONCE.to_owned(),
            AUD.to_owned(),
            as_map(extra),
        )
        .await
}

#[pollster::test]
async fn extra_kb_claims_on_a_chain_arrive_verified() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let presentation = present_with_extra_kb_claims(chain).await.unwrap();

    let verified = verify_kb(presentation).await.unwrap();

    let claims = verified.key_binding_claims.unwrap();
    assert_eq!(claims["transaction_data_hashes"], json!(["fk3"]));
    assert_eq!(claims["transaction_data_hashes_alg"], "sha-256");
    assert_eq!(claims["aud"], AUD);
    assert_eq!(claims["nonce"], NONCE);
    // The KB-JWT is not a link.
    let link_claims = verified.delegation.unwrap().link_claims;
    assert_eq!(link_claims.len(), 1);
    assert!(!link_claims[0].contains_key("transaction_data_hashes"));
}

#[pollster::test]
async fn extra_kb_claims_need_a_bound_key() {
    let chain = first_hop(vec![terminal_payload("a")], ChainBindingMode::SdHash).await;

    let result = present_with_extra_kb_claims(chain).await;

    assert!(
        matches!(&result, Err(Error::InvalidInput(m)) if m.contains("binds no key")),
        "{result:?}"
    );
}

/// A terminal chain whose Delegate Payload nests `count` Disclosures, each 60 arrays deep.
async fn deeply_nested_chain(count: usize) -> String {
    let nest = |inner: Value| (0..60).fold(inner, |value, _| json!([value]));
    let mut disclosures = Vec::new();
    let mut value = nest(json!("end"));
    for _ in 0..count {
        let disclosure = encode_disclosure(json!(["s", value]));
        value = nest(json!([{"...": sha256(&disclosure)}]));
        disclosures.push(disclosure);
    }
    let issued = issue(SDJWTDigestAlgorithm::Sha256).await;
    let link = sign_jws(
        &link_header("kb+sd-jwt"),
        &link_claims(json!([{"deep": value}]), "sha-256", sha256(&issued)),
        HOLDER_KEY,
        Algorithm::ES256,
    );
    format!("{issued}~{link}~{}~", disclosures.join("~"))
}

#[pollster::test]
async fn delegate_payload_nesting_is_limited_across_disclosures() {
    verify(deeply_nested_chain(1).await).await.unwrap();
    assert_invalid_disclosure(verify(deeply_nested_chain(2).await).await);
}

#[pollster::test]
async fn chain_ending_in_a_jwt_that_is_not_a_kb_jwt_is_rejected() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let presentation = present(chain, ISSUER_KEY_2, 0).await;
    let (body, kb_jwt) = presentation.rsplit_once('~').unwrap();
    // Control: a well-formed KB-JWT is not verified unless one is expected.
    verify(presentation.clone()).await.unwrap();
    let retyped = resign(kb_jwt, ISSUER_KEY_2, |header, _| {
        header.insert("typ".to_owned(), json!("JWT"));
    });
    assert_input_error(verify(format!("{body}~{retyped}")).await, "header type");
}

#[pollster::test]
async fn delegation_from_a_selectively_disclosed_cnf() {
    let cnf = encode_disclosure(json!(["s", "cnf", {"jwk": holder_jwk()}]));
    let jwt = sign_jws(
        &as_map(json!({"alg": "ES256"})),
        &as_map(json!({"iss": "https://issuer.example.com", "_sd": [sha256(&cnf)]})),
        ISSUER_KEY,
        Algorithm::ES256,
    );
    let issued = format!("{jwt}~{cnf}~");

    // Forwarding the chain without the Issuer's `cnf` is refused.
    let without_cnf = holder(issued.clone(), Some(HOLDER_KEY))
        .await
        .delegate(
            vec![bound_payload("a")],
            LINK_AUD.to_owned(),
            LINK_NONCE.to_owned(),
            ClaimsToForward::None,
            None,
            ChainBindingMode::IssuerJwtHash,
        )
        .await;
    assert!(matches!(without_cnf, Err(Error::InvalidInput(m)) if m.contains("binds no key")));

    let mut delegating = holder(issued, Some(HOLDER_KEY)).await;
    let chain = delegate_with(
        &mut delegating,
        vec![bound_payload("a")],
        None,
        ChainBindingMode::IssuerJwtHash,
    )
    .await;
    verify_kb(present(chain.clone(), ISSUER_KEY_2, 0).await)
        .await
        .unwrap();

    let mut delegate_holder = holder(chain, Some(ISSUER_KEY_2)).await;
    delegate_holder.withhold_disclosures(HashSet::from([cnf]));
    let withheld = delegate_holder
        .create_presentation(Map::new(), None, None)
        .await;
    assert!(matches!(withheld, Err(Error::InvalidInput(m)) if m.contains("binds no key")));
}
