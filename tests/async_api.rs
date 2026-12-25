// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! The asynchronous API, with signers and verifiers that really suspend.

#![cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]

use crate::utils::fixtures::{
    HOLDER_JWK_KEY, HOLDER_KEY, ISSUER_KEY, ISSUER_KEY_2, ISSUER_PUBLIC_KEY, ISSUER_PUBLIC_KEY_2,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{DecodingKey, EncodingKey};
use pollster::block_on;
use rstest::rstest;
use sd_jwt_rs::error::{Error, Result, SDJWTComponent};
use sd_jwt_rs::issuer::ClaimsForSelectiveDisclosureStrategy;
use sd_jwt_rs::{
    async_trait, KbJwtIatWindow, SDJWTHolder, SDJWTIssuer, SDJWTKeyRequest, SDJWTKeyWithAlg,
    SDJWTSerializationFormat, SDJWTSignaturePolicy, SDJWTSignatureRole, SDJWTSignatureVerifier,
    SDJWTSignatureVerifierBuiltin, SDJWTSigner, SDJWTSignerBuiltin, SDJWTSignerHeader,
    SDJWTVerifier, SDJWTVerifierOptions, DEFAULT_SIGNING_ALG,
};
use serde_json::{json, Map, Value};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

mod utils;

const K1: &str = "issuer-key-1";
const K2: &str = "issuer-key-2";
const ALGS: &[&str] = &[DEFAULT_SIGNING_ALG];
const AUD: &str = "https://verifier.example.org";
const NONCE: &str = "1234567890";

/// Suspends once before completing, counting how often it is polled.
struct YieldOnce {
    yielded: bool,
    polls: Arc<AtomicUsize>,
}

impl YieldOnce {
    fn new(polls: &Arc<AtomicUsize>) -> Self {
        Self {
            yielded: false,
            polls: polls.clone(),
        }
    }
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        if self.yielded {
            return Poll::Ready(());
        }
        self.yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

fn builtin_signer(pem: &str, kid: Option<&str>) -> SDJWTSignerBuiltin {
    let signer = SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(
        EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
        DEFAULT_SIGNING_ALG,
    ))
    .unwrap();
    match kid {
        Some(kid) => signer.with_kid(kid),
        None => signer,
    }
}

/// A signer that suspends before it signs.
struct SuspendingSigner {
    inner: SDJWTSignerBuiltin,
    polls: Arc<AtomicUsize>,
}

impl SuspendingSigner {
    fn new(pem: &str, kid: Option<&str>) -> Self {
        Self {
            inner: builtin_signer(pem, kid),
            polls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

#[async_trait]
impl SDJWTSigner for SuspendingSigner {
    fn header(&self) -> Result<SDJWTSignerHeader> {
        self.inner.header()
    }

    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        YieldOnce::new(&self.polls).await;
        self.inner.sign(message).await
    }
}

/// A signer whose key store is unavailable.
struct FailingSigner;

#[async_trait]
impl SDJWTSigner for FailingSigner {
    fn header(&self) -> Result<SDJWTSignerHeader> {
        Ok(SDJWTSignerHeader::new(DEFAULT_SIGNING_ALG))
    }

    async fn sign(&self, _: &[u8]) -> Result<Vec<u8>> {
        Err(Error::KeyNotFound("keystore unavailable".to_owned()))
    }
}

/// A builtin verifier that knows the given `kid`s.
fn builtin_verifier(kids: &[&str]) -> SDJWTSignatureVerifierBuiltin {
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
    verifier
}

/// A verifier that suspends first and records the Issuer requests it gets.
struct SuspendingVerifier {
    inner: SDJWTSignatureVerifierBuiltin,
    polls: Arc<AtomicUsize>,
    offered: Arc<Mutex<Vec<SDJWTKeyRequest>>>,
}

impl SuspendingVerifier {
    fn new(kids: &[&str]) -> Self {
        Self {
            inner: builtin_verifier(kids),
            polls: Arc::new(AtomicUsize::new(0)),
            offered: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

#[async_trait]
impl SDJWTSignatureVerifier for SuspendingVerifier {
    fn allowed_algs(&self, role: SDJWTSignatureRole) -> Result<Vec<String>> {
        self.inner.allowed_algs(role)
    }

    async fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        request: &SDJWTKeyRequest,
    ) -> Result<()> {
        if request.role == SDJWTSignatureRole::IssuerJwt {
            self.offered.lock().unwrap().push(request.clone());
        }
        YieldOnce::new(&self.polls).await;
        self.inner.verify(message, signature, request).await
    }
}

/// A verifier whose key store is unavailable.
struct FailingVerifier;

#[async_trait]
impl SDJWTSignatureVerifier for FailingVerifier {
    fn allowed_algs(&self, _: SDJWTSignatureRole) -> Result<Vec<String>> {
        Ok(vec![DEFAULT_SIGNING_ALG.to_owned()])
    }

    async fn verify(&self, _: &[u8], _: &[u8], _: &SDJWTKeyRequest) -> Result<()> {
        Err(Error::KeyNotFound("verifier unavailable".to_owned()))
    }
}

/// A verifier that fails every Key Binding JWT.
struct KeyBindingFailingVerifier(SuspendingVerifier);

#[async_trait]
impl SDJWTSignatureVerifier for KeyBindingFailingVerifier {
    fn allowed_algs(&self, role: SDJWTSignatureRole) -> Result<Vec<String>> {
        self.0.allowed_algs(role)
    }

    async fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        request: &SDJWTKeyRequest,
    ) -> Result<()> {
        if request.role == SDJWTSignatureRole::KeyBindingJwt {
            return Err(Error::KeyNotFound("holder key unavailable".to_owned()));
        }
        self.0.verify(message, signature, request).await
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

async fn issue(signer: Box<dyn SDJWTSigner>, format: SDJWTSerializationFormat) -> Result<String> {
    SDJWTIssuer::new(signer)
        .issue_sd_jwt(
            claims(),
            ClaimsForSelectiveDisclosureStrategy::TopLevel,
            Some(serde_json::from_str(HOLDER_JWK_KEY).unwrap()),
            false,
            format,
        )
        .await
}

fn issued_by_k1(format: SDJWTSerializationFormat) -> String {
    block_on(issue(
        Box::new(SuspendingSigner::new(ISSUER_KEY, Some(K1))),
        format,
    ))
    .unwrap()
}

/// Presents `given_name`, with a Key Binding JWT if asked.
async fn present(
    sd_jwt: String,
    kids: &[&str],
    format: SDJWTSerializationFormat,
    key_binding: bool,
) -> Result<String> {
    let (nonce, aud) = match key_binding {
        true => (Some(NONCE.to_owned()), Some(AUD.to_owned())),
        false => (None, None),
    };
    SDJWTHolder::new(
        Box::new(SuspendingVerifier::new(kids)),
        Some(Box::new(SuspendingSigner::new(HOLDER_KEY, None))),
        sd_jwt,
        format,
    )
    .await?
    .create_presentation(given_name_only(), nonce, aud)
    .await
}

fn presented_by_k1(format: SDJWTSerializationFormat) -> String {
    block_on(present(issued_by_k1(format.clone()), &[K1], format, true)).unwrap()
}

/// Verifies a presentation that carries a Key Binding JWT.
async fn verify(
    verifier: Box<dyn SDJWTSignatureVerifier>,
    presentation: String,
    format: SDJWTSerializationFormat,
    options: SDJWTVerifierOptions,
) -> Result<Value> {
    SDJWTVerifier::new_with_options(
        verifier,
        presentation,
        Some(AUD.to_owned()),
        Some(NONCE.to_owned()),
        format,
        options,
    )
    .await
    .map(|verifier| verifier.verified_claims)
}

/// A presentation with Key Binding of an SD-JWT signed by `K1` and `K2`.
fn co_signed_presentation() -> String {
    let format = SDJWTSerializationFormat::GeneralJson;
    block_on(async {
        let sd_jwt = SDJWTIssuer::new(Box::new(SuspendingSigner::new(ISSUER_KEY_2, Some(K2))))
            .add_signature(&issued_by_k1(format.clone()))
            .await?;
        present(sd_jwt, &[K1, K2], format, true).await
    })
    .unwrap()
}

fn assert_err_contains<T>(result: Result<T>, needle: &str) {
    match result {
        Ok(_) => panic!("expected an error containing {needle:?}"),
        Err(err) => assert!(err.to_string().contains(needle), "got: {err}"),
    }
}

const COMPACT: SDJWTSerializationFormat = SDJWTSerializationFormat::Compact;

#[test]
fn issuer_issues_a_verifiable_sd_jwt() {
    let sd_jwt = issued_by_k1(COMPACT);

    let verified = block_on(SDJWTVerifier::new(
        Box::new(SuspendingVerifier::new(&[K1])),
        sd_jwt,
        None,
        None,
        COMPACT,
    ))
    .unwrap()
    .verified_claims;

    for claim in ["iss", "exp", "given_name", "family_name"] {
        assert_eq!(verified[claim], claims()[claim], "claim `{claim}`");
    }
}

#[test]
fn issuer_awaits_a_suspending_signer() {
    let signer = SuspendingSigner::new(ISSUER_KEY, Some(K1));
    let polls = signer.polls.clone();

    block_on(issue(Box::new(signer), COMPACT)).unwrap();

    assert_eq!(polls.load(Ordering::SeqCst), 2);
}

#[test]
fn issuer_propagates_signer_error() {
    let result = block_on(issue(Box::new(FailingSigner), COMPACT));

    assert_err_contains(result, "keystore unavailable");
}

#[test]
fn add_signature_co_signs() {
    let format = SDJWTSerializationFormat::GeneralJson;
    let second = SuspendingSigner::new(ISSUER_KEY_2, Some(K2));

    let co_signed =
        block_on(SDJWTIssuer::new(Box::new(second)).add_signature(&issued_by_k1(format.clone())))
            .unwrap();

    let json: Value = serde_json::from_str(&co_signed).unwrap();
    assert_eq!(json["signatures"].as_array().unwrap().len(), 2);
    let verified = block_on(SDJWTVerifier::new(
        Box::new(SuspendingVerifier::new(&[K1, K2])),
        co_signed,
        None,
        None,
        format,
    ));
    assert!(verified.is_ok(), "{:?}", verified.err());
}

#[test]
fn add_signature_propagates_signer_error() {
    let sd_jwt = issued_by_k1(SDJWTSerializationFormat::GeneralJson);

    let result = block_on(SDJWTIssuer::new(Box::new(FailingSigner)).add_signature(&sd_jwt));

    assert_err_contains(result, "keystore unavailable");
}

#[test]
fn holder_and_verifier_round_trip_with_key_binding() {
    let verifier = SuspendingVerifier::new(&[K1]);
    let polls = verifier.polls.clone();

    let verified = block_on(verify(
        Box::new(verifier),
        presented_by_k1(COMPACT),
        COMPACT,
        Default::default(),
    ))
    .unwrap();

    assert_eq!(verified["given_name"], "John");
    assert!(verified.get("family_name").is_none());
    // The Issuer signature and the Key Binding JWT, each suspended once.
    assert_eq!(polls.load(Ordering::SeqCst), 4);
}

/// Replaces the first character of the last segment of `jws`.
fn tamper_signature(jws: &str) -> String {
    let (signed, signature) = jws.rsplit_once('.').unwrap();
    let flipped = if signature.starts_with('A') { "B" } else { "A" };
    format!("{signed}.{flipped}{}", &signature[1..])
}

#[test]
fn verifier_rejects_a_tampered_issuer_signature() {
    let presentation = presented_by_k1(COMPACT);
    let (issuer_jwt, rest) = presentation.split_once('~').unwrap();
    let tampered = format!("{}~{rest}", tamper_signature(issuer_jwt));
    let verifier = SuspendingVerifier::new(&[K1]);
    let polls = verifier.polls.clone();

    let result = block_on(verify(
        Box::new(verifier),
        tampered,
        COMPACT,
        Default::default(),
    ));

    assert!(result.is_err());
    // Refused at the Issuer signature; the Key Binding JWT was never checked.
    assert_eq!(polls.load(Ordering::SeqCst), 2);
}

#[test]
fn verifier_rejects_a_tampered_key_binding_signature() {
    let tampered = tamper_signature(&presented_by_k1(COMPACT));
    let verifier = SuspendingVerifier::new(&[K1]);
    let polls = verifier.polls.clone();

    let result = block_on(verify(
        Box::new(verifier),
        tampered,
        COMPACT,
        Default::default(),
    ));

    assert!(result.is_err());
    // The Issuer signature verified; the Key Binding JWT was the one refused.
    assert_eq!(polls.load(Ordering::SeqCst), 4);
}

#[test]
fn verifier_any_stops_at_first_verified_signature() {
    let verifier = SuspendingVerifier::new(&[K1, K2]);
    let offered = verifier.offered.clone();

    block_on(verify(
        Box::new(verifier),
        co_signed_presentation(),
        SDJWTSerializationFormat::GeneralJson,
        SDJWTVerifierOptions::default().with_signature_policy(SDJWTSignaturePolicy::Any),
    ))
    .unwrap();

    assert_eq!(offered.lock().unwrap().len(), 1);
}

#[test]
fn verifier_all_requires_every_signature() {
    let result = block_on(verify(
        Box::new(SuspendingVerifier::new(&[K1])),
        co_signed_presentation(),
        SDJWTSerializationFormat::GeneralJson,
        Default::default(),
    ));

    let error = result.unwrap_err().to_string();
    assert!(error.contains(K2), "got: {error}");
    // The first failure, not the combined text of the `Any` policy.
    assert!(
        !error.contains("No Issuer signature verified"),
        "got: {error}"
    );
}

fn verify_co_signed_under_any(kids: &[&str]) -> (Result<Value>, usize) {
    let verifier = SuspendingVerifier::new(kids);
    let offered = verifier.offered.clone();
    let result = block_on(verify(
        Box::new(verifier),
        co_signed_presentation(),
        SDJWTSerializationFormat::GeneralJson,
        SDJWTVerifierOptions::default().with_signature_policy(SDJWTSignaturePolicy::Any),
    ));
    let offered = offered.lock().unwrap().len();
    (result, offered)
}

#[test]
fn verifier_any_moves_on_after_a_failed_signature() {
    let (result, offered) = verify_co_signed_under_any(&[K2]);

    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(offered, 2);
}

#[test]
fn verifier_any_combines_the_reasons_when_all_fail() {
    let (result, offered) = verify_co_signed_under_any(&[]);

    let error = result.unwrap_err().to_string();
    assert!(
        error.contains("No Issuer signature verified"),
        "got: {error}"
    );
    assert!(error.contains(K1) && error.contains(K2), "got: {error}");
    assert_eq!(offered, 2);
}

/// The error for a presentation with Key Binding when `aud` and `nonce` are expected.
fn error_expecting(aud: &str, nonce: &str) -> Error {
    block_on(SDJWTVerifier::new(
        Box::new(builtin_verifier(&[K1])),
        presented_by_k1(COMPACT),
        Some(aud.to_owned()),
        Some(nonce.to_owned()),
        COMPACT,
    ))
    .err()
    .expect("the Verifier rejects it")
}

#[test]
fn wrong_nonce_has_its_own_error() {
    let error = error_expecting(AUD, "other");

    assert!(
        matches!(&error, Error::InvalidNonce(SDJWTComponent::KeyBindingJwt)),
        "{error:?}"
    );
}

#[test]
fn wrong_audience_has_its_own_error() {
    let error = error_expecting("https://other.example", NONCE);

    assert!(
        matches!(
            &error,
            Error::InvalidAudience(SDJWTComponent::KeyBindingJwt)
        ),
        "{error:?}"
    );
}

#[test]
fn missing_kb_jwt_has_its_own_error() {
    let presentation = block_on(present(issued_by_k1(COMPACT), &[K1], COMPACT, false)).unwrap();

    let error = block_on(verify(
        Box::new(builtin_verifier(&[K1])),
        presentation,
        COMPACT,
        Default::default(),
    ))
    .unwrap_err();

    assert!(matches!(error, Error::MissingKeyBinding), "{error:?}");
}

/// The error when Key Binding is expected of an SD-JWT that binds no Holder key.
fn error_without_holder_key(key_binding: bool) -> Error {
    block_on(async {
        let sd_jwt = SDJWTIssuer::new(Box::new(builtin_signer(ISSUER_KEY, Some(K1))))
            .issue_sd_jwt(
                claims(),
                ClaimsForSelectiveDisclosureStrategy::TopLevel,
                None,
                false,
                COMPACT,
            )
            .await
            .unwrap();
        let mut presentation = present(sd_jwt, &[K1], COMPACT, false).await.unwrap();
        if key_binding {
            // This Holder does not sign one here, so it comes from another presentation.
            let bound = presented_by_k1(COMPACT);
            presentation.push_str(bound.rsplit('~').next().unwrap());
        }
        let verifier = Box::new(builtin_verifier(&[K1]));
        verify(verifier, presentation, COMPACT, Default::default()).await
    })
    .unwrap_err()
}

#[test]
fn missing_kb_jwt_is_reported_before_a_missing_holder_key() {
    let error = error_without_holder_key(false);

    assert!(matches!(error, Error::MissingKeyBinding), "{error:?}");
}

#[test]
fn kb_jwt_without_a_holder_key_is_key_not_found() {
    let error = error_without_holder_key(true);

    assert!(matches!(error, Error::KeyNotFound(_)), "{error:?}");
}

#[test]
fn stale_kb_jwt_has_its_own_error() {
    let presentation = presented_by_k1(COMPACT);
    let window = KbJwtIatWindow::new(Duration::ZERO, Duration::from_secs(60));
    std::thread::sleep(Duration::from_millis(1100));

    let error = block_on(verify(
        Box::new(builtin_verifier(&[K1])),
        presentation,
        COMPACT,
        SDJWTVerifierOptions::default().with_kb_iat_window(window),
    ))
    .unwrap_err();

    assert!(matches!(error, Error::KeyBindingNotFresh(_)), "{error:?}");
}

#[test]
fn missing_required_claim_has_its_own_error() {
    let error = block_on(verify(
        Box::new(builtin_verifier(&[K1])),
        presented_by_k1(COMPACT),
        COMPACT,
        SDJWTVerifierOptions::default().with_required_claims(&["vct"]),
    ))
    .unwrap_err();

    assert!(
        matches!(&error, Error::MissingRequiredClaim(c) if c == "vct"),
        "{error:?}"
    );
}

#[test]
fn unacceptable_alg_names_the_component() {
    let presentation = presented_by_k1(COMPACT);
    let (sd_jwt, kb_jwt) = presentation.rsplit_once('~').unwrap();
    let with_alg = |jwt: &str, typ: &str, alg: &str| {
        let header = json!({"alg": alg, "typ": typ}).to_string();
        let (_, rest) = jwt.split_once('.').unwrap();
        format!("{}.{rest}", URL_SAFE_NO_PAD.encode(header))
    };
    for alg in ["none", "HS256"] {
        let issuer = with_alg(&presentation, "dc+sd-jwt", alg);
        let holder = format!("{sd_jwt}~{}", with_alg(kb_jwt, "kb+jwt", alg));
        for (input, expected) in [
            (issuer, SDJWTComponent::IssuerJwt),
            (holder, SDJWTComponent::KeyBindingJwt),
        ] {
            // The form of the KB-JWT is checked even when it is not verified.
            for expect_key_binding in [true, false] {
                let expect = |value: &str| expect_key_binding.then(|| value.to_owned());
                let error = block_on(SDJWTVerifier::new(
                    Box::new(builtin_verifier(&[K1])),
                    input.clone(),
                    expect(AUD),
                    expect(NONCE),
                    COMPACT,
                ))
                .err()
                .expect("the Verifier rejects it");
                assert!(
                    matches!(&error, Error::AlgorithmNotAllowed { component, .. } if *component == expected),
                    "{error:?}"
                );
            }
        }
    }
}

#[test]
fn wrong_issuer_key_has_its_own_error() {
    let wrong_issuer_key = SDJWTSignatureVerifierBuiltin::new(ALGS, Some(ALGS))
        .with_issuer_verifying_key(SDJWTKeyWithAlg::new(
            DecodingKey::from_ec_pem(ISSUER_PUBLIC_KEY_2.as_bytes()).unwrap(),
            DEFAULT_SIGNING_ALG,
        ))
        .unwrap();

    let error = block_on(verify(
        Box::new(wrong_issuer_key),
        presented_by_k1(COMPACT),
        COMPACT,
        Default::default(),
    ))
    .unwrap_err();

    assert!(
        matches!(
            error,
            Error::SignatureVerificationFailed(SDJWTComponent::IssuerJwt)
        ),
        "{error:?}"
    );
}

#[test]
fn expired_and_not_yet_valid_have_their_own_errors() {
    let error_for = |claims: Value| {
        block_on(async {
            let sd_jwt = SDJWTIssuer::new(Box::new(builtin_signer(ISSUER_KEY, Some(K1))))
                .issue_sd_jwt(
                    claims,
                    ClaimsForSelectiveDisclosureStrategy::NoSDClaims,
                    None,
                    false,
                    COMPACT,
                )
                .await
                .unwrap();
            let verifier = Box::new(builtin_verifier(&[K1]));
            SDJWTVerifier::new(verifier, sd_jwt, None, None, COMPACT).await
        })
        .err()
        .expect("the Verifier rejects it")
    };

    let expired = error_for(json!({"iss": "https://issuer.example.com", "exp": 1}));
    assert!(
        matches!(&expired, Error::Expired(SDJWTComponent::IssuerJwt)),
        "{expired:?}"
    );
    // 2100-01-01.
    let early = error_for(json!({"iss": "https://issuer.example.com", "nbf": 4102444800u64}));
    assert!(
        matches!(&early, Error::NotYetValid(SDJWTComponent::IssuerJwt)),
        "{early:?}"
    );
}

#[test]
fn api_types_are_send_and_sync() {
    fn assert_send_sync<T: ?Sized + Send + Sync>() {}
    assert_send_sync::<dyn SDJWTSigner>();
    assert_send_sync::<dyn SDJWTSignatureVerifier>();
    assert_send_sync::<Box<dyn SDJWTSigner>>();
    assert_send_sync::<Box<dyn SDJWTSignatureVerifier>>();
    assert_send_sync::<SDJWTIssuer>();
    assert_send_sync::<SDJWTHolder>();
    assert_send_sync::<SDJWTVerifier>();
}

#[test]
fn holder_propagates_verifier_error() {
    let result = block_on(SDJWTHolder::new(
        Box::new(FailingVerifier),
        None,
        issued_by_k1(COMPACT),
        COMPACT,
    ));

    assert_err_contains(result.map(|_| ()), "verifier unavailable");
}

#[test]
fn verifier_propagates_verifier_error() {
    let result = block_on(verify(
        Box::new(FailingVerifier),
        presented_by_k1(COMPACT),
        COMPACT,
        Default::default(),
    ));

    assert_err_contains(result, "verifier unavailable");
}

#[test]
fn verifier_propagates_key_binding_verifier_error() {
    let result = block_on(verify(
        Box::new(KeyBindingFailingVerifier(SuspendingVerifier::new(&[K1]))),
        presented_by_k1(COMPACT),
        COMPACT,
        Default::default(),
    ));

    assert_err_contains(result, "holder key unavailable");
}

async fn present_with_kb_signer(signer: Option<Box<dyn SDJWTSigner>>) -> Result<String> {
    SDJWTHolder::new(
        Box::new(SuspendingVerifier::new(&[K1])),
        signer,
        issued_by_k1(COMPACT),
        COMPACT,
    )
    .await?
    .create_presentation(
        given_name_only(),
        Some(NONCE.to_owned()),
        Some(AUD.to_owned()),
    )
    .await
}

#[test]
fn holder_propagates_kb_signer_error() {
    let result = block_on(present_with_kb_signer(Some(Box::new(FailingSigner))));

    assert_err_contains(result, "keystore unavailable");
}

#[test]
fn holder_requires_a_kb_signer_for_key_binding() {
    let result = block_on(present_with_kb_signer(None));

    assert_err_contains(result, "Key Binding requires a Key Binding signer");
}

fn extra_kb_claims() -> Map<String, Value> {
    json!({"transaction_data_hashes": ["fk3"], "transaction_data_hashes_alg": "sha-256"})
        .as_object()
        .unwrap()
        .clone()
}

async fn holder_with_kb_signer(signer: Box<dyn SDJWTSigner>) -> SDJWTHolder {
    SDJWTHolder::new(
        Box::new(builtin_verifier(&[K1])),
        Some(signer),
        issued_by_k1(COMPACT),
        COMPACT,
    )
    .await
    .unwrap()
}

/// Presents `given_name` with `kb_claims` in the Key Binding JWT.
async fn present_with_kb_claims(
    holder: &mut SDJWTHolder,
    kb_claims: Map<String, Value>,
) -> Result<String> {
    holder
        .create_presentation_with_kb_claims(
            given_name_only(),
            NONCE.to_owned(),
            AUD.to_owned(),
            kb_claims,
        )
        .await
}

/// The Key Binding JWT's claims that a Verifier returns, expecting Key Binding if asked.
async fn verified_kb_claims(presentation: String, key_binding: bool) -> Option<Map<String, Value>> {
    SDJWTVerifier::new(
        Box::new(builtin_verifier(&[K1])),
        presentation,
        key_binding.then(|| AUD.to_owned()),
        key_binding.then(|| NONCE.to_owned()),
        COMPACT,
    )
    .await
    .unwrap()
    .key_binding_claims
}

#[test]
fn extra_kb_claims_arrive_verified() {
    let claims = block_on(async {
        let mut holder = holder_with_kb_signer(Box::new(builtin_signer(HOLDER_KEY, None))).await;
        let presentation = present_with_kb_claims(&mut holder, extra_kb_claims())
            .await
            .unwrap();
        verified_kb_claims(presentation, true).await
    })
    .unwrap();

    assert_eq!(claims["transaction_data_hashes"], json!(["fk3"]));
    assert_eq!(claims["transaction_data_hashes_alg"], "sha-256");
    assert_eq!(claims["aud"], AUD);
    assert_eq!(claims["nonce"], NONCE);
}

#[rstest]
fn reserved_kb_claims_are_refused(#[values("iat", "aud", "nonce", "sd_hash")] name: &str) {
    let mut kb_claims = extra_kb_claims();
    kb_claims.insert(name.to_owned(), json!("x"));

    let result = block_on(async {
        // The signer fails, so the name is refused before anything is signed.
        let mut holder = holder_with_kb_signer(Box::new(FailingSigner)).await;
        present_with_kb_claims(&mut holder, kb_claims).await
    });

    assert!(
        matches!(&result, Err(Error::InvalidInput(m)) if m.contains(name)),
        "{result:?}"
    );
}

#[test]
fn extra_kb_claims_do_not_carry_over() {
    let claims = block_on(async {
        let mut holder = holder_with_kb_signer(Box::new(builtin_signer(HOLDER_KEY, None))).await;
        present_with_kb_claims(&mut holder, extra_kb_claims())
            .await
            .unwrap();
        let second = holder
            .create_presentation(
                given_name_only(),
                Some(NONCE.to_owned()),
                Some(AUD.to_owned()),
            )
            .await
            .unwrap();
        verified_kb_claims(second, true).await
    })
    .unwrap();

    assert_eq!(claims["nonce"], NONCE);
    assert!(!claims.contains_key("transaction_data_hashes"));
}

#[test]
fn unverified_kb_jwt_returns_no_claims() {
    let claims = block_on(async {
        let mut holder = holder_with_kb_signer(Box::new(builtin_signer(HOLDER_KEY, None))).await;
        let presentation = present_with_kb_claims(&mut holder, extra_kb_claims())
            .await
            .unwrap();
        // The KB-JWT is there; the Verifier just does not expect it.
        assert!(!presentation.ends_with('~'));
        verified_kb_claims(presentation, false).await
    });

    assert_eq!(claims, None);
}

#[test]
fn verifier_applies_the_kb_iat_window() {
    // Re-sign the Key Binding JWT as the Holder with an `iat` 400 seconds old.
    let presentation = presented_by_k1(COMPACT);
    let (rest, kb_jwt) = presentation.rsplit_once('~').unwrap();
    let parts: Vec<&str> = kb_jwt.split('.').collect();
    let mut payload: Map<String, Value> =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    let iat = payload["iat"].as_u64().unwrap() - 400;
    payload.insert("iat".to_owned(), iat.into());
    let message = format!(
        "{}.{}",
        parts[0],
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
    );
    let signature = block_on(builtin_signer(HOLDER_KEY, None).sign(message.as_bytes())).unwrap();
    let old = format!("{rest}~{message}.{}", URL_SAFE_NO_PAD.encode(signature));

    let result = block_on(verify(
        Box::new(SuspendingVerifier::new(&[K1])),
        old,
        COMPACT,
        Default::default(),
    ));

    assert_err_contains(result, "too old");
}

#[test]
fn providers_work_behind_box_and_arc() {
    let signer = Arc::new(SuspendingSigner::new(ISSUER_KEY, Some(K1)));
    let first = block_on(issue(Box::new(signer.clone()), COMPACT)).unwrap();
    let second = block_on(issue(Box::new(signer.clone()), COMPACT)).unwrap();
    assert_eq!(signer.polls.load(Ordering::SeqCst), 4);

    let boxed: Box<dyn SDJWTSignatureVerifier> = Box::new(builtin_verifier(&[K1]));
    let shared = Arc::new(boxed);
    for sd_jwt in [first, second] {
        let verified = block_on(SDJWTVerifier::new(
            Box::new(shared.clone()),
            sd_jwt,
            None,
            None,
            COMPACT,
        ));
        assert!(verified.is_ok(), "{:?}", verified.err());
    }
}

#[test]
fn api_futures_are_send() {
    fn assert_send<T: Send>(_: &T) {}
    let signer = || -> Box<dyn SDJWTSigner> { Box::new(SuspendingSigner::new(ISSUER_KEY, None)) };
    let verifier =
        || -> Box<dyn SDJWTSignatureVerifier> { Box::new(SuspendingVerifier::new(&[K1])) };

    assert_send(&issue(signer(), COMPACT));
    let issuer = SDJWTIssuer::new(signer());
    assert_send(&issuer.add_signature(""));
    assert_send(&SDJWTHolder::new(verifier(), None, String::new(), COMPACT));
    assert_send(&present(String::new(), &[K1], COMPACT, true));
    assert_send(&verify(
        verifier(),
        String::new(),
        COMPACT,
        Default::default(),
    ));
}

#[rstest]
fn all_formats_round_trip(
    #[values(
        SDJWTSerializationFormat::Compact,
        SDJWTSerializationFormat::FlattenedJson,
        SDJWTSerializationFormat::GeneralJson
    )]
    format: SDJWTSerializationFormat,
    #[values(true, false)] key_binding: bool,
) {
    let (nonce, aud) = match key_binding {
        true => (Some(NONCE.to_owned()), Some(AUD.to_owned())),
        false => (None, None),
    };

    let verified = block_on(async {
        let sd_jwt = issued_by_k1(format.clone());
        let presentation = present(sd_jwt, &[K1], format.clone(), key_binding).await?;
        SDJWTVerifier::new(
            Box::new(SuspendingVerifier::new(&[K1])),
            presentation,
            aud,
            nonce,
            format,
        )
        .await
    })
    .unwrap()
    .verified_claims;

    let mut expected = claims();
    let expected = expected.as_object_mut().unwrap();
    expected.remove("family_name");
    let verified = verified.as_object().unwrap();
    for (claim, value) in expected.iter() {
        assert_eq!(verified.get(claim), Some(value), "claim `{claim}`");
    }
    assert!(!verified.contains_key("family_name"));
}

/// The synchronous API against the asynchronous one.
#[cfg(feature = "sync")]
mod with_sync {
    use super::*;
    use sd_jwt_rs::sync;

    fn sync_presentation(format: SDJWTSerializationFormat, key_binding: bool) -> String {
        let (nonce, aud) = match key_binding {
            true => (Some(NONCE.to_owned()), Some(AUD.to_owned())),
            false => (None, None),
        };
        let sd_jwt = sync::SDJWTIssuer::new(Box::new(builtin_signer(ISSUER_KEY, Some(K1))))
            .issue_sd_jwt(
                claims(),
                ClaimsForSelectiveDisclosureStrategy::TopLevel,
                Some(serde_json::from_str(HOLDER_JWK_KEY).unwrap()),
                false,
                format.clone(),
            )
            .unwrap();
        sync::SDJWTHolder::new(
            Box::new(builtin_verifier(&[K1])),
            Some(Box::new(builtin_signer(HOLDER_KEY, None))),
            sd_jwt,
            format,
        )
        .unwrap()
        .create_presentation(given_name_only(), nonce, aud)
        .unwrap()
    }

    #[rstest]
    fn sync_and_async_interoperate(
        #[values(
            SDJWTSerializationFormat::Compact,
            SDJWTSerializationFormat::FlattenedJson,
            SDJWTSerializationFormat::GeneralJson
        )]
        format: SDJWTSerializationFormat,
        #[values(true, false)] key_binding: bool,
        #[values(true, false)] sync_presents: bool,
    ) {
        let (nonce, aud) = match key_binding {
            true => (Some(NONCE.to_owned()), Some(AUD.to_owned())),
            false => (None, None),
        };

        // One API issues and presents, the other verifies.
        let verified = if sync_presents {
            let presentation = sync_presentation(format.clone(), key_binding);
            block_on(SDJWTVerifier::new(
                Box::new(SuspendingVerifier::new(&[K1])),
                presentation,
                aud,
                nonce,
                format,
            ))
            .unwrap()
            .verified_claims
        } else {
            let presentation = block_on(present(
                issued_by_k1(format.clone()),
                &[K1],
                format.clone(),
                key_binding,
            ))
            .unwrap();
            sync::SDJWTVerifier::new(
                Box::new(builtin_verifier(&[K1])),
                presentation,
                aud,
                nonce,
                format,
            )
            .unwrap()
            .verified_claims
        };

        assert_eq!(verified["given_name"], "John");
        assert_eq!(verified["iss"], "https://issuer.example.com");
        assert!(verified.get("family_name").is_none());
    }

    /// A signer that implements only the synchronous trait.
    struct SyncOnlySigner(SDJWTSignerBuiltin);

    impl sync::SDJWTSigner for SyncOnlySigner {
        fn header(&self) -> Result<SDJWTSignerHeader> {
            sync::SDJWTSigner::header(&self.0)
        }

        fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
            sync::SDJWTSigner::sign(&self.0, message)
        }
    }

    /// A signature verifier that implements only the synchronous trait.
    struct SyncOnlyVerifier(SDJWTSignatureVerifierBuiltin);

    impl sync::SDJWTSignatureVerifier for SyncOnlyVerifier {
        fn allowed_algs(&self, role: SDJWTSignatureRole) -> Result<Vec<String>> {
            sync::SDJWTSignatureVerifier::allowed_algs(&self.0, role)
        }

        fn verify(
            &self,
            message: &[u8],
            signature: &[u8],
            request: &SDJWTKeyRequest,
        ) -> Result<()> {
            sync::SDJWTSignatureVerifier::verify(&self.0, message, signature, request)
        }
    }

    #[test]
    fn as_async_adapts_a_sync_signer_and_verifier() {
        // Behind an `Arc`, as a signer shared between Issuers would be.
        let signer = sync::AsAsync(Arc::new(SyncOnlySigner(builtin_signer(
            ISSUER_KEY,
            Some(K1),
        ))));
        let verifier = sync::AsAsync(Arc::new(SyncOnlyVerifier(builtin_verifier(&[K1]))));

        let verified = block_on(async {
            let sd_jwt = issue(Box::new(signer), COMPACT).await?;
            SDJWTVerifier::new(Box::new(verifier), sd_jwt, None, None, COMPACT).await
        })
        .unwrap()
        .verified_claims;

        assert_eq!(verified["given_name"], "John");
    }

    /// The errors the sync and async Verifiers give for the same input.
    fn both_errors(presentation: String, nonce: &str) -> (String, String) {
        let sync_error = sync::SDJWTVerifier::new(
            Box::new(builtin_verifier(&[K1])),
            presentation.clone(),
            Some(AUD.to_owned()),
            Some(nonce.to_owned()),
            COMPACT,
        )
        .err()
        .expect("the synchronous Verifier rejects it")
        .to_string();
        let async_error = block_on(SDJWTVerifier::new(
            Box::new(SuspendingVerifier::new(&[K1])),
            presentation,
            Some(AUD.to_owned()),
            Some(nonce.to_owned()),
            COMPACT,
        ))
        .err()
        .expect("the asynchronous Verifier rejects it")
        .to_string();
        (sync_error, async_error)
    }

    #[test]
    fn sync_errors_match_async_errors() {
        let presentation = presented_by_k1(COMPACT);

        let (sync_error, async_error) = both_errors(tamper_signature(&presentation), NONCE);
        assert_eq!(sync_error, async_error);

        let (issuer_jwt, rest) = presentation.split_once('~').unwrap();
        let tampered_issuer = format!("{}~{rest}", tamper_signature(issuer_jwt));
        let (sync_error, async_error) = both_errors(tampered_issuer, NONCE);
        assert_eq!(sync_error, async_error);

        let (sync_error, async_error) = both_errors(presentation, "another-nonce");
        assert_eq!(sync_error, async_error);
    }

    /// Code that imports the whole crate must compile with `sync` on.
    mod with_a_glob_import {
        use sd_jwt_rs::*;

        #[test]
        fn builtin_methods_resolve() {
            let signer = super::builtin_signer(super::ISSUER_KEY, None);
            assert_eq!(signer.header().unwrap().alg, DEFAULT_SIGNING_ALG);
            assert!(pollster::block_on(signer.sign(b"message")).is_ok());
        }
    }
}
