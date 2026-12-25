// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! Run with `wasm-pack test --node -- --test wasm`.

#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]

use crate::utils::fixtures::{HOLDER_JWK_KEY, HOLDER_KEY, ISSUER_KEY, ISSUER_PUBLIC_KEY};
use jsonwebtoken::{DecodingKey, EncodingKey};
use sd_jwt_rs::error::Result;
use sd_jwt_rs::issuer::ClaimsForSelectiveDisclosureStrategy;
use sd_jwt_rs::utils::base64url_decode;
use sd_jwt_rs::{
    async_trait, SDJWTHolder, SDJWTIssuer, SDJWTKeyRequest, SDJWTKeyWithAlg,
    SDJWTSerializationFormat, SDJWTSignatureRole, SDJWTSignatureVerifier,
    SDJWTSignatureVerifierBuiltin, SDJWTSigner, SDJWTSignerBuiltin, SDJWTSignerHeader,
    SDJWTVerifier, DEFAULT_SIGNING_ALG,
};
use serde_json::{json, Value};
use std::rc::Rc;
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::wasm_bindgen_test;

mod utils;

const AUD: &str = "https://verifier.example.org";
const NONCE: &str = "1234567890";
const ALGS: &[&str] = &[DEFAULT_SIGNING_ALG];

fn builtin_signer(pem: &str) -> SDJWTSignerBuiltin {
    SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(
        EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
        DEFAULT_SIGNING_ALG,
    ))
    .unwrap()
}

fn builtin_verifier() -> SDJWTSignatureVerifierBuiltin {
    SDJWTSignatureVerifierBuiltin::new(ALGS, Some(ALGS))
        .with_issuer_verifying_key(SDJWTKeyWithAlg::new(
            DecodingKey::from_ec_pem(ISSUER_PUBLIC_KEY.as_bytes()).unwrap(),
            DEFAULT_SIGNING_ALG,
        ))
        .unwrap()
}

fn claims(exp: u64) -> Value {
    json!({"iss": "https://issuer.example.com", "exp": exp, "sub": "user-1"})
}

async fn issue(signer: Box<dyn SDJWTSigner>, claims: Value) -> String {
    SDJWTIssuer::new(signer)
        .issue_sd_jwt(
            claims,
            ClaimsForSelectiveDisclosureStrategy::AllLevels,
            Some(serde_json::from_str(HOLDER_JWK_KEY).unwrap()),
            false,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
}

/// Presents all claims with a Key Binding JWT.
async fn present(sd_jwt: String, claims: &Value) -> String {
    SDJWTHolder::new(
        Box::new(builtin_verifier()),
        Some(Box::new(builtin_signer(HOLDER_KEY))),
        sd_jwt,
        SDJWTSerializationFormat::Compact,
    )
    .await
    .unwrap()
    .create_presentation(
        utils::all_of(claims),
        Some(NONCE.to_owned()),
        Some(AUD.to_owned()),
    )
    .await
    .unwrap()
}

async fn verify(verifier: Box<dyn SDJWTSignatureVerifier>, sd_jwt: String) -> Result<Value> {
    SDJWTVerifier::new(
        verifier,
        sd_jwt,
        None,
        None,
        SDJWTSerializationFormat::Compact,
    )
    .await
    .map(|verifier| verifier.verified_claims)
}

#[wasm_bindgen_test]
async fn issue_present_verify_with_key_binding() {
    let claims = claims(1883000000);
    let sd_jwt = issue(Box::new(builtin_signer(ISSUER_KEY)), claims.clone()).await;
    let presentation = present(sd_jwt, &claims).await;

    let verified = SDJWTVerifier::new(
        Box::new(builtin_verifier()),
        presentation,
        Some(AUD.to_owned()),
        Some(NONCE.to_owned()),
        SDJWTSerializationFormat::Compact,
    )
    .await
    .unwrap();

    assert_eq!(verified.verified_claims["sub"], "user-1");
}

#[wasm_bindgen_test]
async fn expired_sd_jwt_is_rejected() {
    let sd_jwt = issue(Box::new(builtin_signer(ISSUER_KEY)), claims(1)).await;

    match verify(Box::new(builtin_verifier()), sd_jwt).await {
        Ok(_) => panic!("accepted an expired SD-JWT"),
        Err(err) => assert!(err.to_string().contains("expired"), "got: {err}"),
    }
}

#[wasm_bindgen_test]
async fn clock_is_in_seconds() {
    let claims = claims(1883000000);
    let sd_jwt = issue(Box::new(builtin_signer(ISSUER_KEY)), claims.clone()).await;
    let presentation = present(sd_jwt, &claims).await;

    let kb_jwt = presentation.rsplit('~').next().unwrap();
    let kb_payload: Value =
        serde_json::from_slice(&base64url_decode(kb_jwt.split('.').nth(1).unwrap()).unwrap())
            .unwrap();
    let iat = kb_payload["iat"].as_f64().unwrap();
    let now = js_sys::Date::now() / 1000.0;

    assert!((now - iat).abs() < 120.0, "iat {iat} is not near {now}");
}

/// A signer that waits for a JavaScript promise and is not `Send`.
struct HostSigner {
    inner: SDJWTSignerBuiltin,
    _host_handle: Rc<()>,
}

#[async_trait(?Send)]
impl SDJWTSigner for HostSigner {
    fn header(&self) -> Result<SDJWTSignerHeader> {
        self.inner.header()
    }

    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        JsFuture::from(js_sys::Promise::resolve(&JsValue::NULL))
            .await
            .unwrap();
        self.inner.sign(message).await
    }
}

/// A signature verifier that waits for a JavaScript promise and is not `Send`.
struct HostVerifier {
    inner: SDJWTSignatureVerifierBuiltin,
    _host_handle: Rc<()>,
}

#[async_trait(?Send)]
impl SDJWTSignatureVerifier for HostVerifier {
    fn allowed_algs(&self, role: SDJWTSignatureRole) -> Result<Vec<String>> {
        self.inner.allowed_algs(role)
    }

    async fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        request: &SDJWTKeyRequest,
    ) -> Result<()> {
        JsFuture::from(js_sys::Promise::resolve(&JsValue::NULL))
            .await
            .unwrap();
        self.inner.verify(message, signature, request).await
    }
}

#[wasm_bindgen_test]
async fn non_send_signer_awaits_a_javascript_promise() {
    let signer = HostSigner {
        inner: builtin_signer(ISSUER_KEY),
        _host_handle: Rc::new(()),
    };

    let sd_jwt = issue(Box::new(signer), claims(1883000000)).await;

    let verified = verify(Box::new(builtin_verifier()), sd_jwt).await.unwrap();
    assert_eq!(verified["iss"], "https://issuer.example.com");
}

#[wasm_bindgen_test]
async fn non_send_signature_verifier_awaits_a_javascript_promise() {
    let sd_jwt = issue(Box::new(builtin_signer(ISSUER_KEY)), claims(1883000000)).await;
    let verifier = HostVerifier {
        inner: builtin_verifier(),
        _host_handle: Rc::new(()),
    };

    let verified = verify(Box::new(verifier), sd_jwt).await.unwrap();

    assert_eq!(verified["sub"], "user-1");
}

#[cfg(feature = "sync")]
#[wasm_bindgen_test]
fn sync_api_runs_without_a_runtime() {
    use sd_jwt_rs::sync;

    let sd_jwt = sync::SDJWTIssuer::new(Box::new(builtin_signer(ISSUER_KEY)))
        .issue_sd_jwt(
            claims(1883000000),
            ClaimsForSelectiveDisclosureStrategy::AllLevels,
            None,
            false,
            SDJWTSerializationFormat::Compact,
        )
        .unwrap();

    let verified = sync::SDJWTVerifier::new(
        Box::new(builtin_verifier()),
        sd_jwt,
        None,
        None,
        SDJWTSerializationFormat::Compact,
    )
    .unwrap();
    assert_eq!(verified.verified_claims["sub"], "user-1");
}

#[cfg(feature = "delegate")]
#[wasm_bindgen_test]
async fn delegation_round_trips() {
    use crate::utils::fixtures::{ISSUER_KEY_2, ISSUER_PUBLIC_KEY_2};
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

    let claims = claims(1883000000);
    let sd_jwt = issue(Box::new(builtin_signer(ISSUER_KEY)), claims).await;
    let mut holder = SDJWTHolder::new(
        Box::new(builtin_verifier()),
        Some(Box::new(builtin_signer(HOLDER_KEY))),
        sd_jwt,
        SDJWTSerializationFormat::Compact,
    )
    .await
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
        .await
        .unwrap();

    let presentation = SDJWTHolder::new(
        Box::new(builtin_verifier()),
        Some(Box::new(builtin_signer(ISSUER_KEY_2))),
        chain,
        SDJWTSerializationFormat::Compact,
    )
    .await
    .unwrap()
    .create_presentation(
        serde_json::Map::new(),
        Some(NONCE.to_owned()),
        Some(AUD.to_owned()),
    )
    .await
    .unwrap();

    let verified = SDJWTVerifier::new_with_options(
        Box::new(builtin_verifier()),
        presentation,
        Some(AUD.to_owned()),
        Some(NONCE.to_owned()),
        SDJWTSerializationFormat::Compact,
        sd_jwt_rs::SDJWTVerifierOptions::default().with_delegation(true),
    )
    .await
    .unwrap();
    let delegation = verified.delegation.unwrap();
    assert_eq!(delegation.delegate_payloads.len(), 1);
    assert_eq!(delegation.delegate_payloads[0][0]["scope"], "read");
    assert_eq!(delegation.cnfs.len(), 1);
    assert_eq!(verified.verified_claims["sub"], "user-1");
    assert!(verified.verified_claims.get("scope").is_none());
}
