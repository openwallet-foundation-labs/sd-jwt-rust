// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! Run with `wasm-pack test --node -- --test wasm`.

#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]

use crate::utils::fixtures::{HOLDER_JWK_KEY, HOLDER_KEY, ISSUER_KEY, ISSUER_PUBLIC_KEY};
use jsonwebtoken::{DecodingKey, EncodingKey};
use sd_jwt_rs::issuer::ClaimsForSelectiveDisclosureStrategy;
use sd_jwt_rs::utils::base64url_decode;
use sd_jwt_rs::{
    SDJWTHolder, SDJWTIssuer, SDJWTKeyWithAlg, SDJWTSerializationFormat, SDJWTSignatureVerifier,
    SDJWTSignatureVerifierBuiltin, SDJWTSigner, SDJWTSignerBuiltin, SDJWTVerifier,
    DEFAULT_SIGNING_ALG,
};
use serde_json::{json, Value};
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

fn verifier() -> Box<dyn SDJWTSignatureVerifier> {
    Box::new(
        SDJWTSignatureVerifierBuiltin::new(ALGS, Some(ALGS))
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(
                DecodingKey::from_ec_pem(ISSUER_PUBLIC_KEY.as_bytes()).unwrap(),
                DEFAULT_SIGNING_ALG,
            ))
            .unwrap(),
    )
}

fn claims(exp: u64) -> Value {
    json!({"iss": "https://issuer.example.com", "exp": exp, "sub": "user-1"})
}

fn issue(signer: Box<dyn SDJWTSigner>, claims: Value) -> String {
    SDJWTIssuer::new(signer)
        .issue_sd_jwt(
            claims,
            ClaimsForSelectiveDisclosureStrategy::AllLevels,
            Some(serde_json::from_str(HOLDER_JWK_KEY).unwrap()),
            false,
            SDJWTSerializationFormat::Compact,
        )
        .unwrap()
}

/// Presents all claims with a Key Binding JWT.
fn present(sd_jwt: String, claims: &Value) -> String {
    SDJWTHolder::new(
        verifier(),
        Some(Box::new(builtin_signer(HOLDER_KEY))),
        sd_jwt,
        SDJWTSerializationFormat::Compact,
    )
    .unwrap()
    .create_presentation(
        claims.as_object().unwrap().clone(),
        Some(NONCE.to_owned()),
        Some(AUD.to_owned()),
    )
    .unwrap()
}

#[wasm_bindgen_test]
fn issue_present_verify_with_key_binding() {
    let claims = claims(1883000000);
    let sd_jwt = issue(Box::new(builtin_signer(ISSUER_KEY)), claims.clone());
    let presentation = present(sd_jwt, &claims);

    let verified = SDJWTVerifier::new(
        verifier(),
        presentation,
        Some(AUD.to_owned()),
        Some(NONCE.to_owned()),
        SDJWTSerializationFormat::Compact,
    )
    .unwrap();

    assert_eq!(verified.verified_claims["sub"], "user-1");
}

#[wasm_bindgen_test]
fn expired_sd_jwt_is_rejected() {
    let sd_jwt = issue(Box::new(builtin_signer(ISSUER_KEY)), claims(1));

    let result = SDJWTVerifier::new(
        verifier(),
        sd_jwt,
        None,
        None,
        SDJWTSerializationFormat::Compact,
    );

    match result {
        Ok(_) => panic!("accepted an expired SD-JWT"),
        Err(err) => assert!(err.to_string().contains("expired"), "got: {err}"),
    }
}

#[wasm_bindgen_test]
fn clock_is_in_seconds() {
    let claims = claims(1883000000);
    let sd_jwt = issue(Box::new(builtin_signer(ISSUER_KEY)), claims.clone());
    let presentation = present(sd_jwt, &claims);

    let kb_jwt = presentation.rsplit('~').next().unwrap();
    let kb_payload: Value =
        serde_json::from_slice(&base64url_decode(kb_jwt.split('.').nth(1).unwrap()).unwrap())
            .unwrap();
    let iat = kb_payload["iat"].as_f64().unwrap();
    let now = js_sys::Date::now() / 1000.0;

    assert!((now - iat).abs() < 120.0, "iat {iat} is not near {now}");
}

/// A signer that is not `Send` or `Sync`.
struct HostSigner {
    inner: SDJWTSignerBuiltin,
    _host_handle: std::rc::Rc<()>,
}

impl SDJWTSigner for HostSigner {
    fn header(&self) -> sd_jwt_rs::error::Result<sd_jwt_rs::SDJWTSignerHeader> {
        self.inner.header()
    }

    fn sign(&self, message: &[u8]) -> sd_jwt_rs::error::Result<Vec<u8>> {
        self.inner.sign(message)
    }
}

#[wasm_bindgen_test]
fn non_send_signer_is_accepted() {
    let signer = HostSigner {
        inner: builtin_signer(ISSUER_KEY),
        _host_handle: std::rc::Rc::new(()),
    };

    let sd_jwt = issue(Box::new(signer), claims(1883000000));

    let verified = SDJWTVerifier::new(
        verifier(),
        sd_jwt,
        None,
        None,
        SDJWTSerializationFormat::Compact,
    )
    .unwrap();
    assert_eq!(
        verified.verified_claims["iss"],
        "https://issuer.example.com"
    );
}

/// A signature verifier that is not `Send` or `Sync`.
struct HostVerifier {
    inner: Box<dyn SDJWTSignatureVerifier>,
    _host_handle: std::rc::Rc<()>,
}

impl SDJWTSignatureVerifier for HostVerifier {
    fn allowed_algs(
        &self,
        role: sd_jwt_rs::SDJWTSignatureRole,
    ) -> sd_jwt_rs::error::Result<Vec<String>> {
        self.inner.allowed_algs(role)
    }

    fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        request: &sd_jwt_rs::SDJWTKeyRequest,
    ) -> sd_jwt_rs::error::Result<()> {
        self.inner.verify(message, signature, request)
    }
}

#[wasm_bindgen_test]
fn non_send_signature_verifier_is_accepted() {
    let sd_jwt = issue(Box::new(builtin_signer(ISSUER_KEY)), claims(1883000000));
    let host_verifier = HostVerifier {
        inner: verifier(),
        _host_handle: std::rc::Rc::new(()),
    };

    let verified = SDJWTVerifier::new(
        Box::new(host_verifier),
        sd_jwt,
        None,
        None,
        SDJWTSerializationFormat::Compact,
    )
    .unwrap();
    assert_eq!(verified.verified_claims["sub"], "user-1");
}
