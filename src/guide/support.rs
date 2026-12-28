// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

// Demo keys and SD-JWTs, included by the examples in the guides.

pub use jsonwebtoken::{jwk::Jwk, DecodingKey, EncodingKey};
pub use sd_jwt_rs::error::{Error, Result};
pub use sd_jwt_rs::*;
pub use serde_json::{json, Map, Value};

mod fixtures {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/utils/fixtures.rs"
    ));
}
pub use fixtures::*;

pub const COMPACT: SDJWTSerializationFormat = SDJWTSerializationFormat::Compact;

pub fn aud() -> String {
    "https://verifier.example.org".to_string()
}

pub fn nonce() -> String {
    "1234567890".to_string()
}

pub fn builtin_signer(pem: &str) -> SDJWTSignerBuiltin {
    let key = EncodingKey::from_ec_pem(pem.as_bytes()).unwrap();
    SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(key, "ES256")).unwrap()
}

pub fn public_key(pem: &str) -> SDJWTKeyWithAlg<DecodingKey> {
    SDJWTKeyWithAlg::new(DecodingKey::from_ec_pem(pem.as_bytes()).unwrap(), "ES256")
}

pub fn issuer_signer() -> Box<SDJWTSignerBuiltin> {
    Box::new(builtin_signer(ISSUER_KEY))
}

pub fn holder_signer() -> Box<SDJWTSignerBuiltin> {
    Box::new(builtin_signer(HOLDER_KEY))
}

pub fn delegate_signer() -> Box<SDJWTSignerBuiltin> {
    Box::new(builtin_signer(ISSUER_KEY_2))
}

pub fn holder_jwk() -> Jwk {
    serde_json::from_str(HOLDER_JWK_KEY).unwrap()
}

pub fn delegate_jwk() -> Jwk {
    serde_json::from_value(json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "bN-hp3IN0GZB3OlaQnHDPhY4nZsZbQyo4wY-y1NWCvA",
        "y": "vaSsH5jt9zt3aQvTvrSaFYLyjPG9Ug-2vntoNXlCbVU",
    }))
    .unwrap()
}

/// Trusts the Issuer's key, and the Holder's key in `cnf`.
pub fn signature_verifier() -> Box<SDJWTSignatureVerifierBuiltin> {
    let verifier = SDJWTSignatureVerifierBuiltin::new(&["ES256"], Some(&["ES256"]))
        .with_issuer_verifying_key(public_key(ISSUER_PUBLIC_KEY))
        .unwrap();
    Box::new(verifier)
}

pub fn claims() -> Value {
    json!({
        "iss": "https://issuer.example.com",
        "exp": 4102444800u64,
        "vct": "https://issuer.example.com/identity",
        "given_name": "John",
        "address": {"country": "DE", "locality": "Berlin"},
        "nationalities": ["DE", "US"],
    })
}

/// An SD-JWT with every claim selectively disclosable, bound to the Holder's key.
pub async fn issued_sd_jwt() -> String {
    let strategy = ClaimsForSelectiveDisclosureStrategy::AllLevels;
    SDJWTIssuer::new(issuer_signer())
        .with_typ("dc+sd-jwt")
        .issue_sd_jwt(claims(), strategy, Some(holder_jwk()), false, COMPACT)
        .await
        .unwrap()
}

pub async fn holder() -> SDJWTHolder {
    let sd_jwt = issued_sd_jwt().await;
    SDJWTHolder::new(signature_verifier(), Some(holder_signer()), sd_jwt, COMPACT)
        .await
        .unwrap()
}

/// Discloses `given_name` and `vct`, with a Key Binding JWT.
pub async fn presentation() -> String {
    let claims = json!({"given_name": true, "vct": true});
    let claims = claims.as_object().unwrap().clone();
    holder()
        .await
        .create_presentation(claims, Some(nonce()), Some(aud()))
        .await
        .unwrap()
}
