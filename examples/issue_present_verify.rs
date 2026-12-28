// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! The example of the README, with demo keys:
//! `cargo run --example issue_present_verify`

// README example: begin
use jsonwebtoken::{jwk::Jwk, DecodingKey, EncodingKey};
use sd_jwt_rs::{error::Result, SDJWTSerializationFormat::Compact, *};
use serde_json::{json, Value};
use std::sync::Arc;

async fn issue_present_verify(
    issuer_key: EncodingKey,
    issuer_public_key: DecodingKey,
    holder_key: EncodingKey,
    holder_public_key: Jwk,
) -> Result<Value> {
    // Issuer: sign the claims, each of them selectively disclosable.
    let issuer_signer = SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(issuer_key, "ES256"))?;
    let claims = json!({
        "iss": "https://issuer.example.com",
        "given_name": "John",
        "birthdate": "1940-01-01",
        "address": {"country": "DE", "locality": "Berlin"}
    });
    let strategy = ClaimsForSelectiveDisclosureStrategy::TopLevel;
    let sd_jwt = SDJWTIssuer::new(Box::new(issuer_signer))
        .issue_sd_jwt(claims, strategy, Some(holder_public_key), false, Compact)
        .await?;

    // The Holder and the Verifier trust the Issuer's key.
    let trusted = Arc::new(
        SDJWTSignatureVerifierBuiltin::new(&["ES256"], Some(&["ES256"]))
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(issuer_public_key, "ES256"))?,
    );
    // The Verifier's identifier, and a value it chose for this request.
    let aud = Some("https://verifier.example.org".to_string());
    let nonce = Some("1234567890".to_string());

    // Holder: disclose only `given_name`, and sign a Key Binding JWT.
    let holder_signer = SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(holder_key, "ES256"))?;
    let mut holder = SDJWTHolder::new(
        Box::new(trusted.clone()),
        Some(Box::new(holder_signer)),
        sd_jwt,
        Compact,
    )
    .await?;
    let disclose = json!({"given_name": true}).as_object().unwrap().clone();
    let presentation = holder
        .create_presentation(disclose, nonce.clone(), aud.clone())
        .await?;

    // Verifier: check the signatures, the Disclosures and the Key Binding.
    let verifier = SDJWTVerifier::new(Box::new(trusted), presentation, aud, nonce, Compact).await?;
    Ok(verifier.verified_claims) // `iss`, `cnf` and `given_name`
}
// README example: end

#[allow(unused)]
#[path = "../tests/utils/fixtures.rs"]
mod demo_keys;

pub fn main() {
    let claims = pollster::block_on(issue_present_verify(
        EncodingKey::from_ec_pem(demo_keys::ISSUER_KEY.as_bytes()).unwrap(),
        DecodingKey::from_ec_pem(demo_keys::ISSUER_PUBLIC_KEY.as_bytes()).unwrap(),
        EncodingKey::from_ec_pem(demo_keys::HOLDER_KEY.as_bytes()).unwrap(),
        serde_json::from_str(demo_keys::HOLDER_JWK_KEY).unwrap(),
    ))
    .unwrap();
    println!("{claims:#}");

    let names: Vec<&String> = claims.as_object().unwrap().keys().collect();
    assert_eq!(names, ["iss", "cnf", "given_name"]);
}
