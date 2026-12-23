// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! A delegation chain given without the `delegate` feature.

#![cfg(all(
    feature = "sync",
    not(feature = "delegate"),
    not(all(target_arch = "wasm32", target_os = "unknown"))
))]

use crate::utils::fixtures::{HOLDER_JWK_KEY, ISSUER_KEY, ISSUER_PUBLIC_KEY};
use jsonwebtoken::{DecodingKey, EncodingKey};
use sd_jwt_rs::error::Error;
use sd_jwt_rs::issuer::ClaimsForSelectiveDisclosureStrategy;
use sd_jwt_rs::sync::{SDJWTHolder, SDJWTIssuer, SDJWTVerifier};
use sd_jwt_rs::{
    SDJWTKeyWithAlg, SDJWTSerializationFormat, SDJWTSignatureVerifierBuiltin, SDJWTSignerBuiltin,
    DEFAULT_SIGNING_ALG,
};
use serde_json::json;

mod utils;

const ALGS: &[&str] = &[DEFAULT_SIGNING_ALG];
const COMPACT: SDJWTSerializationFormat = SDJWTSerializationFormat::Compact;

/// An issued SD-JWT followed by `~~` and one more JWT, as a one-link chain is.
fn chain() -> String {
    let signer = SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(
        EncodingKey::from_ec_pem(ISSUER_KEY.as_bytes()).unwrap(),
        DEFAULT_SIGNING_ALG,
    ))
    .unwrap();
    let sd_jwt = SDJWTIssuer::new(Box::new(signer))
        .issue_sd_jwt(
            json!({"iss": "https://issuer.example.com", "given_name": "John"}),
            ClaimsForSelectiveDisclosureStrategy::TopLevel,
            Some(serde_json::from_str(HOLDER_JWK_KEY).unwrap()),
            false,
            COMPACT,
        )
        .unwrap();
    let issuer_jwt = sd_jwt.split('~').next().unwrap().to_owned();
    format!("{sd_jwt}~{issuer_jwt}~")
}

#[test]
fn chain_without_the_feature_is_rejected() {
    let input = chain();
    assert!(input.contains("~~"));

    let holder = SDJWTHolder::new_unverified(input.clone(), COMPACT);
    assert!(
        matches!(holder, Err(Error::InvalidDisclosure(_))),
        "holder: {:?}",
        holder.err()
    );

    let verifier = SDJWTSignatureVerifierBuiltin::new(ALGS, Some(ALGS))
        .with_issuer_verifying_key(SDJWTKeyWithAlg::new(
            DecodingKey::from_ec_pem(ISSUER_PUBLIC_KEY.as_bytes()).unwrap(),
            DEFAULT_SIGNING_ALG,
        ))
        .unwrap();
    let verified = SDJWTVerifier::new(Box::new(verifier), input, None, None, COMPACT);
    assert!(
        matches!(verified, Err(Error::InvalidDisclosure(_))),
        "verifier: {:?}",
        verified.err()
    );
}
