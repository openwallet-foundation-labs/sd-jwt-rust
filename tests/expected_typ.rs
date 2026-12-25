// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! `SDJWTVerifierOptions::with_expected_typ`: explicit typing (RFC 9901 §9.11).
#![cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]

use crate::utils::fixtures::{HOLDER_JWK_KEY, HOLDER_KEY, ISSUER_KEY, ISSUER_PUBLIC_KEY};
use jsonwebtoken::{DecodingKey, EncodingKey};
use rstest::rstest;
use sd_jwt_rs::error::{Error, Result};
use sd_jwt_rs::issuer::ClaimsForSelectiveDisclosureStrategy;
use sd_jwt_rs::{
    SDJWTHolder, SDJWTIssuer, SDJWTKeyWithAlg, SDJWTSerializationFormat, SDJWTSignaturePolicy,
    SDJWTSignatureVerifier, SDJWTSignatureVerifierBuiltin, SDJWTSigner, SDJWTSignerBuiltin,
    SDJWTVerifier, SDJWTVerifierOptions, DEFAULT_SIGNING_ALG,
};
use serde_json::{json, Map};

mod utils;

const COMPACT: SDJWTSerializationFormat = SDJWTSerializationFormat::Compact;
const GENERAL: SDJWTSerializationFormat = SDJWTSerializationFormat::GeneralJson;

fn signer(pem: &str) -> Box<dyn SDJWTSigner> {
    let key = EncodingKey::from_ec_pem(pem.as_bytes()).unwrap();
    Box::new(SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(key, DEFAULT_SIGNING_ALG)).unwrap())
}

fn signature_verifier() -> Box<dyn SDJWTSignatureVerifier> {
    let algs = &[DEFAULT_SIGNING_ALG];
    let key = DecodingKey::from_ec_pem(ISSUER_PUBLIC_KEY.as_bytes()).unwrap();
    Box::new(
        SDJWTSignatureVerifierBuiltin::new(algs, Some(algs))
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(key, DEFAULT_SIGNING_ALG))
            .unwrap(),
    )
}

fn issuer(typ: Option<&str>) -> SDJWTIssuer {
    let issuer = SDJWTIssuer::new(signer(ISSUER_KEY));
    match typ {
        Some(typ) => issuer.with_typ(typ),
        None => issuer,
    }
}

async fn issue(typ: Option<&str>, format: SDJWTSerializationFormat) -> String {
    issuer(typ)
        .issue_sd_jwt(
            json!({"iss": "https://issuer.example.com", "name": "Erika"}),
            ClaimsForSelectiveDisclosureStrategy::TopLevel,
            Some(serde_json::from_str(HOLDER_JWK_KEY).unwrap()),
            false,
            format,
        )
        .await
        .unwrap()
}

/// Issued with the first `typ` and co-signed with the second.
async fn co_signed(first: Option<&str>, second: Option<&str>) -> String {
    let sd_jwt = issue(first, GENERAL).await;
    issuer(second).add_signature(&sd_jwt).await.unwrap()
}

async fn verify(
    sd_jwt: String,
    format: SDJWTSerializationFormat,
    options: SDJWTVerifierOptions,
) -> Result<SDJWTVerifier> {
    SDJWTVerifier::new_with_options(signature_verifier(), sd_jwt, None, None, format, options).await
}

fn expecting(typs: &[&str]) -> SDJWTVerifierOptions {
    SDJWTVerifierOptions::default().with_expected_typ(typs)
}

#[track_caller]
fn assert_refused(result: Result<SDJWTVerifier>, typ: Option<&str>) {
    match result.err().expect("the `typ` was accepted") {
        Error::IssuerTypMismatch { found } => assert_eq!(found.as_deref(), typ),
        other => panic!("another error: {other:?}"),
    }
}

#[rstest]
#[case::the_same("dc+sd-jwt", &["dc+sd-jwt"])]
#[case::one_of_several("vc+sd-jwt", &["dc+sd-jwt", "vc+sd-jwt"])]
#[case::prefix_in_the_header("application/dc+sd-jwt", &["dc+sd-jwt"])]
#[case::prefix_in_the_option("dc+sd-jwt", &["application/dc+sd-jwt"])]
#[case::another_case("Application/DC+SD-JWT", &["dc+sd-jwt"])]
#[case::parameters("dc+sd-jwt;v=A", &["DC+sd-jwt;v=A"])]
#[pollster::test]
async fn accepts_an_expected_typ(
    #[case] typ: &str,
    #[case] expected: &[&str],
    #[values(COMPACT, SDJWTSerializationFormat::FlattenedJson, GENERAL)]
    format: SDJWTSerializationFormat,
) {
    let sd_jwt = issue(Some(typ), format.clone()).await;
    let verified = verify(sd_jwt, format, expecting(expected)).await.unwrap();
    assert_eq!(verified.verified_claims["name"], "Erika");
}

#[rstest]
#[case::another(Some("example+sd-jwt"), &["dc+sd-jwt"])]
#[case::none(None, &["dc+sd-jwt"])]
#[case::empty(Some(""), &["dc+sd-jwt"])]
#[case::a_longer_one(Some("dc+sd-jwt2"), &["dc+sd-jwt"])]
#[case::another_top_level_type(Some("text/dc+sd-jwt"), &["dc+sd-jwt"])]
// RFC 7515 §4.1.9: nothing is prepended to a value with a `/`, wherever it is.
#[case::slash_in_a_parameter(Some("dc+sd-jwt;v=1/2"), &["application/dc+sd-jwt;v=1/2"])]
#[case::parameters_in_another_case(Some("dc+sd-jwt;v=a"), &["dc+sd-jwt;v=A"])]
#[case::parameters_not_expected(Some("dc+sd-jwt;v=A"), &["dc+sd-jwt"])]
#[case::not_ascii(Some("\u{212a}b+sd-jwt"), &["kb+sd-jwt"])]
#[case::nothing_is_expected(Some("dc+sd-jwt"), &[])]
#[case::nothing_is_expected_and_none(None, &[])]
#[pollster::test]
async fn refuses_another_typ(
    #[case] typ: Option<&str>,
    #[case] expected: &[&str],
    #[values(COMPACT, SDJWTSerializationFormat::FlattenedJson, GENERAL)]
    format: SDJWTSerializationFormat,
) {
    let sd_jwt = issue(typ, format.clone()).await;
    assert_refused(verify(sd_jwt, format, expecting(expected)).await, typ);
}

#[rstest]
#[pollster::test]
async fn any_typ_is_accepted_by_default(
    #[values(None, Some("dc+sd-jwt"), Some("JWT"))] typ: Option<&str>,
) {
    let sd_jwt = issue(typ, COMPACT).await;
    verify(sd_jwt, COMPACT, SDJWTVerifierOptions::default())
        .await
        .unwrap();
}

#[rstest]
#[case::first(Some("JWT"), Some("dc+sd-jwt"), Some("JWT"))]
#[case::second(Some("dc+sd-jwt"), None, None)]
#[pollster::test]
async fn every_signature_needs_the_typ(
    #[case] first: Option<&str>,
    #[case] second: Option<&str>,
    #[case] found: Option<&str>,
) {
    let sd_jwt = co_signed(first, second).await;
    let options = expecting(&["dc+sd-jwt"]);
    assert_refused(verify(sd_jwt, GENERAL, options).await, found);
}

#[rstest]
#[case(Some("JWT"), Some("dc+sd-jwt"))]
#[case(Some("dc+sd-jwt"), None)]
#[pollster::test]
async fn one_signature_with_the_typ_is_enough_under_any(
    #[case] first: Option<&str>,
    #[case] second: Option<&str>,
) {
    let sd_jwt = co_signed(first, second).await;
    let options = expecting(&["dc+sd-jwt"]).with_signature_policy(SDJWTSignaturePolicy::Any);
    verify(sd_jwt, GENERAL, options).await.unwrap();
}

/// The signature that verifies and the one with the `typ` have to be the same.
#[pollster::test]
async fn a_typ_without_a_valid_signature_does_not_count_under_any() {
    let sd_jwt = co_signed(Some("JWT"), Some("dc+sd-jwt")).await;
    let mut json: serde_json::Value = serde_json::from_str(&sd_jwt).unwrap();
    json["signatures"][1]["signature"] = json["signatures"][0]["signature"].clone();
    let options = expecting(&["dc+sd-jwt"]).with_signature_policy(SDJWTSignaturePolicy::Any);
    let error = verify(json.to_string(), GENERAL, options)
        .await
        .err()
        .unwrap();
    assert!(matches!(error, Error::InvalidInput(_)), "{error:?}");
}

#[pollster::test]
async fn an_unprotected_typ_does_not_count() {
    let sd_jwt = issue(None, GENERAL).await;
    let mut json: serde_json::Value = serde_json::from_str(&sd_jwt).unwrap();
    json["signatures"][0]["header"]["typ"] = json!("dc+sd-jwt");
    let result = verify(json.to_string(), GENERAL, expecting(&["dc+sd-jwt"])).await;
    assert_refused(result, None);
}

#[pollster::test]
async fn is_checked_with_key_binding_too() {
    let sd_jwt = issue(Some("dc+sd-jwt"), COMPACT).await;
    let mut holder = SDJWTHolder::new(
        signature_verifier(),
        Some(signer(HOLDER_KEY)),
        sd_jwt,
        COMPACT,
    )
    .await
    .unwrap();
    let presentation = holder
        .create_presentation(
            Map::new(),
            Some("nonce-1".to_owned()),
            Some("https://verifier.example.org".to_owned()),
        )
        .await
        .unwrap();
    let verify = |typ| {
        SDJWTVerifier::new_with_options(
            signature_verifier(),
            presentation.clone(),
            Some("https://verifier.example.org".to_owned()),
            Some("nonce-1".to_owned()),
            COMPACT,
            expecting(&[typ]),
        )
    };
    verify("dc+sd-jwt").await.unwrap();
    // The `typ` of the KB-JWT is no `typ` of the Issuer-signed JWT.
    assert_refused(verify("kb+jwt").await, Some("dc+sd-jwt"));
}

#[test]
fn the_message_escapes_the_typ() {
    let found = Some("a\nb".to_owned());
    let message = Error::IssuerTypMismatch { found }.to_string();
    assert_eq!(
        message,
        r#"typ mismatch on the Issuer-signed JWT: found Some("a\nb")"#
    );
}

/// The option is about the Issuer-signed JWT; the `typ` of a link is always checked.
#[cfg(feature = "delegate")]
#[pollster::test]
async fn is_checked_in_a_delegation_chain() {
    use sd_jwt_rs::{ChainBindingMode, ClaimsToForward};

    let sd_jwt = issue(Some("dc+sd-jwt"), COMPACT).await;
    let chain = SDJWTHolder::new(
        signature_verifier(),
        Some(signer(HOLDER_KEY)),
        sd_jwt,
        COMPACT,
    )
    .await
    .unwrap()
    .delegate(
        vec![json!({"task": "read"})],
        "https://delegate.example.org".to_owned(),
        "link-nonce-1".to_owned(),
        ClaimsToForward::All,
        None,
        ChainBindingMode::SdHash,
    )
    .await
    .unwrap();

    let receive = |typ| {
        SDJWTVerifier::verify_delegation(
            signature_verifier(),
            chain.clone(),
            None,
            None,
            COMPACT,
            expecting(&[typ]),
        )
    };
    receive("dc+sd-jwt").await.unwrap();
    assert_refused(receive("kb+sd-jwt").await, Some("dc+sd-jwt"));

    let options = |typ| expecting(&[typ]).with_delegation(true);
    verify(chain.clone(), COMPACT, options("dc+sd-jwt"))
        .await
        .unwrap();
    let refused = verify(chain.clone(), COMPACT, options("kb+sd-jwt")).await;
    assert_refused(refused, Some("dc+sd-jwt"));
}
