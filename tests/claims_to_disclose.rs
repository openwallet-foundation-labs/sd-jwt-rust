// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! What each value in `claims_to_disclose` makes a Verifier see.
#![cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]

use crate::utils::fixtures::{ISSUER_KEY, ISSUER_PUBLIC_KEY};
use jsonwebtoken::{DecodingKey, EncodingKey};
use rstest::rstest;
use sd_jwt_rs::error::{Error, Result};
use sd_jwt_rs::issuer::ClaimsForSelectiveDisclosureStrategy;
use sd_jwt_rs::{
    SDJWTHolder, SDJWTIssuer, SDJWTKeyWithAlg, SDJWTSerializationFormat,
    SDJWTSignatureVerifierBuiltin, SDJWTSignerBuiltin, SDJWTVerifier, DEFAULT_SIGNING_ALG,
};
use serde_json::{json, Value};

mod utils;

const COMPACT: SDJWTSerializationFormat = SDJWTSerializationFormat::Compact;

/// `iss`, `contact`, `contact.phone`, `address.country`, `languages` and `languages[0]` are always
/// disclosed (the country with its address), the rest only on request.
async fn issue() -> String {
    let key = EncodingKey::from_ec_pem(ISSUER_KEY.as_bytes()).unwrap();
    let signer = SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(key, DEFAULT_SIGNING_ALG)).unwrap();
    SDJWTIssuer::new(Box::new(signer))
        .issue_sd_jwt(
            json!({
                "iss": "https://issuer.example.com",
                "name": "Erika",
                "address": {"country": "DE", "city": "Berlin", "geo": {"lat": 52.5}},
                "contact": {"phone": "123", "email": "erika@example.com"},
                "languages": ["de", "en"],
                "nationalities": ["DE", "US"],
            }),
            ClaimsForSelectiveDisclosureStrategy::Custom(vec![
                "$.name",
                "$.address",
                "$.address.city",
                "$.address.geo",
                "$.address.geo.lat",
                "$.contact.email",
                "$.languages[1]",
                "$.nationalities",
                "$.nationalities[0]",
                "$.nationalities[1]",
            ]),
            None,
            false,
            COMPACT,
        )
        .await
        .unwrap()
}

/// The claims a Verifier sees in a presentation with `claims_to_disclose`.
async fn presented(claims_to_disclose: Value) -> Result<Value> {
    let presentation = SDJWTHolder::new_unverified(issue().await, COMPACT)?
        .create_presentation(claims_to_disclose.as_object().unwrap().clone(), None, None)
        .await?;
    let key = DecodingKey::from_ec_pem(ISSUER_PUBLIC_KEY.as_bytes()).unwrap();
    let verifier = SDJWTSignatureVerifierBuiltin::new(&[DEFAULT_SIGNING_ALG], None)
        .with_issuer_verifying_key(SDJWTKeyWithAlg::new(key, DEFAULT_SIGNING_ALG))?;
    let verified =
        SDJWTVerifier::new(Box::new(verifier), presentation, None, None, COMPACT).await?;
    Ok(verified.verified_claims)
}

/// The claims every presentation shows, with `disclosed` added or put in their place.
fn always_and(disclosed: Value) -> Value {
    let mut claims = json!({
        "iss": "https://issuer.example.com",
        "contact": {"phone": "123"},
        "languages": ["de"],
    });
    for (name, value) in disclosed.as_object().unwrap() {
        claims[name] = value.clone();
    }
    claims
}

#[rstest]
#[case::nothing(json!({}), json!({}))]
#[case::claim(json!({"name": true}), json!({"name": "Erika"}))]
#[case::always_disclosed(json!({"iss": true, "contact": {"phone": true}, "languages": [true]}), json!({}))]
#[case::object_alone(json!({"address": true}), json!({"address": {"country": "DE"}}))]
#[case::object_without_members(json!({"address": {}}), json!({"address": {"country": "DE"}}))]
#[case::member(json!({"address": {"city": true}}), json!({"address": {"country": "DE", "city": "Berlin"}}))]
#[case::member_of_a_member(json!({"address": {"geo": {"lat": true}}}), json!({"address": {"country": "DE", "geo": {"lat": 52.5}}}))]
#[case::member_of_an_always_disclosed_object(json!({"contact": {"email": true}}), json!({"contact": {"phone": "123", "email": "erika@example.com"}}))]
#[case::array_without_elements(json!({"nationalities": []}), json!({"nationalities": []}))]
#[case::element(json!({"nationalities": [false, true]}), json!({"nationalities": ["US"]}))]
#[case::fewer_entries_than_elements(json!({"nationalities": [true]}), json!({"nationalities": ["DE"]}))]
#[pollster::test]
async fn requested_claims_are_disclosed(#[case] claims_to_disclose: Value, #[case] seen: Value) {
    let claims = presented(claims_to_disclose).await.unwrap();
    assert_eq!(claims, always_and(seen));
}

#[rstest]
#[case::claim(json!({"name": false}), json!({}))]
#[case::member(json!({"address": {"city": false}}), json!({"address": {"country": "DE"}}))]
#[case::element(json!({"languages": [true, false]}), json!({}))]
#[case::missing_claim(json!({"nickname": false}), json!({}))]
#[case::missing_element(json!({"nationalities": [true, false, false]}), json!({"nationalities": ["DE"]}))]
#[pollster::test]
async fn false_withholds(#[case] claims_to_disclose: Value, #[case] seen: Value) {
    let claims = presented(claims_to_disclose).await.unwrap();
    assert_eq!(claims, always_and(seen));
}

#[rstest]
#[case(json!({"iss": false}), "iss")]
#[case(json!({"contact": false}), "contact")]
#[case(json!({"contact": {"phone": false}}), "contact.phone")]
#[case(json!({"address": {"country": false}}), "address.country")]
#[case(json!({"languages": [false, true]}), "languages[0]")]
#[pollster::test]
async fn false_is_refused_for_what_is_always_disclosed(
    #[case] claims_to_disclose: Value,
    #[case] path: &str,
) {
    assert_refused(claims_to_disclose, path).await;
}

#[rstest]
#[case::disclosable(json!({"name": null}), json!({}))]
#[case::always_disclosed(json!({"iss": null, "contact": {"phone": null}}), json!({}))]
#[case::missing(json!({"nickname": null}), json!({}))]
#[case::placeholder_for_an_element(json!({"languages": [null, true]}), json!({"languages": ["de", "en"]}))]
#[pollster::test]
async fn null_is_like_leaving_the_claim_out(
    #[case] claims_to_disclose: Value,
    #[case] seen: Value,
) {
    let claims = presented(claims_to_disclose).await.unwrap();
    assert_eq!(claims, always_and(seen));
}

#[rstest]
#[case::claim(json!({"nickname": true}), "nickname")]
#[case::member(json!({"address": {"street": true}}), "address.street")]
#[case::element(json!({"nationalities": [true, true, true]}), "nationalities[2]")]
#[case::element_of_an_always_disclosed_array(json!({"languages": [true, true, true]}), "languages[2]")]
#[case::object(json!({"employer": {}}), "employer")]
#[case::array(json!({"degrees": [true]}), "degrees")]
#[case::member_of_a_missing_object(json!({"employer": {"name": true, "city": "optional"}}), "employer")]
#[case::digests(json!({"contact": {"_sd": [true]}}), "contact._sd")]
#[case::digest_algorithm(json!({"_sd_alg": true}), "_sd_alg")]
#[pollster::test]
async fn a_requested_claim_must_exist(#[case] claims_to_disclose: Value, #[case] path: &str) {
    let error = presented(claims_to_disclose).await.unwrap_err();
    assert!(matches!(error, Error::InvalidState(_)), "{error:?}");
    assert!(
        error.to_string().contains(&format!("{path:?}")),
        "{error} does not name {path}"
    );
}

#[rstest]
#[case::present(json!({"name": "optional"}), json!({"name": "Erika"}))]
#[case::missing(json!({"nickname": "optional"}), json!({}))]
#[case::element(json!({"nationalities": ["optional"]}), json!({"nationalities": ["DE"]}))]
#[case::missing_beside_another(json!({"address": {"city": true, "street": "optional"}}), json!({"address": {"country": "DE", "city": "Berlin"}}))]
#[case::missing_element_beside_another(json!({"nationalities": [true, false, "optional"]}), json!({"nationalities": ["DE"]}))]
#[case::present_with_its_object(json!({"address": {"country": "optional"}}), json!({"address": {"country": "DE"}}))]
// The object is not asked for itself, so it stays undisclosed.
#[case::missing_member(json!({"address": {"street": "optional"}}), json!({}))]
#[case::missing_member_of_a_member(json!({"address": {"geo": {"alt": "optional"}, "city": false}}), json!({}))]
#[case::missing_element(json!({"nationalities": [false, false, "optional"]}), json!({}))]
#[case::member_of_a_missing_object(json!({"employer": {"name": "optional"}}), json!({}))]
#[case::member_of_a_text(json!({"name": {"first": "optional"}}), json!({}))]
#[case::digests(json!({"address": {"_sd": "optional"}}), json!({}))]
#[pollster::test]
async fn optional_claims_are_skipped_if_missing(
    #[case] claims_to_disclose: Value,
    #[case] seen: Value,
) {
    let claims = presented(claims_to_disclose).await.unwrap();
    assert_eq!(claims, always_and(seen));
}

#[rstest]
#[case::object_for_a_text(json!({"name": {"first": true}}), "name")]
#[case::empty_object_for_a_text(json!({"name": {}}), "name")]
#[case::object_for_an_always_disclosed_text(json!({"iss": {"host": true}}), "iss")]
#[case::object_for_an_array(json!({"nationalities": {"0": true}}), "nationalities")]
#[case::array_for_a_text(json!({"name": [true]}), "name")]
#[case::empty_array_for_a_text(json!({"name": []}), "name")]
#[case::array_for_an_object(json!({"address": [true]}), "address")]
#[case::object_for_an_element(json!({"nationalities": [{"code": true}]}), "nationalities[0]")]
#[case::array_for_an_always_disclosed_element(json!({"languages": [[true]]}), "languages[0]")]
#[pollster::test]
async fn an_object_or_array_must_fit_the_claim(
    #[case] claims_to_disclose: Value,
    #[case] path: &str,
) {
    assert_refused(claims_to_disclose, path).await;
}

#[rstest]
#[case::zero(json!(0))]
#[case::number(json!(1))]
#[case::no(json!("no"))]
#[case::empty_text(json!(""))]
#[case::text_true(json!("true"))]
#[case::other_case(json!("Optional"))]
#[pollster::test]
async fn other_values_are_refused(#[case] value: Value) {
    for (claims_to_disclose, path) in [
        (json!({ "name": value }), "name"),
        (json!({ "iss": value }), "iss"),
        (json!({"address": {"city": value}}), "address.city"),
        (json!({ "nationalities": [value] }), "nationalities[0]"),
    ] {
        assert_refused(claims_to_disclose, path).await;
    }
}

async fn assert_refused(claims_to_disclose: Value, path: &str) {
    let error = match presented(claims_to_disclose.clone()).await {
        Ok(seen) => panic!("{claims_to_disclose} is accepted, and shows {seen}"),
        Err(error) => error,
    };
    assert!(matches!(error, Error::InvalidInput(_)), "{error:?}");
    assert!(
        error.to_string().contains(&format!("{path:?}")),
        "{error} does not name {path}"
    );
}
