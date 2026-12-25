// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! Malformed or useless input is refused before it is signed.
#![cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]

use crate::utils::fixtures::{HOLDER_JWK_KEY, HOLDER_KEY, ISSUER_KEY, ISSUER_PUBLIC_KEY};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header};
use rstest::rstest;
use sd_jwt_rs::error::{Error, Result};
use sd_jwt_rs::issuer::ClaimsForSelectiveDisclosureStrategy;
use sd_jwt_rs::{
    async_trait, SDJWTHolder, SDJWTIssuer, SDJWTKeyWithAlg, SDJWTSerializationFormat,
    SDJWTSignatureVerifierBuiltin, SDJWTSigner, SDJWTSignerBuiltin, SDJWTSignerHeader,
    SDJWTVerifier, DEFAULT_SIGNING_ALG,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256, Sha384};

mod utils;

const COMPACT: SDJWTSerializationFormat = SDJWTSerializationFormat::Compact;
const AUD: &str = "https://verifier.example.org";
const NONCE: &str = "1234567890";

struct MustNotSign;

#[async_trait]
impl SDJWTSigner for MustNotSign {
    fn header(&self) -> Result<SDJWTSignerHeader> {
        Ok(SDJWTSignerHeader::new(DEFAULT_SIGNING_ALG))
    }

    async fn sign(&self, _: &[u8]) -> Result<Vec<u8>> {
        panic!("signed what must be refused")
    }
}

fn signer(pem: &str) -> Box<dyn SDJWTSigner> {
    let key = EncodingKey::from_ec_pem(pem.as_bytes()).unwrap();
    Box::new(SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(key, DEFAULT_SIGNING_ALG)).unwrap())
}

fn verifier() -> Box<SDJWTSignatureVerifierBuiltin> {
    let algs = &[DEFAULT_SIGNING_ALG];
    let key = DecodingKey::from_ec_pem(ISSUER_PUBLIC_KEY.as_bytes()).unwrap();
    Box::new(
        SDJWTSignatureVerifierBuiltin::new(algs, Some(algs))
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(key, DEFAULT_SIGNING_ALG))
            .unwrap(),
    )
}

fn as_map(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

async fn issue(signer: Box<dyn SDJWTSigner>, claims: Value) -> Result<String> {
    SDJWTIssuer::new(signer)
        .issue_sd_jwt(
            claims,
            ClaimsForSelectiveDisclosureStrategy::TopLevel,
            None,
            false,
            COMPACT,
        )
        .await
}

fn holder_cnf() -> Value {
    json!({"jwk": serde_json::from_str::<Value>(HOLDER_JWK_KEY).unwrap()})
}

#[rstest]
#[pollster::test]
async fn issuer_refuses_dates_that_are_no_numbers(
    #[values("exp", "nbf", "iat")] claim: &str,
    #[values(json!("2030-01-01"), json!("1883000000"), json!(null), json!(true), json!({}))]
    date: Value,
) {
    let mut claims = json!({"iss": "https://issuer.example.com"});
    claims[claim] = date;
    let error = issue(Box::new(MustNotSign), claims).await.unwrap_err();
    assert!(matches!(error, Error::InvalidInput(_)), "{error:?}");
    assert!(error.to_string().contains(&format!("`{claim}`")), "{error}");
}

#[pollster::test]
async fn issuer_accepts_every_number_as_a_date() {
    let claims = json!({
        "iss": "https://issuer.example.com",
        "exp": 1883000000.5,
        "nbf": 0,
        "iat": -1,
        // Not a claim of the JWT itself.
        "passport": {"exp": "2030-01-01"},
    });
    let sd_jwt = issue(signer(ISSUER_KEY), claims).await.unwrap();
    SDJWTVerifier::new(verifier(), sd_jwt, None, None, COMPACT)
        .await
        .unwrap();
}

/// The attempt to add a signature to an SD-JWT with `claims`.
async fn co_sign(claims: &Value) -> Result<String> {
    let general_json = json!({
        "payload": encode(claims),
        "signatures": [{"protected": encode(&json!({"alg": "ES256"})), "signature": "c2ln"}],
    });
    SDJWTIssuer::new(Box::new(MustNotSign))
        .add_signature(&general_json.to_string())
        .await
}

#[pollster::test]
async fn issuer_refuses_to_co_sign_a_secret_key_in_cnf() {
    for jwk in secret_jwks() {
        assert_refuses_a_key(co_sign(&json!({"cnf": {"jwk": jwk}})).await);
    }
}

#[rstest]
#[pollster::test]
async fn issuer_refuses_to_co_sign_dates_that_are_no_numbers(
    #[values("exp", "nbf", "iat")] claim: &str,
) {
    let mut claims = json!({"iss": "https://issuer.example.com"});
    claims[claim] = json!("2030-01-01");
    let error = co_sign(&claims).await.unwrap_err();
    assert!(matches!(error, Error::InvalidInput(_)), "{error:?}");
    assert!(error.to_string().contains(&format!("`{claim}`")), "{error}");
}

/// A made-up value of a private or secret member, which no error may repeat.
const SECRET: &str = "c2VjcmV0LWtleS1tYXRlcmlhbA";

/// JWKs with private or secret key material, one of a type that this library does not know.
fn secret_jwks() -> Vec<Value> {
    let mut jwks = vec![
        json!({"kty": "oct", "k": SECRET}),
        json!({"kty": "OKP", "crv": "Ed25519", "x": "eA", "d": SECRET}),
        json!({"kty": "EC", "crv": "secp256k1", "x": "eA", "y": "eQ", "d": SECRET}),
        json!({"kty": "RSA", "n": "bg", "e": "AQAB", "p": SECRET, "q": SECRET}),
        json!({"kty": "AKP", "alg": "ML-DSA-44", "pub": "cA", "priv": SECRET}),
    ];
    let mut own = holder_cnf()["jwk"].clone();
    own["d"] = json!(SECRET);
    jwks.push(own);
    jwks
}

fn assert_refuses_a_key<T: std::fmt::Debug>(result: Result<T>) {
    let error = result.unwrap_err();
    let is_expected = matches!(error, Error::InvalidInput(_));
    #[cfg(feature = "delegate")]
    let is_expected = is_expected || matches!(error, Error::InvalidDelegatePayload(_));
    assert!(is_expected, "{error:?}");
    assert!(!error.to_string().contains(SECRET), "{error}");
}

#[pollster::test]
async fn issuer_refuses_a_secret_key_in_cnf() {
    for jwk in secret_jwks() {
        let claims = json!({"iss": "https://issuer.example.com", "cnf": {"jwk": jwk}});
        assert_refuses_a_key(issue(Box::new(MustNotSign), claims).await);
    }
}

#[rstest]
#[case::text(json!("key-1"))]
#[case::nothing(json!({}))]
#[case::no_jwk(json!({"jwk": "key-1"}))]
#[case::jwk_without_a_type(json!({"jwk": {"x": "eA"}}))]
#[case::key_outside_jwk(json!({"kty": "OKP", "crv": "Ed25519", "x": "eA"}))]
#[pollster::test]
async fn issuer_refuses_a_cnf_that_binds_no_key(#[case] cnf: Value) {
    let claims = json!({"iss": "https://issuer.example.com", "cnf": cnf});
    let error = issue(Box::new(MustNotSign), claims).await.unwrap_err();
    assert!(matches!(error, Error::InvalidInput(_)), "{error:?}");
    assert!(error.to_string().contains("`cnf"), "{error}");
}

#[rstest]
#[case::jwk(holder_cnf())]
#[case::key_id(json!({"kid": "holder-key-1"}))]
#[case::unknown_key_type(json!({"jwk": {"kty": "AKP", "alg": "ML-DSA-44", "pub": "cA"}}))]
// RFC 7517 §4: members that a key type does not define are ignored.
#[case::members_of_other_key_types(json!({"jwk": {"kty": "EC", "crv": "P-256", "x": "eA", "y": "eQ", "p": "policy", "k": 1}}))]
#[case::empty_private_member(json!({"jwk": {"kty": "OKP", "crv": "Ed25519", "x": "eA", "d": null}}))]
#[pollster::test]
async fn issuer_signs_a_cnf_with_a_public_key(#[case] cnf: Value) {
    let claims = json!({"iss": "https://issuer.example.com", "cnf": cnf});
    let sd_jwt = issue(signer(ISSUER_KEY), claims).await.unwrap();
    assert_eq!(payload(&sd_jwt)["cnf"], cnf);
}

#[rstest]
#[pollster::test]
async fn issuer_refuses_every_private_member_of_an_rsa_key(
    #[values("d", "p", "q", "dp", "dq", "qi", "oth")] member: &str,
) {
    let mut jwk = json!({"kty": "RSA", "n": "bg", "e": "AQAB"});
    jwk[member] = json!(SECRET);
    assert_refuses_a_key(issue(Box::new(MustNotSign), json!({"cnf": {"jwk": jwk}})).await);
}

#[pollster::test]
async fn holder_refuses_a_secret_key_in_the_kb_jwt() {
    for jwk in secret_jwks() {
        let sd_jwt = signed(json!({"cnf": holder_cnf()}), &[]);
        let result = SDJWTHolder::new(verifier(), Some(Box::new(MustNotSign)), sd_jwt, COMPACT)
            .await
            .unwrap()
            .create_presentation_with_kb_claims(
                Map::new(),
                NONCE.to_owned(),
                AUD.to_owned(),
                as_map(json!({"cnf": {"jwk": jwk}})),
            )
            .await;
        assert_refuses_a_key(result);
    }
}

fn payload(jwt: &str) -> Value {
    let payload = URL_SAFE_NO_PAD.decode(jwt.split('.').nth(1).unwrap());
    serde_json::from_slice(&payload.unwrap()).unwrap()
}

#[pollster::test]
async fn issuer_never_publishes_the_secret_part_of_the_holder_key() {
    for jwk in secret_jwks() {
        let holder_key: Jwk = serde_json::from_value(jwk).unwrap();
        // `Jwk` already leaves out the private members of the types it knows, except of `oct`.
        let keeps_secret = json!(holder_key).to_string().contains(SECRET);
        let result = SDJWTIssuer::new(signer(ISSUER_KEY))
            .issue_sd_jwt(
                json!({"iss": "https://issuer.example.com"}),
                ClaimsForSelectiveDisclosureStrategy::TopLevel,
                Some(holder_key),
                false,
                COMPACT,
            )
            .await;
        if keeps_secret {
            assert_refuses_a_key(result);
        } else {
            assert!(!payload(&result.unwrap()).to_string().contains(SECRET));
        }
    }
}

/// Has a secret key in its header.
struct SecretInHeader(Jwk);

#[async_trait]
impl SDJWTSigner for SecretInHeader {
    fn header(&self) -> Result<SDJWTSignerHeader> {
        Ok(SDJWTSignerHeader::new(DEFAULT_SIGNING_ALG).with_jwk(self.0.clone()))
    }

    async fn sign(&self, _: &[u8]) -> Result<Vec<u8>> {
        panic!("signed what must be refused")
    }
}

#[pollster::test]
async fn no_signer_publishes_a_secret_key_in_its_header() {
    for jwk in [
        json!({"kty": "oct", "k": SECRET}),
        json!({"kty": "EC", "crv": "secp256k1", "x": "eA", "y": "eQ", "d": SECRET}),
    ] {
        let jwk: Jwk = serde_json::from_value(jwk).unwrap();
        let claims = json!({"iss": "https://issuer.example.com"});
        assert_refuses_a_key(issue(Box::new(SecretInHeader(jwk.clone())), claims).await);

        let sd_jwt = signed(json!({"cnf": holder_cnf()}), &[]);
        assert_refuses_a_key(present(sd_jwt, Box::new(SecretInHeader(jwk)), json!({})).await);
    }
}

#[cfg(feature = "delegate")]
#[pollster::test]
async fn holder_refuses_to_delegate_to_a_secret_key() {
    for jwk in secret_jwks() {
        let sd_jwt = signed(json!({"cnf": holder_cnf()}), &[]);
        let result = SDJWTHolder::new(verifier(), Some(Box::new(MustNotSign)), sd_jwt, COMPACT)
            .await
            .unwrap()
            .delegate(
                vec![json!({"cnf": {"jwk": jwk}})],
                AUD.to_owned(),
                NONCE.to_owned(),
                sd_jwt_rs::ClaimsToForward::None,
                None,
                sd_jwt_rs::ChainBindingMode::SdHash,
            )
            .await;
        assert_refuses_a_key(result);
    }
}

/// An SD-JWT with `payload` signed by the Issuer, and the Disclosures of `contents`.
fn signed(payload: Value, contents: &[Value]) -> String {
    let key = EncodingKey::from_ec_pem(ISSUER_KEY.as_bytes()).unwrap();
    let mut sd_jwt = jsonwebtoken::encode(&Header::new(Algorithm::ES256), &payload, &key).unwrap();
    for content in contents {
        sd_jwt.push('~');
        sd_jwt.push_str(&encode(content));
    }
    sd_jwt + "~"
}

fn encode(content: &Value) -> String {
    URL_SAFE_NO_PAD.encode(content.to_string())
}

fn digest(content: &Value) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(encode(content)))
}

/// An SD-JWT whose `cnf` is selectively disclosable, and the `jwk` in it too.
fn with_disclosable_cnf() -> String {
    let jwk = json!(["salt", "jwk", holder_cnf()["jwk"]]);
    let cnf = json!(["salt", "cnf", {"_sd": [digest(&jwk)]}]);
    let name = json!(["salt", "name", "Erika"]);
    let payload = json!({"_sd": [digest(&cnf), digest(&name)]});
    signed(payload, &[cnf, jwk, name])
}

fn with_disclosable_cnf_under_sha_384() -> String {
    let cnf = json!(["salt", "cnf", holder_cnf()]);
    let digest = URL_SAFE_NO_PAD.encode(Sha384::digest(encode(&cnf)));
    signed(json!({"_sd_alg": "sha-384", "_sd": [digest]}), &[cnf])
}

/// An SD-JWT that shows `cnf`, but not the `x` of the key in it.
fn with_disclosable_x() -> String {
    let mut jwk = holder_cnf()["jwk"].clone();
    let x = json!(["salt", "x", jwk["x"]]);
    jwk.as_object_mut().unwrap().remove("x");
    jwk["_sd"] = json!([digest(&x)]);
    signed(json!({"cnf": {"jwk": jwk}}), &[x])
}

async fn present(
    sd_jwt: String,
    signer: Box<dyn SDJWTSigner>,
    claims_to_disclose: Value,
) -> Result<String> {
    SDJWTHolder::new(verifier(), Some(signer), sd_jwt, COMPACT)
        .await?
        .create_presentation(
            as_map(claims_to_disclose),
            Some(NONCE.to_owned()),
            Some(AUD.to_owned()),
        )
        .await
}

#[rstest]
#[case::no_cnf(signed(json!({"name": "Erika"}), &[]), json!({}))]
#[case::cnf_is_no_object(signed(json!({"cnf": "key-1"}), &[]), json!({}))]
#[case::empty_cnf(signed(json!({"cnf": {}}), &[]), json!({}))]
#[case::jwk_is_no_key(signed(json!({"cnf": {"jwk": {"kid": "key-1"}}}), &[]), json!({}))]
#[case::cnf_left_out(with_disclosable_cnf(), json!({"name": true}))]
#[case::cnf_withheld(with_disclosable_cnf(), json!({"cnf": false}))]
#[case::jwk_left_out(with_disclosable_cnf(), json!({"cnf": true}))]
#[case::part_of_the_jwk_left_out(with_disclosable_x(), json!({}))]
#[pollster::test]
async fn holder_refuses_key_binding_without_the_key(
    #[case] sd_jwt: String,
    #[case] claims_to_disclose: Value,
) {
    let error = present(sd_jwt, Box::new(MustNotSign), claims_to_disclose)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::InvalidInput(_)), "{error:?}");
    assert!(error.to_string().contains("`cnf`"), "{error}");
}

#[rstest]
#[case::always_disclosed(signed(json!({"cnf": holder_cnf()}), &[]), json!({}))]
#[case::disclosed(with_disclosable_cnf(), json!({"cnf": {"jwk": true}}))]
#[case::part_disclosed(with_disclosable_x(), json!({"cnf": {"jwk": {"x": true}}}))]
#[case::disclosed_under_sha_384(with_disclosable_cnf_under_sha_384(), json!({"cnf": true}))]
#[pollster::test]
async fn holder_signs_key_binding_with_the_key(
    #[case] sd_jwt: String,
    #[case] claims_to_disclose: Value,
) {
    let presentation = present(sd_jwt, signer(HOLDER_KEY), claims_to_disclose)
        .await
        .unwrap();
    let (aud, nonce) = (Some(AUD.to_owned()), Some(NONCE.to_owned()));
    SDJWTVerifier::new(verifier(), presentation, aud, nonce, COMPACT)
        .await
        .unwrap();
}

#[pollster::test]
async fn holder_signs_for_a_key_that_is_named_in_another_way() {
    // RFC 7800 §3.4: this library's Verifier needs a `jwk`, others may know the `kid`.
    let sd_jwt = signed(json!({"cnf": {"kid": "holder-key-1"}}), &[]);
    present(sd_jwt, signer(HOLDER_KEY), json!({}))
        .await
        .unwrap();
}

#[pollster::test]
async fn presentation_without_key_binding_needs_no_key() {
    let mut holder = SDJWTHolder::new_unverified(with_disclosable_cnf(), COMPACT).unwrap();
    holder
        .create_presentation(as_map(json!({"name": true})), None, None)
        .await
        .unwrap();
}

#[rstest]
#[pollster::test]
async fn holder_refuses_kb_jwt_dates_that_are_no_numbers(#[values("exp", "nbf")] claim: &str) {
    let sd_jwt = signed(json!({"cnf": holder_cnf()}), &[]);
    let error = SDJWTHolder::new(verifier(), Some(Box::new(MustNotSign)), sd_jwt, COMPACT)
        .await
        .unwrap()
        .create_presentation_with_kb_claims(
            Map::new(),
            NONCE.to_owned(),
            AUD.to_owned(),
            Map::from_iter([(claim.to_owned(), json!("2030-01-01"))]),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, Error::InvalidInput(_)), "{error:?}");
    assert!(error.to_string().contains(&format!("`{claim}`")), "{error}");
}

#[cfg(feature = "delegate")]
#[rstest]
#[pollster::test]
async fn holder_refuses_delegate_payload_dates_that_are_no_numbers(
    #[values("exp", "nbf", "iat")] claim: &str,
) {
    let mut payload = json!({"scope": "read"});
    payload[claim] = json!("2030-01-01");
    let sd_jwt = signed(json!({"cnf": holder_cnf()}), &[]);
    let error = SDJWTHolder::new(verifier(), Some(Box::new(MustNotSign)), sd_jwt, COMPACT)
        .await
        .unwrap()
        .delegate(
            vec![payload],
            AUD.to_owned(),
            NONCE.to_owned(),
            sd_jwt_rs::ClaimsToForward::None,
            None,
            sd_jwt_rs::ChainBindingMode::SdHash,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::InvalidDelegatePayload(_)),
        "{error:?}"
    );
    assert!(error.to_string().contains(&format!("`{claim}`")), "{error}");
}

#[cfg(feature = "delegate")]
#[pollster::test]
async fn holder_refuses_disclosable_delegate_payload_dates_that_are_no_numbers() {
    let iat = json!(["salt", "iat", "2030-01-01"]);
    let alternative = sd_jwt_rs::DelegateDisclosure::from_encoded(
        encode(&json!(["salt", {"_sd": [digest(&iat)]}])),
        vec![encode(&iat)],
    )
    .unwrap();
    let sd_jwt = signed(json!({"cnf": holder_cnf()}), &[]);
    let error = SDJWTHolder::new(verifier(), Some(Box::new(MustNotSign)), sd_jwt, COMPACT)
        .await
        .unwrap()
        .delegate_with_disclosures(
            vec![alternative],
            AUD.to_owned(),
            NONCE.to_owned(),
            Default::default(),
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("`iat`"), "{error}");
}

#[cfg(feature = "delegate")]
#[rstest]
#[case::cnf(with_disclosable_cnf())]
#[case::part_of_the_jwk(with_disclosable_x())]
#[pollster::test]
async fn holder_refuses_to_delegate_without_forwarding_its_key(#[case] sd_jwt: String) {
    let error = SDJWTHolder::new(verifier(), Some(Box::new(MustNotSign)), sd_jwt, COMPACT)
        .await
        .unwrap()
        .delegate(
            vec![json!({"scope": "read"})],
            AUD.to_owned(),
            NONCE.to_owned(),
            sd_jwt_rs::ClaimsToForward::None,
            None,
            sd_jwt_rs::ChainBindingMode::SdHash,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, Error::InvalidInput(_)), "{error:?}");
    assert!(
        error.to_string().contains("`claims_to_disclose`"),
        "{error}"
    );
}

#[cfg(feature = "delegate")]
#[rstest]
#[case::payload(r#"["salt", {"limit": 1, "limit": 1000}]"#, None)]
#[case::member_of_the_payload(r#"["salt", {"scope": {"limit": 1, "limit": 1000}}]"#, None)]
#[case::element_of_the_payload(r#"["salt", {"scopes": [{"limit": 1, "limit": 1000}]}]"#, None)]
#[case::escaped_name(r#"["salt", {"limit": 1, "l\u0069mit": 1000}]"#, None)]
#[case::nested(
    r#"["salt", {}]"#,
    Some(r#"["salt", "scope", {"limit": 1, "limit": 1000}]"#)
)]
// With the feature `raw_value`, serde_json shows the text in it as if it was the object.
#[case::raw_value(
    r#"["salt", {"$serde_json::private::RawValue": "{\"limit\":1000}"}]"#,
    None
)]
fn a_prepared_payload_must_not_be_ambiguous(#[case] outer: &str, #[case] nested: Option<&str>) {
    let error = sd_jwt_rs::DelegateDisclosure::from_encoded(
        URL_SAFE_NO_PAD.encode(outer),
        nested
            .iter()
            .map(|raw| URL_SAFE_NO_PAD.encode(raw))
            .collect(),
    )
    .err()
    .expect("it is ambiguous what would be signed");
    assert!(matches!(error, Error::InvalidDisclosure(_)), "{error:?}");
    assert!(error.to_string().contains("ambiguous"), "{error}");
}

#[cfg(feature = "delegate")]
#[test]
fn a_prepared_payload_may_use_a_name_in_several_objects() {
    let outer = r#"["salt", {"limit": 1, "a": {"limit": 2}, "b": [{"limit": 3}, {"limit": 4}, null, true, 1.5, -1]}]"#;
    let prepared =
        sd_jwt_rs::DelegateDisclosure::from_encoded(URL_SAFE_NO_PAD.encode(outer), vec![]).unwrap();
    assert_eq!(prepared.payload().unwrap()["b"][1]["limit"], 4);
}

/// A chain whose link was signed by another implementation, with `payload` and `nested` Disclosures.
#[cfg(feature = "delegate")]
fn chain(payload: Value, nested: &[Value]) -> String {
    let sd_jwt = signed(json!({"cnf": holder_cnf()}), &[]);
    let alternative = json!(["salt", payload]);
    let mut header = Header::new(Algorithm::ES256);
    header.typ = Some("kb-sd-jwt+kb".to_owned());
    let claims = json!({
        "iat": 1683000000, "aud": AUD, "nonce": NONCE,
        "sd_hash": URL_SAFE_NO_PAD.encode(Sha256::digest(&sd_jwt)),
        "delegate_payload": [{"...": digest(&alternative)}],
    });
    let key = EncodingKey::from_ec_pem(HOLDER_KEY.as_bytes()).unwrap();
    let link = jsonwebtoken::encode(&header, &claims, &key).unwrap();
    let mut chain = format!("{sd_jwt}~{link}~{}~", encode(&alternative));
    for content in nested {
        chain.push_str(&encode(content));
        chain.push('~');
    }
    chain
}

/// Presents `chain` with a final KB-JWT, without the `withheld` Disclosures.
#[cfg(feature = "delegate")]
async fn present_chain(
    chain: String,
    signer: Box<dyn SDJWTSigner>,
    withheld: &[&Value],
) -> Result<String> {
    let mut holder = SDJWTHolder::new(verifier(), Some(signer), chain, COMPACT).await?;
    holder.withhold_disclosures(withheld.iter().map(|content| encode(content)).collect());
    holder
        .create_presentation(Map::new(), Some(NONCE.to_owned()), Some(AUD.to_owned()))
        .await
}

#[cfg(feature = "delegate")]
#[pollster::test]
async fn delegate_holder_refuses_key_binding_without_the_key() {
    let cnf = json!(["salt", "cnf", holder_cnf()]);
    let disclosable = json!({"_sd": [digest(&cnf)]});
    for (chain, withheld) in [
        (chain(json!({"scope": "read"}), &[]), vec![]),
        (chain(json!({"cnf": {"kid": "key-1"}}), &[]), vec![]),
        (
            chain(disclosable.clone(), std::slice::from_ref(&cnf)),
            vec![&cnf],
        ),
    ] {
        let error = present_chain(chain, Box::new(MustNotSign), &withheld)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::InvalidInput(_)), "{error:?}");
        assert!(error.to_string().contains("`cnf.jwk`"), "{error}");
    }

    let presentation = present_chain(chain(disclosable, &[cnf]), signer(HOLDER_KEY), &[])
        .await
        .unwrap();
    SDJWTVerifier::new_with_options(
        verifier(),
        presentation,
        Some(AUD.to_owned()),
        Some(NONCE.to_owned()),
        COMPACT,
        sd_jwt_rs::SDJWTVerifierOptions::default().with_delegation(true),
    )
    .await
    .unwrap();
}

#[cfg(feature = "delegate-transaction-data")]
mod transactions {
    use super::{digest, encode, holder_cnf};
    use rstest::rstest;
    use sd_jwt_rs::error::{Error, Result};
    use sd_jwt_rs::{
        DelegateDisclosure, DelegateFormat, DelegateTransactionData, EncodedDelegateTransaction,
    };
    use serde_json::{json, Value};
    use sha2::{Digest, Sha512};

    /// A delegation transaction as another party may send it.
    fn received(changes: Value, payload: Value, nested: &[Value]) -> Value {
        let mut transaction = json!({
            "type": "delegate",
            "credential_ids": ["car"],
            "format": "dSD-JWT",
            "delegate_payload_disclosure": encode(&json!(["salt", payload])),
        });
        if !nested.is_empty() {
            transaction["delegate_disclosures"] = nested.iter().map(encode).collect();
        }
        for (name, value) in changes.as_object().unwrap() {
            transaction[name] = value.clone();
        }
        transaction
    }

    fn parse(transaction: &Value) -> Result<EncodedDelegateTransaction> {
        EncodedDelegateTransaction::parse(encode(transaction))
    }

    fn scope() -> Value {
        json!(["salt", "scope", "read"])
    }

    fn with_scope() -> Value {
        json!({"_sd": [digest(&scope())]})
    }

    fn exp() -> Value {
        json!(["salt", "exp", 4102444800u64])
    }

    #[rstest]
    #[case::digest_without_its_disclosure(json!({}), with_scope(), &[])]
    #[case::disclosure_without_its_digest(json!({}), json!({}), &[scope()])]
    #[case::other_digest_algorithm(json!({"transaction_data_hashes_alg": ["sha-512"]}), with_scope(), &[scope()])]
    #[case::only_unknown_algorithms(json!({"transaction_data_hashes_alg": ["sha3-256"]}), json!({}), &[])]
    #[case::disclosable_exp(json!({}), json!({"_sd": [digest(&exp())]}), &[exp()])]
    #[case::exp_as_text(json!({}), json!({"exp": "2030-01-01"}), &[])]
    #[case::key_binding_without_a_key(json!({"format": "dSD-JWT+KB"}), json!({"scope": "read"}), &[])]
    #[case::malformed_key(json!({}), json!({"cnf": {"jwk": {"kty": "EC"}}}), &[])]
    fn a_request_that_cannot_be_signed_is_refused_when_received(
        #[case] changes: Value,
        #[case] payload: Value,
        #[case] nested: &[Value],
    ) {
        let transaction = received(changes, payload, nested);
        let error = parse(&transaction)
            .err()
            .unwrap_or_else(|| panic!("accepted {transaction}"));
        assert!(
            matches!(
                error,
                Error::InvalidInput(_)
                    | Error::InvalidDelegatePayload(_)
                    | Error::InvalidDisclosure(_)
            ),
            "{error:?}"
        );
    }

    #[rstest]
    #[case::plain(json!({}), json!({"scope": "read"}), &[])]
    #[case::nested(json!({}), with_scope(), &[scope()])]
    #[case::one_known_algorithm(json!({"transaction_data_hashes_alg": ["sha3-256", "sha-256"]}), with_scope(), &[scope()])]
    #[case::key_binding(json!({"format": "dSD-JWT+KB"}), json!({"cnf": holder_cnf()}), &[])]
    fn a_request_that_can_be_signed_is_accepted(
        #[case] changes: Value,
        #[case] payload: Value,
        #[case] nested: &[Value],
    ) {
        parse(&received(changes, payload, nested)).unwrap();
    }

    fn requested(payload: Value, nested: &[Value]) -> DelegateTransactionData {
        let disclosure = DelegateDisclosure::from_encoded(
            encode(&json!(["salt", payload])),
            nested.iter().map(encode).collect(),
        )
        .unwrap();
        DelegateTransactionData::new(vec!["car".to_owned()], DelegateFormat::DsdJwt, disclosure)
            .unwrap()
    }

    #[test]
    fn a_request_that_cannot_be_signed_is_not_encoded() {
        let error = requested(with_scope(), &[]).encode().err().unwrap();
        assert!(
            matches!(error, Error::InvalidDelegatePayload(_)),
            "{error:?}"
        );
    }

    #[test]
    fn digests_may_need_the_algorithms_that_are_set_later() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let sha512 = URL_SAFE_NO_PAD.encode(Sha512::digest(encode(&scope())));
        let encoded = requested(json!({"_sd": [sha512]}), &[scope()])
            .with_hash_algorithms(vec!["sha-512".to_owned()])
            .unwrap()
            .encode()
            .unwrap();
        EncodedDelegateTransaction::parse(encoded.as_str()).unwrap();
    }
}
