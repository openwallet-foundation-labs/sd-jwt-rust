// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! The Holder side of Delegate SD-JWT: delegating, selecting an alternative, presenting a chain.

#![cfg(all(
    feature = "delegate",
    not(all(target_arch = "wasm32", target_os = "unknown"))
))]

use crate::utils::fixtures::{
    HOLDER_JWK_KEY, HOLDER_KEY, ISSUER_KEY, ISSUER_KEY_2, ISSUER_PUBLIC_KEY, ISSUER_PUBLIC_KEY_2,
};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use jsonwebtoken::{DecodingKey, EncodingKey};
use rstest::rstest;
use sd_jwt_rs::error::{Error, Result};
use sd_jwt_rs::issuer::ClaimsForSelectiveDisclosureStrategy;
use sd_jwt_rs::{
    async_trait, ChainBindingMode, ClaimsToForward, DelegateDisclosure, DelegationOptions,
    SDJWTDigestAlgorithm, SDJWTHolder, SDJWTIssuer, SDJWTKeyWithAlg, SDJWTSerializationFormat,
    SDJWTSignatureVerifierBuiltin, SDJWTSigner, SDJWTSignerBuiltin, SDJWTSignerHeader,
    SDJWTVerifier, SDJWTVerifierOptions, DEFAULT_SIGNING_ALG, MAX_DELEGATION_DEPTH,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256, Sha384};
use std::collections::HashSet;

mod utils;

const ALGS: &[&str] = &[DEFAULT_SIGNING_ALG];
const COMPACT: SDJWTSerializationFormat = SDJWTSerializationFormat::Compact;
const LINK_AUD: &str = "https://delegate.example.org";
const LINK_NONCE: &str = "link-nonce-1";
const AUD: &str = "https://verifier.example.org";
const NONCE: &str = "1234567890";

fn signer(pem: &str) -> Box<dyn SDJWTSigner> {
    Box::new(
        SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(
            EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
            DEFAULT_SIGNING_ALG,
        ))
        .unwrap(),
    )
}

fn issuer_verifier() -> SDJWTSignatureVerifierBuiltin {
    SDJWTSignatureVerifierBuiltin::new(ALGS, Some(ALGS))
        .with_issuer_verifying_key(SDJWTKeyWithAlg::new(
            DecodingKey::from_ec_pem(ISSUER_PUBLIC_KEY.as_bytes()).unwrap(),
            DEFAULT_SIGNING_ALG,
        ))
        .unwrap()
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
    json!({"name": name, "cnf": {"jwk": jwk_of(ISSUER_PUBLIC_KEY_2)}})
}

fn terminal_payload(name: &str) -> Value {
    json!({"name": name, "scope": "read"})
}

async fn issue(digest_algorithm: SDJWTDigestAlgorithm) -> String {
    SDJWTIssuer::new(signer(ISSUER_KEY))
        .with_digest_algorithm(digest_algorithm)
        .issue_sd_jwt(
            json!({
                "iss": "https://issuer.example.com",
                "given_name": "John",
                "family_name": "Doe",
                "email": "john@example.com"
            }),
            ClaimsForSelectiveDisclosureStrategy::TopLevel,
            Some(serde_json::from_value(holder_jwk()).unwrap()),
            false,
            COMPACT,
        )
        .await
        .unwrap()
}

/// A Holder of `sd_jwt` whose Key Binding signer is `kb_pem`.
async fn holder(sd_jwt: String, kb_pem: Option<&str>) -> SDJWTHolder {
    SDJWTHolder::new(
        Box::new(issuer_verifier()),
        kb_pem.map(signer),
        sd_jwt,
        COMPACT,
    )
    .await
    .unwrap()
}

async fn delegate(
    holder: &mut SDJWTHolder,
    payloads: Vec<Value>,
    claims_to_disclose: ClaimsToForward,
    drop_disclosures: Option<HashSet<String>>,
    binding_mode: ChainBindingMode,
) -> Result<String> {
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
}

/// The Issuer's SD-JWT delegated once by its Holder to the key of `ISSUER_KEY_2`.
async fn first_hop(payloads: Vec<Value>, binding_mode: ChainBindingMode) -> String {
    let mut holder = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    delegate(
        &mut holder,
        payloads,
        ClaimsToForward::All,
        None,
        binding_mode,
    )
    .await
    .unwrap()
}

/// A compact chain split at its empty components: the Issuer segment, then each link's segment.
fn segments(chain: &str) -> Vec<Vec<String>> {
    let body = chain.strip_suffix('~').unwrap_or(chain);
    body.split("~~")
        .map(|segment| segment.split('~').map(str::to_owned).collect())
        .collect()
}

fn decode_part(jwt: &str, index: usize) -> Map<String, Value> {
    let part = jwt.split('.').nth(index).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

fn header(jwt: &str) -> Map<String, Value> {
    decode_part(jwt, 0)
}

fn payload(jwt: &str) -> Map<String, Value> {
    decode_part(jwt, 1)
}

fn decode_disclosure(disclosure: &str) -> Value {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(disclosure).unwrap()).unwrap()
}

fn sha256(input: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(input.as_bytes()))
}

fn sha384(input: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha384::digest(input.as_bytes()))
}

/// The `sd_hash` input: the JWT and each Disclosure, each followed by `~`.
fn sd_hash_input(jwt: &str, disclosures: &[String]) -> String {
    let mut input = format!("{jwt}~");
    for disclosure in disclosures {
        input.push_str(disclosure);
        input.push('~');
    }
    input
}

/// The digests of the `{"...": digest}` stubs of a link's `delegate_payload`.
fn stub_digests(link_payload: &Map<String, Value>) -> Vec<String> {
    link_payload["delegate_payload"]
        .as_array()
        .unwrap()
        .iter()
        .map(|element| {
            let stub = element.as_object().unwrap();
            assert_eq!(stub.len(), 1, "an alternative is inline: {element}");
            stub["..."].as_str().unwrap().to_owned()
        })
        .collect()
}

fn as_map(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

#[rstest]
#[case::with_cnf(bound_payload("a"), "kb-sd-jwt+kb")]
#[case::without_cnf(terminal_payload("a"), "kb+sd-jwt")]
#[pollster::test]
async fn first_delegation_appends_one_link(#[case] alternative: Value, #[case] typ: &str) {
    let issued = issue(SDJWTDigestAlgorithm::Sha256).await;
    let issuer_parts: Vec<&str> = issued.trim_end_matches('~').split('~').collect();
    let mut holder = holder(issued.clone(), Some(HOLDER_KEY)).await;
    let chain = delegate(
        &mut holder,
        vec![alternative.clone()],
        ClaimsToForward::All,
        None,
        ChainBindingMode::SdHash,
    )
    .await
    .unwrap();

    assert!(chain.ends_with('~') && !chain.ends_with("~~"));
    let segments = segments(&chain);
    assert_eq!(segments.len(), 2, "one link after the Issuer segment");
    let (issuer_jwt, forwarded) = (&segments[0][0], &segments[0][1..]);
    assert_eq!(issuer_jwt, issuer_parts[0]);
    assert_eq!(
        forwarded,
        &issuer_parts[1..],
        "every Disclosure is forwarded"
    );

    let link = &segments[1][0];
    assert_eq!(header(link)["typ"], typ);
    assert_eq!(header(link)["alg"], DEFAULT_SIGNING_ALG);
    let claims = payload(link);
    assert_eq!(claims["_sd_alg"], "sha-256");
    assert!(claims["iat"].is_u64());
    assert_eq!(claims["aud"], LINK_AUD);
    assert_eq!(claims["nonce"], LINK_NONCE);
    assert!(!claims.contains_key("issuer_jwt_hash"));
    assert_eq!(
        claims["sd_hash"].as_str().unwrap(),
        sha256(&sd_hash_input(issuer_jwt, forwarded))
    );

    let stubs = stub_digests(&claims);
    assert_eq!(stubs.len(), 1);
    let link_disclosures = &segments[1][1..];
    assert_eq!(link_disclosures.len(), 1);
    assert_eq!(stubs[0], sha256(&link_disclosures[0]));
    let disclosure = decode_disclosure(&link_disclosures[0]);
    assert_eq!(disclosure.as_array().unwrap().len(), 2);
    assert_eq!(disclosure[1], alternative);

    assert!(!holder.is_delegated());
    let delegated = self::holder(chain, Some(ISSUER_KEY_2)).await;
    assert!(delegated.is_delegated());
    assert_eq!(delegated.delegation_depth(), 1);
}

#[pollster::test]
async fn issuer_jwt_hash_mode_binds_the_jwt_only() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::IssuerJwtHash).await;
    let segments = segments(&chain);
    let claims = payload(&segments[1][0]);
    assert!(!claims.contains_key("sd_hash"));
    assert_eq!(
        claims["issuer_jwt_hash"].as_str().unwrap(),
        sha256(&segments[0][0])
    );
}

#[rstest]
#[case(1)]
#[case(2)]
#[case(3)]
#[pollster::test]
async fn every_alternative_is_a_disclosure(#[case] count: usize) {
    let alternatives: Vec<Value> = (0..count)
        .map(|i| bound_payload(&format!("alt-{i}")))
        .collect();
    let chain = first_hop(alternatives.clone(), ChainBindingMode::SdHash).await;
    let segments = segments(&chain);
    let claims = payload(&segments[1][0]);
    let stubs = stub_digests(&claims);
    let link_disclosures = &segments[1][1..];
    assert_eq!(stubs.len(), count);
    assert_eq!(link_disclosures.len(), count);
    for (i, disclosure) in link_disclosures.iter().enumerate() {
        assert_eq!(stubs[i], sha256(disclosure));
        assert_eq!(decode_disclosure(disclosure)[1], alternatives[i]);
    }
}

#[rstest]
#[case::sd_hash(ChainBindingMode::SdHash)]
#[case::issuer_jwt_hash(ChainBindingMode::IssuerJwtHash)]
#[pollster::test]
async fn binding_uses_the_issuers_digest_algorithm(#[case] binding_mode: ChainBindingMode) {
    let mut holder = holder(issue(SDJWTDigestAlgorithm::Sha384).await, Some(HOLDER_KEY)).await;
    let chain = delegate(
        &mut holder,
        vec![bound_payload("a"), bound_payload("b")],
        ClaimsToForward::All,
        None,
        binding_mode,
    )
    .await
    .unwrap();
    let segments = segments(&chain);
    let claims = payload(&segments[1][0]);
    assert_eq!(claims["_sd_alg"], "sha-384");
    match binding_mode {
        ChainBindingMode::SdHash => assert_eq!(
            claims["sd_hash"].as_str().unwrap(),
            sha384(&sd_hash_input(&segments[0][0], &segments[0][1..]))
        ),
        ChainBindingMode::IssuerJwtHash => assert_eq!(
            claims["issuer_jwt_hash"].as_str().unwrap(),
            sha384(&segments[0][0])
        ),
    }
    let stubs = stub_digests(&claims);
    for (i, disclosure) in segments[1][1..].iter().enumerate() {
        assert_eq!(stubs[i], sha384(disclosure));
    }

    // The next link takes the previous link's algorithm, and so does the final KB-JWT.
    let mut delegate_holder = self::holder(chain, Some(ISSUER_KEY_2)).await;
    let dropped = HashSet::from([segments[1][2].clone()]);
    let chain = delegate(
        &mut delegate_holder,
        vec![terminal_payload("c")],
        ClaimsToForward::None,
        Some(dropped),
        ChainBindingMode::SdHash,
    )
    .await
    .unwrap();
    let second = segments_of(&chain, 2);
    let claims = payload(&second[0]);
    assert_eq!(claims["_sd_alg"], "sha-384");
    let first = segments_of(&chain, 1);
    assert_eq!(
        claims["sd_hash"].as_str().unwrap(),
        sha384(&sd_hash_input(&first[0], &first[1..]))
    );
}

fn segments_of(chain: &str, index: usize) -> Vec<String> {
    segments(chain).swap_remove(index)
}

#[pollster::test]
async fn claims_to_disclose_limits_forwarded_disclosures() {
    let mut holder = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    let chain = delegate(
        &mut holder,
        vec![bound_payload("a")],
        ClaimsToForward::Selected(as_map(json!({"given_name": true}))),
        None,
        ChainBindingMode::SdHash,
    )
    .await
    .unwrap();
    let segments = segments(&chain);
    let forwarded = &segments[0][1..];
    assert_eq!(forwarded.len(), 1);
    assert_eq!(decode_disclosure(&forwarded[0])[1], "given_name");
    assert_eq!(
        payload(&segments[1][0])["sd_hash"].as_str().unwrap(),
        sha256(&sd_hash_input(&segments[0][0], forwarded))
    );
}

#[pollster::test]
async fn nothing_is_forwarded_unless_asked_for() {
    let mut holder = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    let alternative = DelegateDisclosure::new(bound_payload("a")).unwrap();
    let with_options = holder
        .delegate_with_disclosures(
            vec![alternative],
            LINK_AUD.to_owned(),
            LINK_NONCE.to_owned(),
            DelegationOptions::default(),
        )
        .await
        .unwrap();
    let plain = delegate(
        &mut holder,
        vec![bound_payload("a")],
        ClaimsToForward::None,
        None,
        ChainBindingMode::SdHash,
    )
    .await
    .unwrap();
    for chain in [with_options, plain] {
        assert_eq!(
            segments_of(&chain, 0).len(),
            1,
            "only the Issuer-signed JWT"
        );
        let verified = verify_link(chain).await;
        assert_eq!(verified["iss"], "https://issuer.example.com");
        assert!(verified.get("given_name").is_none());
    }
}

/// The Issuer's claims a Delegate Holder sees in the chain it received.
async fn verify_link(chain: String) -> Value {
    SDJWTVerifier::verify_delegation(
        Box::new(issuer_verifier()),
        chain,
        Some(LINK_AUD.to_owned()),
        Some(LINK_NONCE.to_owned()),
        COMPACT,
        SDJWTVerifierOptions::default(),
    )
    .await
    .unwrap()
    .verified_claims
}

#[pollster::test]
async fn first_hop_rejects_drop_disclosures() {
    let issued = issue(SDJWTDigestAlgorithm::Sha256).await;
    let some_disclosure = issued.split('~').nth(1).unwrap().to_owned();
    let mut holder = holder(issued, Some(HOLDER_KEY)).await;
    let result = delegate(
        &mut holder,
        vec![bound_payload("a")],
        ClaimsToForward::None,
        Some(HashSet::from([some_disclosure])),
        ChainBindingMode::SdHash,
    )
    .await;
    assert!(matches!(result, Err(Error::InvalidInput(_))), "{result:?}");
}

#[rstest]
#[case::sd_hash(ChainBindingMode::SdHash, false)]
#[case::issuer_jwt_hash(ChainBindingMode::IssuerJwtHash, true)]
#[pollster::test]
async fn redelegation_drops_only_what_the_binding_allows(
    #[case] first_binding: ChainBindingMode,
    #[case] issuer_droppable: bool,
) {
    let chain = first_hop(vec![bound_payload("a"), bound_payload("b")], first_binding).await;
    let parts = segments(&chain);
    let issuer_disclosure = parts[0][1].clone();
    let other_alternative = parts[1][2].clone();
    let mut delegate_holder = holder(chain.clone(), Some(ISSUER_KEY_2)).await;

    // The last link's Disclosures are always droppable.
    let narrowed = delegate(
        &mut delegate_holder,
        vec![terminal_payload("c")],
        ClaimsToForward::None,
        Some(HashSet::from([other_alternative.clone()])),
        ChainBindingMode::SdHash,
    )
    .await
    .unwrap();
    assert_eq!(segments_of(&narrowed, 1)[1..], parts[1][1..2]);
    assert_eq!(segments_of(&narrowed, 0), parts[0]);

    let result = delegate(
        &mut delegate_holder,
        vec![terminal_payload("c")],
        ClaimsToForward::None,
        Some(HashSet::from([issuer_disclosure.clone()])),
        ChainBindingMode::SdHash,
    )
    .await;
    if issuer_droppable {
        let dropped = result.unwrap();
        let issuer_segment = segments_of(&dropped, 0);
        assert!(!issuer_segment.contains(&issuer_disclosure));
        assert_eq!(issuer_segment.len(), parts[0].len() - 1);
    } else {
        assert!(matches!(result, Err(Error::InvalidInput(_))), "{result:?}");
    }

    let unknown = delegate(
        &mut delegate_holder,
        vec![terminal_payload("c")],
        ClaimsToForward::None,
        Some(HashSet::from(["not-in-the-chain".to_owned()])),
        ChainBindingMode::SdHash,
    )
    .await;
    assert!(
        matches!(unknown, Err(Error::InvalidInput(_))),
        "{unknown:?}"
    );

    for claims in [
        ClaimsToForward::Selected(as_map(json!({"given_name": true}))),
        ClaimsToForward::All,
    ] {
        let result = delegate(
            &mut delegate_holder,
            vec![terminal_payload("c")],
            claims,
            None,
            ChainBindingMode::SdHash,
        )
        .await;
        assert!(matches!(result, Err(Error::InvalidInput(_))), "{result:?}");
    }
}

#[rstest]
#[case::empty(vec![])]
#[case::not_an_object(vec![json!("a")])]
#[case::sd_inside(vec![json!({"name": "a", "_sd": ["x"]})])]
#[case::nested_sd(vec![json!({"name": "a", "nested": {"_sd": ["x"]}})])]
#[case::mixed_cnf(vec![bound_payload("a"), terminal_payload("b")])]
#[case::cnf_without_jwk(vec![json!({"name": "a", "cnf": {"kid": "k"}})])]
#[pollster::test]
async fn delegate_rejects_bad_payloads(#[case] payloads: Vec<Value>) {
    let mut holder = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    let result = delegate(
        &mut holder,
        payloads,
        ClaimsToForward::None,
        None,
        ChainBindingMode::SdHash,
    )
    .await;
    assert!(
        matches!(result, Err(Error::InvalidDelegatePayload(_))),
        "{result:?}"
    );
}

#[rstest]
#[case::empty_aud("", LINK_NONCE)]
#[case::empty_nonce(LINK_AUD, "")]
#[pollster::test]
async fn delegate_rejects_empty_aud_or_nonce(#[case] aud: &str, #[case] nonce: &str) {
    let mut holder = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    let result = holder
        .delegate(
            vec![bound_payload("a")],
            aud.to_owned(),
            nonce.to_owned(),
            ClaimsToForward::None,
            None,
            ChainBindingMode::SdHash,
        )
        .await;
    assert!(matches!(result, Err(Error::InvalidInput(_))), "{result:?}");
}

#[pollster::test]
async fn delegate_needs_a_key_binding_signer() {
    let mut holder = holder(issue(SDJWTDigestAlgorithm::Sha256).await, None).await;
    let result = delegate(
        &mut holder,
        vec![bound_payload("a")],
        ClaimsToForward::None,
        None,
        ChainBindingMode::SdHash,
    )
    .await;
    assert!(matches!(result, Err(Error::InvalidInput(_))), "{result:?}");
}

#[pollster::test]
async fn delegate_stops_at_the_depth_limit() {
    // Each link is signed by the key the previous component bound; the keys alternate.
    let keys = [
        (HOLDER_KEY, holder_jwk()),
        (ISSUER_KEY_2, jwk_of(ISSUER_PUBLIC_KEY_2)),
    ];
    let mut chain = issue(SDJWTDigestAlgorithm::Sha256).await;
    for hop in 0..MAX_DELEGATION_DEPTH {
        let (signing_key, _) = &keys[hop % 2];
        let (_, next_jwk) = &keys[(hop + 1) % 2];
        let mut current = holder(chain, Some(*signing_key)).await;
        assert_eq!(current.delegation_depth(), hop);
        chain = delegate(
            &mut current,
            vec![json!({"hop": hop, "cnf": {"jwk": next_jwk}})],
            ClaimsToForward::None,
            None,
            ChainBindingMode::SdHash,
        )
        .await
        .unwrap();
    }
    let (signing_key, next_jwk) = &keys[MAX_DELEGATION_DEPTH % 2];
    let mut last = holder(chain, Some(*signing_key)).await;
    assert_eq!(last.delegation_depth(), MAX_DELEGATION_DEPTH);
    let result = delegate(
        &mut last,
        vec![json!({"cnf": {"jwk": next_jwk}})],
        ClaimsToForward::None,
        None,
        ChainBindingMode::SdHash,
    )
    .await;
    assert!(
        matches!(result, Err(Error::ChainDepthLimitExceeded(n)) if n == MAX_DELEGATION_DEPTH + 1),
        "{result:?}"
    );
}

#[pollster::test]
async fn presentation_adds_a_final_kb_jwt() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let mut delegate_holder = holder(chain.clone(), Some(ISSUER_KEY_2)).await;

    let without = delegate_holder
        .create_presentation(Map::new(), None, None)
        .await
        .unwrap();
    assert_eq!(without, chain);

    let with = delegate_holder
        .create_presentation(Map::new(), Some(NONCE.to_owned()), Some(AUD.to_owned()))
        .await
        .unwrap();
    let (presented, kb_jwt) = with.rsplit_once('~').unwrap();
    assert_eq!(format!("{presented}~"), chain);
    assert_eq!(header(kb_jwt)["typ"], "kb+jwt");
    let claims = payload(kb_jwt);
    assert_eq!(claims["aud"], AUD);
    assert_eq!(claims["nonce"], NONCE);
    assert!(claims["iat"].is_u64());
    let link = segments_of(&chain, 1);
    assert_eq!(
        claims["sd_hash"].as_str().unwrap(),
        sha256(&sd_hash_input(&link[0], &link[1..]))
    );

    let inconsistent = delegate_holder
        .create_presentation(Map::new(), Some(NONCE.to_owned()), None)
        .await;
    assert!(
        matches!(inconsistent, Err(Error::InvalidInput(_))),
        "{inconsistent:?}"
    );
}

#[pollster::test]
async fn final_kb_jwt_uses_the_last_links_digest_algorithm() {
    let mut holder = holder(issue(SDJWTDigestAlgorithm::Sha384).await, Some(HOLDER_KEY)).await;
    let chain = delegate(
        &mut holder,
        vec![bound_payload("a")],
        ClaimsToForward::None,
        None,
        ChainBindingMode::SdHash,
    )
    .await
    .unwrap();
    let presentation = self::holder(chain.clone(), Some(ISSUER_KEY_2))
        .await
        .create_presentation(Map::new(), Some(NONCE.to_owned()), Some(AUD.to_owned()))
        .await
        .unwrap();
    let kb_jwt = presentation.rsplit('~').next().unwrap();
    let link = segments_of(&chain, 1);
    assert_eq!(
        payload(kb_jwt)["sd_hash"].as_str().unwrap(),
        sha384(&sd_hash_input(&link[0], &link[1..]))
    );
}

#[pollster::test]
async fn presentation_discloses_the_selected_alternative() {
    let alternatives = vec![bound_payload("a"), bound_payload("b")];
    let chain = first_hop(alternatives.clone(), ChainBindingMode::SdHash).await;
    let link = segments_of(&chain, 1);
    let mut delegate_holder = holder(chain.clone(), Some(ISSUER_KEY_2)).await;

    let default = delegate_holder
        .create_presentation(Map::new(), None, None)
        .await
        .unwrap();
    assert_eq!(segments_of(&default, 1), link[..2]);

    delegate_holder.select_delegate_alternative(1);
    let presented = delegate_holder
        .create_presentation(Map::new(), Some(NONCE.to_owned()), Some(AUD.to_owned()))
        .await
        .unwrap();
    let (body, kb_jwt) = presented.rsplit_once('~').unwrap();
    let presented_link = segments_of(&format!("{body}~"), 1);
    assert_eq!(presented_link, vec![link[0].clone(), link[2].clone()]);
    assert_eq!(decode_disclosure(&presented_link[1])[1], alternatives[1]);
    assert_eq!(segments_of(&presented, 0), segments_of(&chain, 0));
    assert_eq!(
        payload(kb_jwt)["sd_hash"].as_str().unwrap(),
        sha256(&sd_hash_input(&presented_link[0], &presented_link[1..]))
    );

    delegate_holder.select_delegate_alternative(2);
    let out_of_range = delegate_holder
        .create_presentation(Map::new(), None, None)
        .await;
    assert!(
        matches!(out_of_range, Err(Error::InvalidInput(_))),
        "{out_of_range:?}"
    );

    let single = first_hop(vec![bound_payload("only")], ChainBindingMode::SdHash).await;
    let presented = holder(single.clone(), Some(ISSUER_KEY_2))
        .await
        .create_presentation(Map::new(), None, None)
        .await
        .unwrap();
    assert_eq!(presented, single);
    assert_eq!(segments_of(&presented, 1).len(), 2);
}

#[pollster::test]
async fn delegate_propagates_signer_error() {
    let mut holder = SDJWTHolder::new(
        Box::new(issuer_verifier()),
        Some(Box::new(FailingSigner)),
        issue(SDJWTDigestAlgorithm::Sha256).await,
        COMPACT,
    )
    .await
    .unwrap();
    let err = delegate(
        &mut holder,
        vec![bound_payload("a")],
        ClaimsToForward::None,
        None,
        ChainBindingMode::SdHash,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, Error::KeyNotFound(_)), "got: {err:?}");
    assert!(
        err.to_string().contains("keystore unavailable"),
        "got: {err}"
    );
}

/// The Issuer's SD-JWT without `cnf`.
async fn issue_unbound() -> String {
    SDJWTIssuer::new(signer(ISSUER_KEY))
        .issue_sd_jwt(
            json!({"iss": "https://issuer.example.com", "given_name": "John"}),
            ClaimsForSelectiveDisclosureStrategy::TopLevel,
            None,
            false,
            COMPACT,
        )
        .await
        .unwrap()
}

/// Joins segments back into a compact chain ending in `~`.
fn join_segments(segments: &[Vec<String>]) -> String {
    let parts: Vec<String> = segments.iter().map(|segment| segment.join("~")).collect();
    format!("{}~", parts.join("~~"))
}

#[pollster::test]
async fn redelegation_narrows_the_predecessor_to_the_selected_alternative() {
    let chain = first_hop(
        vec![bound_payload("a"), bound_payload("b")],
        ChainBindingMode::SdHash,
    )
    .await;
    let link = segments_of(&chain, 1);
    let mut delegate_holder = holder(chain, Some(ISSUER_KEY_2)).await;
    delegate_holder.select_delegate_alternative(1);
    let redelegated = delegate(
        &mut delegate_holder,
        vec![terminal_payload("c")],
        ClaimsToForward::None,
        None,
        ChainBindingMode::SdHash,
    )
    .await
    .unwrap();
    let narrowed = segments_of(&redelegated, 1);
    assert_eq!(narrowed, vec![link[0].clone(), link[2].clone()]);
    assert_eq!(
        payload(&segments_of(&redelegated, 2)[0])["sd_hash"]
            .as_str()
            .unwrap(),
        sha256(&format!("{}~{}~", link[0], link[2]))
    );

    delegate_holder.select_delegate_alternative(2);
    let out_of_range = delegate(
        &mut delegate_holder,
        vec![terminal_payload("c")],
        ClaimsToForward::None,
        None,
        ChainBindingMode::SdHash,
    )
    .await;
    assert!(
        matches!(out_of_range, Err(Error::InvalidInput(_))),
        "{out_of_range:?}"
    );
}

#[pollster::test]
async fn redelegation_defaults_to_the_first_alternative() {
    let chain = first_hop(
        vec![bound_payload("a"), bound_payload("b")],
        ChainBindingMode::SdHash,
    )
    .await;
    let link = segments_of(&chain, 1);
    let mut delegate_holder = holder(chain, Some(ISSUER_KEY_2)).await;
    let redelegated = delegate(
        &mut delegate_holder,
        vec![terminal_payload("c")],
        ClaimsToForward::None,
        None,
        ChainBindingMode::SdHash,
    )
    .await
    .unwrap();
    assert_eq!(segments_of(&redelegated, 1), link[..2]);
}

#[pollster::test]
async fn redelegation_cannot_drop_the_selected_alternative() {
    let chain = first_hop(
        vec![bound_payload("a"), bound_payload("b")],
        ChainBindingMode::SdHash,
    )
    .await;
    let link = segments_of(&chain, 1);
    let mut delegate_holder = holder(chain, Some(ISSUER_KEY_2)).await;
    delegate_holder.select_delegate_alternative(1);
    let result = delegate(
        &mut delegate_holder,
        vec![terminal_payload("c")],
        ClaimsToForward::None,
        Some(HashSet::from([link[2].clone()])),
        ChainBindingMode::SdHash,
    )
    .await;
    assert!(matches!(result, Err(Error::InvalidInput(_))), "{result:?}");
}

#[pollster::test]
async fn delegate_from_an_unbound_sd_jwt_is_refused() {
    let mut holder = holder(issue_unbound().await, Some(HOLDER_KEY)).await;
    let result = delegate(
        &mut holder,
        vec![bound_payload("a")],
        ClaimsToForward::None,
        None,
        ChainBindingMode::SdHash,
    )
    .await;
    match result {
        Err(Error::InvalidInput(message)) => assert!(message.contains("cnf"), "{message}"),
        other => panic!("expected InvalidInput, got {other:?}"),
    }
}

#[pollster::test]
async fn delegate_from_a_terminal_link_is_refused() {
    let chain = first_hop(vec![terminal_payload("a")], ChainBindingMode::SdHash).await;
    let mut delegate_holder = holder(chain, Some(ISSUER_KEY_2)).await;
    let result = delegate(
        &mut delegate_holder,
        vec![terminal_payload("b")],
        ClaimsToForward::None,
        None,
        ChainBindingMode::SdHash,
    )
    .await;
    match result {
        Err(Error::InvalidInput(message)) => assert!(message.contains("cnf"), "{message}"),
        other => panic!("expected InvalidInput, got {other:?}"),
    }
}

#[pollster::test]
async fn final_kb_jwt_after_a_terminal_link_is_refused() {
    let chain = first_hop(vec![terminal_payload("a")], ChainBindingMode::SdHash).await;
    let result = holder(chain, Some(ISSUER_KEY_2))
        .await
        .create_presentation(Map::new(), Some(NONCE.to_owned()), Some(AUD.to_owned()))
        .await;
    assert!(matches!(result, Err(Error::InvalidInput(_))), "{result:?}");
}

#[pollster::test]
async fn terminal_link_presents_without_key_binding() {
    let chain = first_hop(vec![terminal_payload("a")], ChainBindingMode::SdHash).await;
    let presented = holder(chain.clone(), Some(ISSUER_KEY_2))
        .await
        .create_presentation(Map::new(), None, None)
        .await
        .unwrap();
    assert_eq!(presented, chain);
}

#[pollster::test]
async fn earlier_link_with_several_alternatives_is_refused() {
    let chain = first_hop(
        vec![bound_payload("a"), bound_payload("b")],
        ChainBindingMode::SdHash,
    )
    .await;
    let second_alternative = segments_of(&chain, 1)[2].clone();
    let mut delegate_holder = holder(chain, Some(ISSUER_KEY_2)).await;
    let redelegated = delegate(
        &mut delegate_holder,
        vec![terminal_payload("c")],
        ClaimsToForward::None,
        None,
        ChainBindingMode::SdHash,
    )
    .await
    .unwrap();
    // Put the dropped alternative back into link 1 by hand.
    let mut parts = segments(&redelegated);
    parts[1].push(second_alternative);
    let tampered = join_segments(&parts);
    let mut tampered_holder = holder(tampered, None).await;
    let result = tampered_holder
        .create_presentation(Map::new(), None, None)
        .await;
    match result {
        Err(Error::InvalidInput(message)) => {
            assert!(message.contains("more than one"), "{message}")
        }
        other => panic!("expected InvalidInput, got {other:?}"),
    }
}

#[cfg(feature = "sync")]
#[test]
fn sync_holder_delegates() {
    use sd_jwt_rs::sync;

    fn sync_signer(pem: &str) -> Box<dyn sync::SDJWTSigner> {
        Box::new(
            SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(
                EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
                DEFAULT_SIGNING_ALG,
            ))
            .unwrap(),
        )
    }

    let issued = pollster::block_on(issue(SDJWTDigestAlgorithm::Sha256));
    let mut holder = sync::SDJWTHolder::new(
        Box::new(issuer_verifier()),
        Some(sync_signer(HOLDER_KEY)),
        issued,
        COMPACT,
    )
    .unwrap();
    assert!(!holder.is_delegated());
    let chain = holder
        .delegate(
            vec![bound_payload("a"), bound_payload("b")],
            LINK_AUD.to_owned(),
            LINK_NONCE.to_owned(),
            ClaimsToForward::None,
            None,
            ChainBindingMode::SdHash,
        )
        .unwrap();

    let mut delegate_holder = sync::SDJWTHolder::new(
        Box::new(issuer_verifier()),
        Some(sync_signer(ISSUER_KEY_2)),
        chain.clone(),
        COMPACT,
    )
    .unwrap();
    assert!(delegate_holder.is_delegated());
    assert_eq!(delegate_holder.delegation_depth(), 1);
    delegate_holder.select_delegate_alternative(1);
    let presented = delegate_holder
        .create_presentation(Map::new(), Some(NONCE.to_owned()), Some(AUD.to_owned()))
        .unwrap();
    let link = segments_of(&chain, 1);
    let (body, _) = presented.rsplit_once('~').unwrap();
    assert_eq!(
        segments_of(&format!("{body}~"), 1),
        vec![link[0].clone(), link[2].clone()]
    );
}

// ---- A link with its own `_sd_alg` ----

/// A compact JWS over `header` and `payload`, signed with the ES256 key `pem`.
fn sign_jws(header: &Value, payload: &Value, pem: &str) -> String {
    let message = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string().as_bytes()),
        URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes())
    );
    let key = EncodingKey::from_ec_pem(pem.as_bytes()).unwrap();
    let signature =
        jsonwebtoken::crypto::sign(message.as_bytes(), &key, jsonwebtoken::Algorithm::ES256)
            .unwrap();
    format!("{message}.{signature}")
}

/// A sha-384 Issuer SD-JWT and a hand-built link declaring sha-256, with alternatives "a" and "b".
async fn sha256_link_after_sha384_issuer() -> String {
    let issued = issue(SDJWTDigestAlgorithm::Sha384).await;
    let alternatives: Vec<String> = ["a", "b"]
        .iter()
        .map(|name| {
            URL_SAFE_NO_PAD.encode(
                json!(["c2FsdA", bound_payload(name)])
                    .to_string()
                    .as_bytes(),
            )
        })
        .collect();
    let iat = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let link = sign_jws(
        &json!({"alg": "ES256", "typ": "kb-sd-jwt+kb"}),
        &json!({
            "delegate_payload": alternatives.iter().map(|d| json!({"...": sha256(d)})).collect::<Vec<_>>(),
            "_sd_alg": "sha-256",
            "iat": iat,
            "aud": LINK_AUD,
            "nonce": LINK_NONCE,
            "sd_hash": sha384(&issued),
        }),
        HOLDER_KEY,
    );
    format!("{issued}~{link}~{}~", alternatives.join("~"))
}

fn chain_verifier() -> Box<SDJWTSignatureVerifierBuiltin> {
    Box::new(issuer_verifier())
}

#[pollster::test]
async fn presents_a_link_with_its_own_digest_algorithm() {
    let chain = sha256_link_after_sha384_issuer().await;
    let mut delegate_holder = holder(chain, Some(ISSUER_KEY_2)).await;
    delegate_holder.select_delegate_alternative(1);
    let presented = delegate_holder
        .create_presentation(Map::new(), Some(NONCE.to_owned()), Some(AUD.to_owned()))
        .await
        .unwrap();

    let verifier = SDJWTVerifier::new_with_options(
        chain_verifier(),
        presented,
        Some(AUD.to_owned()),
        Some(NONCE.to_owned()),
        COMPACT,
        SDJWTVerifierOptions::default().with_delegation(true),
    )
    .await
    .unwrap();
    let delegation = verifier.delegation.unwrap();
    assert_eq!(delegation.delegate_payloads.len(), 1);
    assert_eq!(delegation.delegate_payloads[0].len(), 1);
    assert_eq!(delegation.delegate_payloads[0][0]["name"], "b");
}

#[pollster::test]
async fn redelegates_a_link_with_its_own_digest_algorithm() {
    let chain = sha256_link_after_sha384_issuer().await;
    let mut delegate_holder = holder(chain, Some(ISSUER_KEY_2)).await;
    delegate_holder.select_delegate_alternative(1);
    let hop2 = delegate(
        &mut delegate_holder,
        vec![terminal_payload("c")],
        ClaimsToForward::None,
        None,
        ChainBindingMode::SdHash,
    )
    .await
    .unwrap();

    let parts = segments(&hop2);
    assert_eq!(parts.len(), 3);
    let link2 = payload(&parts[2][0]);
    assert_eq!(link2["_sd_alg"], "sha-256");
    assert_eq!(
        link2["sd_hash"],
        sha256(&sd_hash_input(&parts[1][0], &parts[1][1..]))
    );
    assert_eq!(decode_disclosure(&parts[1][1])[1]["name"], "b");

    let verifier = SDJWTVerifier::new_with_options(
        chain_verifier(),
        hop2,
        None,
        None,
        COMPACT,
        SDJWTVerifierOptions::default().with_delegation(true),
    )
    .await
    .unwrap();
    let delegation = verifier.delegation.unwrap();
    assert_eq!(delegation.delegate_payloads[0][0]["name"], "b");
    assert_eq!(delegation.delegate_payloads[1][0]["name"], "c");
}

#[pollster::test]
async fn loads_a_chain_whose_link_reuses_an_issuer_disclosure_under_another_algorithm() {
    // The same Disclosure is an Issuer array element (sha-384) and a link alternative (sha-256).
    let shared = URL_SAFE_NO_PAD.encode(json!(["c2FsdA", bound_payload("a")]).to_string());
    let other = URL_SAFE_NO_PAD.encode(json!(["c2FsdB", bound_payload("b")]).to_string());
    let issuer_jwt = sign_jws(
        &json!({"alg": "ES256", "typ": "example+sd-jwt"}),
        &json!({
            "iss": "https://issuer.example.com",
            "_sd_alg": "sha-384",
            "cnf": {"jwk": holder_jwk()},
            "items": [{"...": sha384(&shared)}],
        }),
        ISSUER_KEY,
    );
    let issued = format!("{issuer_jwt}~{shared}~");
    let link = sign_jws(
        &json!({"alg": "ES256", "typ": "kb-sd-jwt+kb"}),
        &json!({
            "delegate_payload": [{"...": sha256(&shared)}, {"...": sha256(&other)}],
            "_sd_alg": "sha-256",
            "iat": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            "aud": LINK_AUD,
            "nonce": LINK_NONCE,
            "sd_hash": sha384(&issued),
        }),
        HOLDER_KEY,
    );
    let chain = format!("{issued}~{link}~{shared}~{other}~");
    SDJWTVerifier::verify_delegation(
        chain_verifier(),
        chain.clone(),
        None,
        None,
        COMPACT,
        Default::default(),
    )
    .await
    .unwrap();

    let mut delegate_holder =
        SDJWTHolder::new(chain_verifier(), Some(signer(ISSUER_KEY_2)), chain, COMPACT)
            .await
            .unwrap();
    let presented = delegate_holder
        .create_presentation(Map::new(), Some(NONCE.to_owned()), Some(AUD.to_owned()))
        .await
        .unwrap();
    let verifier = SDJWTVerifier::new_with_options(
        chain_verifier(),
        presented,
        Some(AUD.to_owned()),
        Some(NONCE.to_owned()),
        COMPACT,
        SDJWTVerifierOptions::default().with_delegation(true),
    )
    .await
    .unwrap();
    assert_eq!(verifier.verified_claims["items"][0]["name"], "a");
    assert_eq!(
        verifier.delegation.unwrap().delegate_payloads[0][0]["name"],
        "a"
    );
}

#[pollster::test]
async fn presenting_a_chain_refuses_a_claims_selection() {
    let chain = first_hop(vec![bound_payload("a")], ChainBindingMode::SdHash).await;
    let mut delegate_holder = holder(chain.clone(), Some(ISSUER_KEY_2)).await;
    let result = delegate_holder
        .create_presentation(as_map(json!({"given_name": true})), None, None)
        .await;
    match result {
        Err(Error::InvalidInput(message)) => assert_eq!(
            message,
            "Disclosures of a Delegate SD-JWT are left out with `withhold_disclosures`"
        ),
        other => panic!("expected InvalidInput, got {other:?}"),
    }
    let presented = delegate_holder
        .create_presentation(Map::new(), None, None)
        .await
        .unwrap();
    assert_eq!(presented, chain);
}

#[pollster::test]
async fn invalid_delegate_jwk_is_rejected_before_signing() {
    let mut holder = SDJWTHolder::new(
        Box::new(issuer_verifier()),
        Some(Box::new(FailingSigner)),
        issue(SDJWTDigestAlgorithm::Sha256).await,
        COMPACT,
    )
    .await
    .unwrap();
    for jwk in [
        json!({}),
        json!({"kty":"EC","crv":"P-256"}),
        json!({"kty":"oct","k":"YWJj"}),
        json!({"kty":"OKP","crv":"Ed25519","x":"!"}),
    ] {
        let err = delegate(
            &mut holder,
            vec![json!({"cnf":{"jwk":jwk}})],
            ClaimsToForward::None,
            None,
            ChainBindingMode::SdHash,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::InvalidDelegatePayload(_)), "{err:?}");
    }
}

fn encode(value: Value) -> String {
    URL_SAFE_NO_PAD.encode(value.to_string())
}

fn prepared(payload: Value, nested: &[&String]) -> DelegateDisclosure {
    DelegateDisclosure::from_encoded(
        encode(json!(["outer-salt", payload])),
        nested.iter().map(|d| d.to_string()).collect(),
    )
    .unwrap()
}

async fn delegate_prepared(
    holder: &mut SDJWTHolder,
    alternatives: Vec<DelegateDisclosure>,
    binding_mode: ChainBindingMode,
) -> Result<String> {
    holder
        .delegate_with_disclosures(
            alternatives,
            LINK_AUD.to_owned(),
            LINK_NONCE.to_owned(),
            DelegationOptions {
                claims_to_disclose: ClaimsToForward::All,
                binding_mode,
                ..Default::default()
            },
        )
        .await
}

fn assert_names_claim<T: std::fmt::Debug>(result: Result<T>, claim: &str) {
    match result {
        Err(Error::InvalidDelegatePayload(message)) => {
            assert!(message.contains(&format!("`{claim}`")), "got: {message}")
        }
        other => panic!("expected InvalidDelegatePayload, got {other:?}"),
    }
}

#[rstest]
#[case("iss", json!("https://holder.example.com"))]
#[case("aud", json!("https://shop.example.com"))]
#[case("exp", json!(4102444800u64))]
#[case("nbf", json!(1000))]
#[case("cnf", json!({"jwk": jwk_of(ISSUER_PUBLIC_KEY_2)}))]
#[pollster::test]
async fn delegate_refuses_a_selectively_disclosable_critical_claim(
    #[case] claim: &str,
    #[case] value: Value,
) {
    let nested = encode(json!(["salt", claim, value]));
    let mut holder = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    let alternative = prepared(
        json!({"scope": "read", "_sd": [sha256(&nested)]}),
        &[&nested],
    );
    let result = delegate_prepared(&mut holder, vec![alternative], ChainBindingMode::SdHash).await;
    assert_names_claim(result, claim);

    // The same claim in plaintext is fine.
    let mut payload = json!({"scope": "read"});
    payload[claim] = value;
    delegate(
        &mut holder,
        vec![payload],
        ClaimsToForward::None,
        None,
        ChainBindingMode::SdHash,
    )
    .await
    .unwrap();
}

#[pollster::test]
async fn delegate_refuses_digests_inside_a_critical_claim() {
    let jwk = encode(json!(["salt", "jwk", jwk_of(ISSUER_PUBLIC_KEY_2)]));
    let aud = encode(json!(["salt", "https://shop.example.com"]));
    let mut holder = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    for (claim, payload, nested) in [
        ("cnf", json!({"cnf": {"_sd": [sha256(&jwk)]}}), &jwk),
        ("aud", json!({"aud": [{"...": sha256(&aud)}]}), &aud),
    ] {
        let result = delegate_prepared(
            &mut holder,
            vec![prepared(payload, &[nested])],
            ChainBindingMode::SdHash,
        )
        .await;
        assert_names_claim(result, claim);
    }
}

#[pollster::test]
async fn critical_claim_names_below_the_top_level_stay_disclosable() {
    let nested = encode(json!(["salt", "exp", "2030-01-01"]));
    let payload = json!({"passport": {"_sd": [sha256(&nested)]}});
    let mut holder = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    delegate_prepared(
        &mut holder,
        vec![prepared(payload, &[&nested])],
        ChainBindingMode::SdHash,
    )
    .await
    .unwrap();
}

#[cfg(feature = "delegate-transaction-data")]
#[pollster::test]
async fn transaction_with_a_selectively_disclosable_exp_is_refused() {
    use sd_jwt_rs::{
        DelegateFormat, DelegateTransactionData, DelegateTransactionRequest, TransactionHashing,
    };
    let exp = encode(json!(["salt", "exp", 4102444800u64]));
    let mut payload = bound_payload("a");
    payload["_sd"] = json!([sha256(&exp)]);
    let transaction = DelegateTransactionData::new(
        vec!["car".to_owned()],
        DelegateFormat::DsdJwtKb,
        prepared(payload, &[&exp]),
    )
    .unwrap();
    let request = DelegateTransactionRequest {
        credential_id: "car".to_owned(),
        transactions: vec![transaction.encode().unwrap()],
        transaction_hashing: TransactionHashing::Disabled,
    };
    let mut holder = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    let result = holder
        .delegate_from_transaction_data(
            &request,
            LINK_AUD.to_owned(),
            LINK_NONCE.to_owned(),
            DelegationOptions::default(),
        )
        .await;
    assert_names_claim(result, "exp");
}

/// The error for a request whose one transaction delegates `disclosure` under `algorithms`.
#[cfg(feature = "delegate-transaction-data")]
fn refused_request(
    disclosure: DelegateDisclosure,
    algorithms: &[&str],
    credential_id: &str,
) -> Error {
    use sd_jwt_rs::{
        DelegateFormat, DelegateTransactionData, DelegateTransactionRequest, TransactionHashing,
    };
    let transaction =
        DelegateTransactionData::new(vec!["car".to_owned()], DelegateFormat::DsdJwtKb, disclosure)
            .unwrap()
            .with_hash_algorithms(algorithms.iter().map(|a| a.to_string()).collect())
            .unwrap();
    DelegateTransactionRequest {
        credential_id: credential_id.to_owned(),
        transactions: vec![transaction.encode().unwrap()],
        transaction_hashing: TransactionHashing::Disabled,
    }
    .delegate_payloads()
    .unwrap_err()
}

#[cfg(feature = "delegate-transaction-data")]
#[test]
fn refused_request_gives_the_reason_for_every_algorithm() {
    // The nested digest fits SHA-256 only, so only that attempt gets as far as `exp`.
    let exp = encode(json!(["salt", "exp", 4102444800u64]));
    let mut payload = bound_payload("a");
    payload["_sd"] = json!([sha256(&exp)]);
    let disclosure = || prepared(payload.clone(), &[&exp]);

    let one = refused_request(disclosure(), &["sha-256"], "car");
    assert_names_claim(Err::<(), _>(one), "exp");

    let error = refused_request(disclosure(), &["sha-256", "sha-512"], "car");
    assert!(matches!(error, Error::InvalidInput(_)), "{error:?}");
    let message = error.to_string();
    assert!(message.contains("sha-256: "), "{message}");
    assert!(message.contains("`exp`"), "{message}");
    assert!(message.contains("sha-512: "), "{message}");
    assert!(!message.contains("sha-384"), "{message}");
}

#[cfg(feature = "delegate-transaction-data")]
#[test]
fn refused_request_gives_a_common_reason_once() {
    // A payload that is not bound to a key does not fit dSD-JWT+KB, whatever the algorithm.
    let unbound = || prepared(json!({"name": "a"}), &[]);
    let cases = [("car", unbound()), ("other", unbound())];
    for (credential_id, disclosure) in cases {
        let one = refused_request(disclosure.clone(), &["sha-256"], credential_id);
        let two = refused_request(disclosure, &["sha-256", "sha-512"], credential_id);
        assert_eq!(two.to_string(), one.to_string());
    }
}

/// A chain whose one alternative has the selectively disclosable claims `merchant` and
/// `address`, the latter with a nested `city`; returned with these three Disclosures.
async fn chain_with_nested_disclosures(binding_mode: ChainBindingMode) -> (String, [String; 3]) {
    let merchant = encode(json!(["s1", "merchant", "acme"]));
    let city = encode(json!(["s2", "city", "Denver"]));
    let address = encode(json!(["s3", "address", {"_sd": [sha256(&city)]}]));
    let mut payload = bound_payload("a");
    payload["_sd"] = json!([sha256(&merchant), sha256(&address)]);
    let alternative = prepared(payload, &[&merchant, &address, &city]);
    let mut holder = holder(issue(SDJWTDigestAlgorithm::Sha256).await, Some(HOLDER_KEY)).await;
    let chain = delegate_prepared(&mut holder, vec![alternative], binding_mode)
        .await
        .unwrap();
    (chain, [merchant, address, city])
}

/// Presents `chain` with a final KB-JWT, without the `withheld` Disclosures.
async fn present_without(chain: &str, withheld: &[&String]) -> Result<String> {
    let mut holder = holder(chain.to_owned(), Some(ISSUER_KEY_2)).await;
    holder.withhold_disclosures(withheld.iter().map(|d| d.to_string()).collect());
    holder
        .create_presentation(Map::new(), Some(NONCE.to_owned()), Some(AUD.to_owned()))
        .await
}

async fn verify_presentation(presentation: String) -> SDJWTVerifier {
    SDJWTVerifier::new_with_options(
        Box::new(issuer_verifier()),
        presentation,
        Some(AUD.to_owned()),
        Some(NONCE.to_owned()),
        COMPACT,
        SDJWTVerifierOptions::default().with_delegation(true),
    )
    .await
    .unwrap()
}

#[pollster::test]
async fn presentation_withholds_delegate_payload_disclosures() {
    let (chain, [merchant, address, city]) =
        chain_with_nested_disclosures(ChainBindingMode::SdHash).await;

    let presentation = present_without(&chain, &[&merchant, &city]).await.unwrap();
    assert!(!presentation.contains(&merchant) && !presentation.contains(&city));
    let verified = verify_presentation(presentation).await;
    let payload = &verified.delegation.unwrap().delegate_payloads[0][0];
    assert_eq!(payload["name"], "a");
    assert_eq!(payload["address"], json!({}));
    assert!(!payload.contains_key("merchant"));

    // Without a selection everything is presented.
    let presentation = present_without(&chain, &[]).await.unwrap();
    for disclosure in [&merchant, &address, &city] {
        assert!(presentation.contains(disclosure));
    }
}

#[pollster::test]
async fn presentation_withholds_issuer_disclosures_only_under_issuer_jwt_hash() {
    let (chain, _) = chain_with_nested_disclosures(ChainBindingMode::IssuerJwtHash).await;
    let disclosure = segments(&chain)[0]
        .iter()
        .skip(1)
        .find(|d| decode_disclosure(d)[1] == "email")
        .unwrap()
        .clone();
    let verified =
        verify_presentation(present_without(&chain, &[&disclosure]).await.unwrap()).await;
    assert!(verified.verified_claims.get("email").is_none());
    assert_eq!(verified.verified_claims["given_name"], "John");

    let (chain, _) = chain_with_nested_disclosures(ChainBindingMode::SdHash).await;
    let disclosure = segments(&chain)[0][1].clone();
    let result = present_without(&chain, &[&disclosure]).await;
    assert!(matches!(result, Err(Error::InvalidInput(_))), "{result:?}");
}

#[pollster::test]
async fn presentation_refuses_a_withheld_set_that_breaks_the_chain() {
    let (chain, [_, address, _]) = chain_with_nested_disclosures(ChainBindingMode::SdHash).await;
    let payload = segments(&chain)[1][1].clone();
    let unknown = "not-in-the-chain".to_owned();
    // `city` is only referenced by `address`.
    for withheld in [&address, &unknown] {
        let result = present_without(&chain, &[withheld]).await;
        assert!(matches!(result, Err(Error::InvalidInput(_))), "{result:?}");
    }
    let result = present_without(&chain, &[&payload]).await;
    assert!(
        matches!(result, Err(Error::InvalidDelegatePayload(_))),
        "{result:?}"
    );
}

#[pollster::test]
async fn withheld_disclosures_keep_the_selected_alternative() {
    let chain = first_hop(
        vec![bound_payload("a"), bound_payload("b")],
        ChainBindingMode::SdHash,
    )
    .await;
    let first = segments(&chain)[1][1].clone();
    let mut holder = holder(chain, Some(ISSUER_KEY_2)).await;
    holder.select_delegate_alternative(1);
    holder.withhold_disclosures(HashSet::from([first]));
    let presentation = holder
        .create_presentation(Map::new(), Some(NONCE.to_owned()), Some(AUD.to_owned()))
        .await
        .unwrap();
    let verified = verify_presentation(presentation).await;
    assert_eq!(
        verified.delegation.unwrap().delegate_payloads[0][0]["name"],
        "b"
    );
}

/// Two links, each bound with `issuer_jwt_hash`, over an SD-JWT with a nested Issuer Disclosure.
async fn droppable_chain() -> String {
    let issued = SDJWTIssuer::new(signer(ISSUER_KEY))
        .issue_sd_jwt(
            json!({"iss": "https://issuer.example.com", "address": {"city": "Denver"}}),
            ClaimsForSelectiveDisclosureStrategy::AllLevels,
            Some(serde_json::from_value(holder_jwk()).unwrap()),
            false,
            COMPACT,
        )
        .await
        .unwrap();
    let mut chain = issued;
    for (name, key, forward) in [
        ("a", HOLDER_KEY, ClaimsToForward::All),
        ("b", ISSUER_KEY_2, ClaimsToForward::None),
    ] {
        let mut holder = holder(chain, Some(key)).await;
        chain = delegate(
            &mut holder,
            vec![bound_payload(name)],
            forward,
            None,
            ChainBindingMode::IssuerJwtHash,
        )
        .await
        .unwrap();
    }
    chain
}

#[pollster::test]
async fn earlier_components_stay_valid_when_disclosures_are_left_out() {
    let chain = droppable_chain().await;
    let parts = segments(&chain);
    let address = parts[0][1..]
        .iter()
        .find(|d| decode_disclosure(d)[1] == "address")
        .unwrap();
    // The parent of a kept Disclosure, and an earlier link's only alternative.
    for left_out in [address, &parts[1][1]] {
        let presented = present_without(&chain, &[left_out]).await;
        assert!(
            matches!(presented, Err(Error::InvalidInput(_))),
            "{presented:?}"
        );
        let delegated = delegate(
            &mut holder(chain.clone(), Some(ISSUER_KEY_2)).await,
            vec![terminal_payload("c")],
            ClaimsToForward::None,
            Some(HashSet::from([left_out.clone()])),
            ChainBindingMode::SdHash,
        )
        .await;
        assert!(
            matches!(delegated, Err(Error::InvalidInput(_))),
            "{delegated:?}"
        );
    }

    let all_issuer: Vec<&String> = parts[0][1..].iter().collect();
    let verified = verify_presentation(present_without(&chain, &all_issuer).await.unwrap()).await;
    assert!(verified.verified_claims.get("address").is_none());
}
