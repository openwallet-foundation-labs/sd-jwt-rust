// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! `SDJWTHolder::from_verified`: holding what an `SDJWTVerifier` has verified.
#![cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]

use crate::utils::fixtures::{HOLDER_JWK_KEY, HOLDER_KEY, ISSUER_KEY, ISSUER_PUBLIC_KEY};
use jsonwebtoken::{DecodingKey, EncodingKey};
use rstest::rstest;
use sd_jwt_rs::error::{Error, Result};
use sd_jwt_rs::issuer::ClaimsForSelectiveDisclosureStrategy;
use sd_jwt_rs::{
    async_trait, SDJWTDigestAlgorithm, SDJWTHolder, SDJWTIssuer, SDJWTKeyRequest, SDJWTKeyWithAlg,
    SDJWTSerializationFormat, SDJWTSignatureRole, SDJWTSignatureVerifier,
    SDJWTSignatureVerifierBuiltin, SDJWTSigner, SDJWTSignerBuiltin, SDJWTVerifier,
    DEFAULT_SIGNING_ALG,
};
use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

mod utils;

const COMPACT: SDJWTSerializationFormat = SDJWTSerializationFormat::Compact;
const AUD: &str = "https://verifier.example.org";
const NONCE: &str = "1234567890";

fn signer(pem: &str) -> Box<dyn SDJWTSigner> {
    let key = EncodingKey::from_ec_pem(pem.as_bytes()).unwrap();
    Box::new(SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(key, DEFAULT_SIGNING_ALG)).unwrap())
}

/// Counts the signatures it verifies.
struct Counting(SDJWTSignatureVerifierBuiltin, Arc<AtomicUsize>);

#[async_trait]
impl SDJWTSignatureVerifier for Counting {
    fn allowed_algs(&self, role: SDJWTSignatureRole) -> Result<Vec<String>> {
        self.0.allowed_algs(role)
    }

    async fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        request: &SDJWTKeyRequest,
    ) -> Result<()> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.verify(message, signature, request).await
    }
}

fn counting(count: &Arc<AtomicUsize>) -> Box<dyn SDJWTSignatureVerifier> {
    let algs = &[DEFAULT_SIGNING_ALG];
    let key = DecodingKey::from_ec_pem(ISSUER_PUBLIC_KEY.as_bytes()).unwrap();
    let builtin = SDJWTSignatureVerifierBuiltin::new(algs, Some(algs))
        .with_issuer_verifying_key(SDJWTKeyWithAlg::new(key, DEFAULT_SIGNING_ALG))
        .unwrap();
    Box::new(Counting(builtin, count.clone()))
}

fn verifier() -> Box<dyn SDJWTSignatureVerifier> {
    counting(&Arc::default())
}

async fn issue(format: SDJWTSerializationFormat) -> String {
    issue_with(format, SDJWTDigestAlgorithm::Sha256).await
}

async fn issue_with(format: SDJWTSerializationFormat, digest: SDJWTDigestAlgorithm) -> String {
    SDJWTIssuer::new(signer(ISSUER_KEY))
        .with_digest_algorithm(digest)
        .issue_sd_jwt(
            json!({"iss": "https://issuer.example.com", "name": "Erika", "address": {"city": "Berlin"}}),
            ClaimsForSelectiveDisclosureStrategy::AllLevels,
            Some(serde_json::from_str(HOLDER_JWK_KEY).unwrap()),
            true,
            format,
        )
        .await
        .unwrap()
}

fn as_map(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

/// Without Key Binding, as a KB-JWT differs each time.
async fn present(mut holder: SDJWTHolder) -> String {
    let claims = as_map(json!({"address": {"city": true}}));
    holder
        .create_presentation(claims, None, None)
        .await
        .unwrap()
}

#[rstest]
#[case(SDJWTSerializationFormat::Compact)]
#[case(SDJWTSerializationFormat::FlattenedJson)]
#[case(SDJWTSerializationFormat::GeneralJson)]
#[pollster::test]
async fn presents_the_same_as_a_holder_that_verified_itself(
    #[case] format: SDJWTSerializationFormat,
) {
    let mut sd_jwt = issue_with(format.clone(), SDJWTDigestAlgorithm::Sha384).await;
    if format == SDJWTSerializationFormat::GeneralJson {
        // Co-signatures have to be carried over as well.
        sd_jwt = SDJWTIssuer::new(signer(ISSUER_KEY))
            .add_signature(&sd_jwt)
            .await
            .unwrap();
    }
    if format != COMPACT {
        // So has a `kid` that is not signed.
        sd_jwt = sd_jwt.replacen(r#""header":{"#, r#""header":{"kid":"issuer-key-1","#, 1);
    }
    let verified = SDJWTVerifier::new(verifier(), sd_jwt.clone(), None, None, format.clone())
        .await
        .unwrap();
    let from_verified = SDJWTHolder::from_verified(&verified, None).unwrap();
    let from_new = SDJWTHolder::new(verifier(), None, sd_jwt, format)
        .await
        .unwrap();
    let presentation = present(from_verified).await;
    assert_eq!(
        presentation.contains("issuer-key-1"),
        presentation.starts_with('{')
    );
    assert_eq!(presentation, present(from_new).await);
}

#[pollster::test]
async fn signs_key_bindings_without_verifying_the_issuer_again() {
    let signatures = Arc::default();
    let sd_jwt = issue(COMPACT).await;
    let verified = SDJWTVerifier::new(counting(&signatures), sd_jwt, None, None, COMPACT)
        .await
        .unwrap();
    for _ in 0..3 {
        let presentation = SDJWTHolder::from_verified(&verified, Some(signer(HOLDER_KEY)))
            .unwrap()
            .create_presentation(
                as_map(json!({"name": true})),
                Some(NONCE.to_owned()),
                Some(AUD.to_owned()),
            )
            .await
            .unwrap();
        let (aud, nonce) = (Some(AUD.to_owned()), Some(NONCE.to_owned()));
        let presented = SDJWTVerifier::new(verifier(), presentation, aud, nonce, COMPACT)
            .await
            .unwrap();
        assert_eq!(presented.verified_claims["name"], "Erika");
    }
    assert_eq!(signatures.load(Ordering::SeqCst), 1);
}

#[pollster::test]
async fn a_presentation_with_a_kb_jwt_cannot_be_held() {
    let (aud, nonce) = (Some(AUD.to_owned()), Some(NONCE.to_owned()));
    let presentation = SDJWTHolder::new(
        verifier(),
        Some(signer(HOLDER_KEY)),
        issue(COMPACT).await,
        COMPACT,
    )
    .await
    .unwrap()
    .create_presentation(Map::new(), nonce.clone(), aud.clone())
    .await
    .unwrap();
    // Without `aud` and `nonce`, the KB-JWT is not verified, but it is still there.
    for (aud, nonce) in [(aud, nonce), (None, None)] {
        let verified = SDJWTVerifier::new(verifier(), presentation.clone(), aud, nonce, COMPACT)
            .await
            .unwrap();
        assert_cannot_be_held(&verified);
    }
}

fn assert_cannot_be_held(verified: &SDJWTVerifier) {
    let error = SDJWTHolder::from_verified(verified, Some(signer(HOLDER_KEY)))
        .err()
        .unwrap();
    assert!(matches!(error, Error::InvalidInput(_)), "{error:?}");
    assert!(error.to_string().contains("Key Binding JWT"), "{error}");
}

#[cfg(feature = "delegate")]
mod chains {
    use super::*;
    use crate::utils::fixtures::{ISSUER_KEY_2, ISSUER_PUBLIC_KEY_2};
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;
    use sd_jwt_rs::{ChainBindingMode, ClaimsToForward, SDJWTVerifierOptions};

    const LINK_AUD: &str = "https://delegate.example.org";
    const LINK_NONCE: &str = "link-nonce-1";

    /// A Delegate Payload that binds the key of `ISSUER_KEY_2`.
    fn bound_payload(name: &str) -> Value {
        let lines = ISSUER_PUBLIC_KEY_2
            .lines()
            .filter(|line| !line.starts_with('-'));
        let der = STANDARD.decode(lines.collect::<String>()).unwrap();
        let point = &der[der.len() - 64..];
        json!({"name": name, "cnf": {"jwk": {
            "kty": "EC", "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&point[..32]),
            "y": URL_SAFE_NO_PAD.encode(&point[32..]),
        }}})
    }

    async fn delegate(mut holder: SDJWTHolder, payloads: Vec<Value>) -> String {
        let forward = if holder.is_delegated() {
            ClaimsToForward::None
        } else {
            ClaimsToForward::All
        };
        holder
            .delegate(
                payloads,
                LINK_AUD.to_owned(),
                LINK_NONCE.to_owned(),
                forward,
                None,
                ChainBindingMode::SdHash,
            )
            .await
            .unwrap()
    }

    /// The chain as a Delegate Holder receives it from the Holder of the SD-JWT.
    async fn delegated(payloads: Vec<Value>) -> String {
        let sd_jwt = issue(COMPACT).await;
        let holder = SDJWTHolder::new(verifier(), Some(signer(HOLDER_KEY)), sd_jwt, COMPACT)
            .await
            .unwrap();
        delegate(holder, payloads).await
    }

    async fn receive(chain: String) -> SDJWTVerifier {
        SDJWTVerifier::verify_delegation(
            verifier(),
            chain,
            Some(LINK_AUD.to_owned()),
            Some(LINK_NONCE.to_owned()),
            COMPACT,
            SDJWTVerifierOptions::default(),
        )
        .await
        .unwrap()
    }

    /// Presents with a final KB-JWT; returns the names in the payloads a Verifier then sees.
    async fn presented_names(mut holder: SDJWTHolder) -> Vec<Value> {
        let (aud, nonce) = (Some(AUD.to_owned()), Some(NONCE.to_owned()));
        let presentation = holder
            .create_presentation(Map::new(), nonce.clone(), aud.clone())
            .await
            .unwrap();
        let options = SDJWTVerifierOptions::default().with_delegation(true);
        let verified =
            SDJWTVerifier::new_with_options(verifier(), presentation, aud, nonce, COMPACT, options)
                .await
                .unwrap();
        let payloads = verified.delegation.unwrap().delegate_payloads;
        payloads
            .iter()
            .map(|link| link[0]["name"].clone())
            .collect()
    }

    #[pollster::test]
    async fn a_received_chain_can_be_presented_and_delegated_further() {
        let received = receive(delegated(vec![bound_payload("a"), bound_payload("b")]).await).await;
        let holder = || {
            let mut holder =
                SDJWTHolder::from_verified(&received, Some(signer(ISSUER_KEY_2))).unwrap();
            assert!(holder.is_delegated());
            assert_eq!(holder.delegation_depth(), 1);
            holder.select_delegate_alternative(1);
            holder
        };
        assert_eq!(presented_names(holder()).await, ["b"]);

        let next = receive(delegate(holder(), vec![bound_payload("c")]).await).await;
        let next = SDJWTHolder::from_verified(&next, Some(signer(ISSUER_KEY_2))).unwrap();
        assert_eq!(next.delegation_depth(), 2);
        assert_eq!(presented_names(next).await, ["b", "c"]);
    }

    #[pollster::test]
    async fn a_chain_verified_as_a_presentation_can_be_held() {
        let chain = delegated(vec![bound_payload("a")]).await;
        let options = SDJWTVerifierOptions::default().with_delegation(true);
        let verified =
            SDJWTVerifier::new_with_options(verifier(), chain, None, None, COMPACT, options)
                .await
                .unwrap();
        let holder = SDJWTHolder::from_verified(&verified, Some(signer(ISSUER_KEY_2))).unwrap();
        assert_eq!(presented_names(holder).await, ["a"]);
    }

    #[pollster::test]
    async fn a_chain_with_a_final_kb_jwt_cannot_be_held() {
        let received = receive(delegated(vec![bound_payload("a")]).await).await;
        let (aud, nonce) = (Some(AUD.to_owned()), Some(NONCE.to_owned()));
        let presentation = SDJWTHolder::from_verified(&received, Some(signer(ISSUER_KEY_2)))
            .unwrap()
            .create_presentation(Map::new(), nonce.clone(), aud.clone())
            .await
            .unwrap();
        for (aud, nonce) in [(aud, nonce), (None, None)] {
            let options = SDJWTVerifierOptions::default().with_delegation(true);
            let chain = presentation.clone();
            let verified =
                SDJWTVerifier::new_with_options(verifier(), chain, aud, nonce, COMPACT, options)
                    .await
                    .unwrap();
            assert_cannot_be_held(&verified);
        }
    }

    #[cfg(feature = "delegate-transaction-data")]
    #[pollster::test]
    async fn the_answer_to_a_transaction_can_be_held() {
        use sd_jwt_rs::{
            DelegateDisclosure, DelegateFormat, DelegateTransactionData,
            DelegateTransactionRequest, TransactionHashing,
        };
        let transaction = DelegateTransactionData::new(
            vec!["car".to_owned()],
            DelegateFormat::DsdJwtKb,
            DelegateDisclosure::new(bound_payload("a")).unwrap(),
        )
        .unwrap();
        let request = DelegateTransactionRequest {
            credential_id: "car".to_owned(),
            transactions: vec![transaction.encode().unwrap()],
            transaction_hashing: TransactionHashing::OpenId4Vp,
        };
        let sd_jwt = issue(COMPACT).await;
        let chain = SDJWTHolder::new(verifier(), Some(signer(HOLDER_KEY)), sd_jwt, COMPACT)
            .await
            .unwrap()
            .delegate_from_transaction_data(
                &request,
                LINK_AUD.to_owned(),
                LINK_NONCE.to_owned(),
                Default::default(),
            )
            .await
            .unwrap();
        let answer = SDJWTVerifier::verify_delegation_from_transaction_data(
            verifier(),
            chain,
            LINK_AUD.to_owned(),
            LINK_NONCE.to_owned(),
            &request,
            SDJWTVerifierOptions::default(),
        )
        .await
        .unwrap();
        let holder = SDJWTHolder::from_verified(&answer, Some(signer(ISSUER_KEY_2))).unwrap();
        assert_eq!(presented_names(holder).await, ["a"]);
    }
}

#[cfg(feature = "sync")]
#[test]
fn sync_holder_from_verified() {
    use sd_jwt_rs::sync;

    let builtin = || {
        let algs = &[DEFAULT_SIGNING_ALG];
        let key = DecodingKey::from_ec_pem(ISSUER_PUBLIC_KEY.as_bytes()).unwrap();
        SDJWTSignatureVerifierBuiltin::new(algs, Some(algs))
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(key, DEFAULT_SIGNING_ALG))
            .unwrap()
    };
    let key = EncodingKey::from_ec_pem(HOLDER_KEY.as_bytes()).unwrap();
    let holder_signer =
        SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(key, DEFAULT_SIGNING_ALG)).unwrap();
    let sd_jwt = pollster::block_on(issue(COMPACT));

    let verified =
        sync::SDJWTVerifier::new(Box::new(builtin()), sd_jwt, None, None, COMPACT).unwrap();
    let presentation = sync::SDJWTHolder::from_verified(&verified, Some(Box::new(holder_signer)))
        .unwrap()
        .create_presentation(
            as_map(json!({"name": true})),
            Some(NONCE.to_owned()),
            Some(AUD.to_owned()),
        )
        .unwrap();
    let (aud, nonce) = (Some(AUD.to_owned()), Some(NONCE.to_owned()));
    let presented =
        sync::SDJWTVerifier::new(Box::new(builtin()), presentation, aud, nonce, COMPACT).unwrap();
    assert_eq!(presented.verified_claims["name"], "Erika");
}
