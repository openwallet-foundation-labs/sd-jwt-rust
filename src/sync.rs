// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! The synchronous API, for signers and signature verifiers that do not wait.

use crate::crypto_provider::{
    SDJWTKeyRequest, SDJWTSignatureRole, SDJWTSignatureVerifierBuiltin, SDJWTSignerBuiltin,
    SDJWTSignerHeader,
};
use crate::digest::SDJWTDigestAlgorithm;
use crate::error::{Error, Result};
use crate::issuer::ClaimsForSelectiveDisclosureStrategy;
use crate::utils::{MaybeSend, MaybeSync};
use crate::verifier::SDJWTVerifierOptions;
#[cfg(feature = "delegate")]
use crate::ChainBindingMode;
use crate::{SDJWTSerializationFormat, SDJWTSignaturePolicy};
use async_trait::async_trait;
use jsonwebtoken::jwk::Jwk;
use serde_json::{Map, Value};
#[cfg(feature = "delegate")]
use std::collections::HashSet;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

/// Signs JWSs with one key, synchronously. See [crate::SDJWTSigner].
pub trait SDJWTSigner: MaybeSend + MaybeSync {
    /// See [crate::SDJWTSigner::header].
    fn header(&self) -> Result<SDJWTSignerHeader>;
    /// Sign `message` with this signer's key.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>>;
}

/// Verifies JWS signatures, synchronously. See [crate::SDJWTSignatureVerifier].
pub trait SDJWTSignatureVerifier: MaybeSend + MaybeSync {
    /// See [crate::SDJWTSignatureVerifier::allowed_algs].
    fn allowed_algs(&self, role: SDJWTSignatureRole) -> Result<Vec<String>>;
    /// Verify `signature` over `message` for the signer `request` describes.
    /// Return [Error::SignatureVerificationFailed] with `request.role.into()` when the signature does not verify.
    fn verify(&self, message: &[u8], signature: &[u8], request: &SDJWTKeyRequest) -> Result<()>;
}

/// Forwards the synchronous traits through a smart pointer.
macro_rules! forward_sync_providers {
    ($pointer:ident) => {
        impl<T: SDJWTSigner + ?Sized> SDJWTSigner for $pointer<T> {
            fn header(&self) -> Result<SDJWTSignerHeader> {
                (**self).header()
            }

            fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
                (**self).sign(message)
            }
        }

        impl<T: SDJWTSignatureVerifier + ?Sized> SDJWTSignatureVerifier for $pointer<T> {
            fn allowed_algs(&self, role: SDJWTSignatureRole) -> Result<Vec<String>> {
                (**self).allowed_algs(role)
            }

            fn verify(
                &self,
                message: &[u8],
                signature: &[u8],
                request: &SDJWTKeyRequest,
            ) -> Result<()> {
                (**self).verify(message, signature, request)
            }
        }
    };
}

forward_sync_providers!(Box);
forward_sync_providers!(Arc);

impl SDJWTSigner for SDJWTSignerBuiltin {
    fn header(&self) -> Result<SDJWTSignerHeader> {
        Ok(self.signer_header())
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.sign_message(message)
    }
}

impl SDJWTSignatureVerifier for SDJWTSignatureVerifierBuiltin {
    fn allowed_algs(&self, role: SDJWTSignatureRole) -> Result<Vec<String>> {
        self.allowed_algs_for(role)
    }

    fn verify(&self, message: &[u8], signature: &[u8], request: &SDJWTKeyRequest) -> Result<()> {
        self.verify_signature(message, signature, request)
    }
}

/// Lets a synchronous signer or signature verifier be used with the async API.
pub struct AsAsync<T>(pub T);

#[cfg_attr(not(all(target_arch = "wasm32", target_os = "unknown")), async_trait)]
#[cfg_attr(all(target_arch = "wasm32", target_os = "unknown"), async_trait(?Send))]
impl<T: SDJWTSigner> crate::SDJWTSigner for AsAsync<T> {
    fn header(&self) -> Result<SDJWTSignerHeader> {
        self.0.header()
    }

    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.0.sign(message)
    }
}

#[cfg_attr(not(all(target_arch = "wasm32", target_os = "unknown")), async_trait)]
#[cfg_attr(all(target_arch = "wasm32", target_os = "unknown"), async_trait(?Send))]
impl<T: SDJWTSignatureVerifier> crate::SDJWTSignatureVerifier for AsAsync<T> {
    fn allowed_algs(&self, role: SDJWTSignatureRole) -> Result<Vec<String>> {
        self.0.allowed_algs(role)
    }

    async fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        request: &SDJWTKeyRequest,
    ) -> Result<()> {
        self.0.verify(message, signature, request)
    }
}

/// Runs a future that never suspends.
pub(crate) fn run_ready<F: Future>(future: F) -> Result<F::Output> {
    let mut context = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut context) {
        Poll::Ready(output) => Ok(output),
        Poll::Pending => Err(Error::InvalidState(
            "A synchronous provider suspended".to_string(),
        )),
    }
}

fn async_signer(signer: Box<dyn SDJWTSigner>) -> Box<dyn crate::SDJWTSigner> {
    Box::new(AsAsync(signer))
}

fn async_verifier(
    signature_verifier: Box<dyn SDJWTSignatureVerifier>,
) -> Box<dyn crate::SDJWTSignatureVerifier> {
    Box::new(AsAsync(signature_verifier))
}

/// [crate::SDJWTIssuer] for a synchronous signer.
pub struct SDJWTIssuer(crate::SDJWTIssuer);

impl SDJWTIssuer {
    /// See [crate::SDJWTIssuer::new].
    pub fn new(signer: Box<dyn SDJWTSigner>) -> Self {
        Self(crate::SDJWTIssuer::new(async_signer(signer)))
    }

    /// See [crate::SDJWTIssuer::with_typ].
    pub fn with_typ(self, typ: &str) -> Self {
        Self(self.0.with_typ(typ))
    }

    /// See [crate::SDJWTIssuer::with_digest_algorithm].
    pub fn with_digest_algorithm(self, digest_algorithm: SDJWTDigestAlgorithm) -> Self {
        Self(self.0.with_digest_algorithm(digest_algorithm))
    }

    /// See [crate::SDJWTIssuer::with_selectively_disclosable_iat].
    pub fn with_selectively_disclosable_iat(self) -> Self {
        Self(self.0.with_selectively_disclosable_iat())
    }

    /// See [crate::SDJWTIssuer::issue_sd_jwt].
    pub fn issue_sd_jwt(
        &mut self,
        user_claims: Value,
        sd_strategy: ClaimsForSelectiveDisclosureStrategy,
        holder_key: Option<Jwk>,
        add_decoy_claims: bool,
        serialization_format: SDJWTSerializationFormat,
    ) -> Result<String> {
        run_ready(self.0.issue_sd_jwt(
            user_claims,
            sd_strategy,
            holder_key,
            add_decoy_claims,
            serialization_format,
        ))?
    }

    /// See [crate::SDJWTIssuer::add_signature].
    pub fn add_signature(&self, general_json_sd_jwt: &str) -> Result<String> {
        run_ready(self.0.add_signature(general_json_sd_jwt))?
    }
}

/// [crate::SDJWTHolder] for a synchronous signature verifier and signer.
pub struct SDJWTHolder(crate::SDJWTHolder);

impl SDJWTHolder {
    /// See [crate::SDJWTHolder::new].
    pub fn new(
        signature_verifier: Box<dyn SDJWTSignatureVerifier>,
        key_binding_signer: Option<Box<dyn SDJWTSigner>>,
        sd_jwt_with_disclosures: String,
        serialization_format: SDJWTSerializationFormat,
    ) -> Result<Self> {
        Self::new_with_policy(
            signature_verifier,
            key_binding_signer,
            sd_jwt_with_disclosures,
            serialization_format,
            SDJWTSignaturePolicy::All,
        )
    }

    /// See [crate::SDJWTHolder::new_with_policy].
    pub fn new_with_policy(
        signature_verifier: Box<dyn SDJWTSignatureVerifier>,
        key_binding_signer: Option<Box<dyn SDJWTSigner>>,
        sd_jwt_with_disclosures: String,
        serialization_format: SDJWTSerializationFormat,
        signature_policy: SDJWTSignaturePolicy,
    ) -> Result<Self> {
        run_ready(crate::SDJWTHolder::new_with_policy(
            async_verifier(signature_verifier),
            key_binding_signer.map(async_signer),
            sd_jwt_with_disclosures,
            serialization_format,
            signature_policy,
        ))?
        .map(Self)
    }

    /// See [crate::SDJWTHolder::new_unverified].
    pub fn new_unverified(
        sd_jwt_with_disclosures: String,
        serialization_format: SDJWTSerializationFormat,
    ) -> Result<Self> {
        crate::SDJWTHolder::new_unverified(sd_jwt_with_disclosures, serialization_format).map(Self)
    }

    /// See [crate::SDJWTHolder::from_verified].
    pub fn from_verified(
        verified: &SDJWTVerifier,
        key_binding_signer: Option<Box<dyn SDJWTSigner>>,
    ) -> Result<Self> {
        let signer = key_binding_signer.map(async_signer);
        crate::SDJWTHolder::from_engine(verified.engine.clone(), None, signer)?
            .finish_build_unverified()
            .map(Self)
    }

    /// See [crate::SDJWTHolder::create_presentation].
    pub fn create_presentation(
        &mut self,
        claims_to_disclose: Map<String, Value>,
        nonce: Option<String>,
        aud: Option<String>,
    ) -> Result<String> {
        run_ready(self.0.create_presentation(claims_to_disclose, nonce, aud))?
    }

    /// See [crate::SDJWTHolder::create_presentation_with_kb_claims].
    pub fn create_presentation_with_kb_claims(
        &mut self,
        claims_to_disclose: Map<String, Value>,
        nonce: String,
        aud: String,
        kb_claims: Map<String, Value>,
    ) -> Result<String> {
        run_ready(self.0.create_presentation_with_kb_claims(
            claims_to_disclose,
            nonce,
            aud,
            kb_claims,
        ))?
    }
}

#[cfg(feature = "delegate")]
impl SDJWTHolder {
    /// See [crate::SDJWTHolder::is_delegated].
    pub fn is_delegated(&self) -> bool {
        self.0.is_delegated()
    }

    /// See [crate::SDJWTHolder::delegation_depth].
    pub fn delegation_depth(&self) -> usize {
        self.0.delegation_depth()
    }

    /// See [crate::SDJWTHolder::delegate].
    pub fn delegate(
        &mut self,
        delegate_payloads: Vec<Value>,
        aud: String,
        nonce: String,
        claims_to_disclose: crate::ClaimsToForward,
        drop_disclosures: Option<HashSet<String>>,
        binding_mode: ChainBindingMode,
    ) -> Result<String> {
        run_ready(self.0.delegate(
            delegate_payloads,
            aud,
            nonce,
            claims_to_disclose,
            drop_disclosures,
            binding_mode,
        ))?
    }

    /// See [crate::SDJWTHolder::delegate_with_disclosures].
    pub fn delegate_with_disclosures(
        &mut self,
        disclosures: Vec<crate::DelegateDisclosure>,
        aud: String,
        nonce: String,
        options: crate::DelegationOptions,
    ) -> Result<String> {
        run_ready(
            self.0
                .delegate_with_disclosures(disclosures, aud, nonce, options),
        )?
    }

    /// See [crate::SDJWTHolder::delegate_from_transaction_data].
    #[cfg(feature = "delegate-transaction-data")]
    pub fn delegate_from_transaction_data(
        &mut self,
        request: &crate::DelegateTransactionRequest,
        aud: String,
        nonce: String,
        options: crate::DelegationOptions,
    ) -> Result<String> {
        run_ready(
            self.0
                .delegate_from_transaction_data(request, aud, nonce, options),
        )?
    }

    /// See [crate::SDJWTHolder::select_delegate_alternative].
    pub fn select_delegate_alternative(&mut self, index: usize) {
        self.0.select_delegate_alternative(index)
    }

    /// See [crate::SDJWTHolder::withhold_disclosures].
    pub fn withhold_disclosures(&mut self, disclosures: std::collections::HashSet<String>) {
        self.0.withhold_disclosures(disclosures)
    }
}

/// [crate::SDJWTVerifier] for a synchronous signature verifier.
#[non_exhaustive]
pub struct SDJWTVerifier {
    /// See [crate::SDJWTVerifier::verified_claims].
    pub verified_claims: Value,
    /// See [crate::SDJWTVerifier::delegation].
    #[cfg(feature = "delegate")]
    pub delegation: Option<crate::SDJWTVerifiedDelegation>,
    /// See [crate::SDJWTVerifier::key_binding_claims].
    pub key_binding_claims: Option<Map<String, Value>>,
    engine: crate::SDJWTCommon,
}

impl SDJWTVerifier {
    fn from_inner(inner: crate::SDJWTVerifier) -> Self {
        Self {
            verified_claims: inner.verified_claims,
            #[cfg(feature = "delegate")]
            delegation: inner.delegation,
            key_binding_claims: inner.key_binding_claims,
            engine: inner.sd_jwt_engine,
        }
    }
}

#[cfg(feature = "delegate")]
impl SDJWTVerifier {
    /// See [crate::SDJWTVerifier::verify_delegation_from_transaction_data].
    #[cfg(feature = "delegate-transaction-data")]
    pub fn verify_delegation_from_transaction_data(
        signature_verifier: Box<dyn SDJWTSignatureVerifier>,
        dsd_jwt: String,
        expected_aud: String,
        expected_nonce: String,
        request: &crate::DelegateTransactionRequest,
        options: SDJWTVerifierOptions,
    ) -> Result<Self> {
        run_ready(
            crate::SDJWTVerifier::verify_delegation_from_transaction_data(
                async_verifier(signature_verifier),
                dsd_jwt,
                expected_aud,
                expected_nonce,
                request,
                options,
            ),
        )?
        .map(Self::from_inner)
    }

    /// See [crate::SDJWTVerifier::verify_delegation].
    pub fn verify_delegation(
        signature_verifier: Box<dyn SDJWTSignatureVerifier>,
        dsd_jwt: String,
        expected_aud: Option<String>,
        expected_nonce: Option<String>,
        serialization_format: SDJWTSerializationFormat,
        options: SDJWTVerifierOptions,
    ) -> Result<Self> {
        run_ready(crate::SDJWTVerifier::verify_delegation(
            async_verifier(signature_verifier),
            dsd_jwt,
            expected_aud,
            expected_nonce,
            serialization_format,
            options,
        ))?
        .map(Self::from_inner)
    }
}

impl SDJWTVerifier {
    /// See [crate::SDJWTVerifier::new].
    pub fn new(
        signature_verifier: Box<dyn SDJWTSignatureVerifier>,
        sd_jwt_presentation: String,
        expected_aud: Option<String>,
        expected_nonce: Option<String>,
        serialization_format: SDJWTSerializationFormat,
    ) -> Result<Self> {
        Self::new_with_options(
            signature_verifier,
            sd_jwt_presentation,
            expected_aud,
            expected_nonce,
            serialization_format,
            SDJWTVerifierOptions::default(),
        )
    }

    /// See [crate::SDJWTVerifier::new_with_options].
    pub fn new_with_options(
        signature_verifier: Box<dyn SDJWTSignatureVerifier>,
        sd_jwt_presentation: String,
        expected_aud: Option<String>,
        expected_nonce: Option<String>,
        serialization_format: SDJWTSerializationFormat,
        options: SDJWTVerifierOptions,
    ) -> Result<Self> {
        let inner = run_ready(crate::SDJWTVerifier::new_with_options(
            async_verifier(signature_verifier),
            sd_jwt_presentation,
            expected_aud,
            expected_nonce,
            serialization_format,
            options,
        ))??;
        Ok(Self::from_inner(inner))
    }
}

#[cfg(test)]
mod tests {
    use super::run_ready;
    use crate::error::Error;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    #[test]
    fn run_ready_returns_the_output_of_a_ready_future() {
        assert_eq!(run_ready(async { 7 }).unwrap(), 7);
    }

    /// Never completes, counting how often it is polled.
    struct Suspended<'a>(&'a AtomicUsize);

    impl Future for Suspended<'_> {
        type Output = ();

        fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Poll::Pending
        }
    }

    #[test]
    fn run_ready_reports_a_future_that_suspends() {
        let polls = AtomicUsize::new(0);

        let result = run_ready(Suspended(&polls));

        assert!(matches!(result, Err(Error::InvalidState(_))));
        assert_eq!(polls.load(Ordering::SeqCst), 1);
    }
}
