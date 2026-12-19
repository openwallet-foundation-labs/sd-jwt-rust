// Copyright (c) 2024 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

use crate::error::Error;
use crate::error::Result;
use crate::{SDJWTSerializationFormat, SDJWTSignaturePolicy};
use log::debug;
use serde_json::{Map, Value};
#[cfg(feature = "delegate")]
use std::collections::HashSet;
use std::ops::Add;
use std::option::Option;
use std::string::String;
use std::time::Duration;
use std::vec::Vec;

use crate::crypto_provider::{SDJWTKeyRequest, SDJWTSignatureRole, SDJWTSignatureVerifier};
use crate::utils::{now_seconds, numeric_date};
#[cfg(feature = "delegate")]
use crate::{
    delegate::{self, DelegationChain},
    ProtectedHeader, SDJWTDigestAlgorithm, CLOCK_SKEW_LEEWAY_SECONDS, ISSUER_JWT_HASH_KEY,
    KB_SD_JWT_KB_TYP_HEADER, KB_SD_JWT_TYP_HEADER,
};
use crate::{
    SDJWTCommon, CNF_KEY, COMBINED_SERIALIZATION_FORMAT_SEPARATOR, DIGEST_ALG_KEY, JWK_KEY,
    KB_DIGEST_KEY, KB_JWT_TYP_HEADER, SD_DIGESTS_KEY, SD_LIST_PREFIX,
};
#[cfg(feature = "delegate")]
use jsonwebtoken::jwk::Jwk;

/// RFC 7519 `aud` matching: the token's `aud` may be a single string or an
/// array of strings, and matches when `expected` is that string or a member.
fn aud_matches(aud: Option<&Value>, expected: &str) -> bool {
    match aud {
        Some(Value::String(s)) => s == expected,
        Some(Value::Array(items)) => items.iter().any(|item| item.as_str() == Some(expected)),
        _ => false,
    }
}

/// How far a Key Binding JWT's `iat` may be from the Verifier's clock.
/// RFC 9901 §7.3 step 5e requires the creation time to be within an
/// acceptable window and does not define one. Both bounds are inclusive and
/// work in whole seconds.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KbJwtIatWindow {
    /// The oldest `iat` accepted, as an age.
    pub max_age: Duration,
    /// How far ahead of the Verifier's clock `iat` may be.
    pub max_future_skew: Duration,
}

impl KbJwtIatWindow {
    pub fn new(max_age: Duration, max_future_skew: Duration) -> Self {
        Self {
            max_age,
            max_future_skew,
        }
    }
}

impl Default for KbJwtIatWindow {
    /// At most 5 minutes old and at most 60 seconds in the future.
    fn default() -> Self {
        Self {
            max_age: Duration::from_secs(300),
            max_future_skew: Duration::from_secs(crate::CLOCK_SKEW_LEEWAY_SECONDS),
        }
    }
}

/// Verification settings beyond the presentation itself, for
/// [SDJWTVerifier::new_with_options]. The default is what
/// [SDJWTVerifier::new] applies.
#[non_exhaustive]
#[derive(Clone, Debug, Default)]
pub struct SDJWTVerifierOptions {
    /// Which Issuer signatures of a multi-signature (General JSON) SD-JWT
    /// must verify.
    pub signature_policy: SDJWTSignaturePolicy,
    /// The acceptable window for the Key Binding JWT's `iat`.
    pub kb_iat_window: KbJwtIatWindow,
    /// Root claims the processed Issuer payload must contain (RFC 9901 §9.7);
    /// Delegate Payloads are not covered.
    pub required_claims: Vec<String>,
    /// Whether a Delegate SD-JWT is verified as a chain; when `false` (the default) it is rejected.
    #[cfg(feature = "delegate")]
    pub accept_delegation: bool,
}

impl SDJWTVerifierOptions {
    pub fn with_signature_policy(mut self, signature_policy: SDJWTSignaturePolicy) -> Self {
        self.signature_policy = signature_policy;
        self
    }

    pub fn with_kb_iat_window(mut self, kb_iat_window: KbJwtIatWindow) -> Self {
        self.kb_iat_window = kb_iat_window;
        self
    }

    /// Reject a presentation whose processed payload lacks any of these root
    /// claims, whether it was never there or its Disclosure was withheld.
    pub fn with_required_claims(mut self, required_claims: &[&str]) -> Self {
        self.required_claims = required_claims
            .iter()
            .map(|&claim| claim.to_owned())
            .collect();
        self
    }

    /// Accept a Delegate SD-JWT, whose Delegate Payloads and bound keys are then in `delegation`.
    #[cfg(feature = "delegate")]
    pub fn with_delegation(mut self, accept: bool) -> Self {
        self.accept_delegation = accept;
        self
    }
}

/// RFC 9901 §7.3 step 5e: the Key Binding JWT's creation time must be within
/// the Verifier's acceptable window around `now`.
fn check_kb_jwt_iat(iat: f64, now: u64, window: &KbJwtIatWindow) -> Result<()> {
    let latest = now.saturating_add(window.max_future_skew.as_secs());
    if iat > latest as f64 {
        return Err(Error::InvalidInput(
            "Key Binding JWT `iat` is in the future".to_string(),
        ));
    }
    let earliest = now.saturating_sub(window.max_age.as_secs());
    if iat < earliest as f64 {
        return Err(Error::InvalidInput(
            "Key Binding JWT `iat` is too old".to_string(),
        ));
    }
    Ok(())
}

/// What a verified delegation chain contained; the Delegate Payloads are not merged into `verified_claims`.
#[cfg(feature = "delegate")]
#[non_exhaustive]
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SDJWTVerifiedDelegation {
    /// One entry per link, in order: its disclosed Delegate Payload alternative(s); only the last may have several.
    pub delegate_payloads: Vec<Vec<Map<String, Value>>>,
    /// One entry per link, aligned with `delegate_payloads`: the key(s) its resolved alternative(s) bind, empty for a terminal link.
    pub cnfs: Vec<Vec<Jwk>>,
}

pub struct SDJWTVerifier {
    sd_jwt_engine: SDJWTCommon,

    sd_jwt_payload: Map<String, Value>,
    holder_public_key_payload: Option<Map<String, Value>>,
    duplicate_hash_check: Vec<String>,
    /// The Issuer's disclosed claims; for a chain, `cnf` here is the original Holder's key, not the presenter's, and what each Delegate Holder was delegated is in `delegation`.
    pub verified_claims: Value,
    /// The verified chain when the input was a Delegate SD-JWT, `None` otherwise.
    #[cfg(feature = "delegate")]
    pub delegation: Option<SDJWTVerifiedDelegation>,

    signature_verifier: Box<dyn SDJWTSignatureVerifier>,
}

/// A Key Binding JWT to check, the key it must be signed with, and what it must contain.
struct KeyBindingCheck<'a> {
    key_binding_jwt: &'a str,
    jwk_json: String,
    sd_hash: String,
    expected_aud: String,
    expected_nonce: String,
    kb_iat_window: &'a KbJwtIatWindow,
    /// Also pass the JWT header's key parameters to the signature verifier.
    header_key_hints: bool,
}

impl SDJWTVerifier {
    /// Create a new SDJWTVerifier instance.
    ///
    /// # Arguments
    /// * `signature_verifier` - Verifies the Issuer and Key Binding signatures; key selection and trust are its responsibility, see [SDJWTKeyRequest].
    /// * `sd_jwt_presentation` - The SD-JWT presentation to verify.
    /// * `expected_aud` - The expected audience of the SD-JWT.
    /// * `expected_nonce` - The expected nonce of the SD-JWT.
    /// * `serialization_format` - The serialization format of the SD-JWT, see [SDJWTSerializationFormat].
    ///
    /// # Returns
    /// * `SDJWTVerifier` - The SDJWTVerifier instance. The verified claims can be accessed via the `verified_claims` property.
    ///
    /// Every Issuer signature present must verify, so for a multi-signature
    /// (General JSON) SD-JWT the signature verifier must know every signer's key;
    /// use [SDJWTVerifier::new_with_options] to accept fewer.
    ///
    /// Without `expected_aud`/`expected_nonce`, a final KB-JWT, if present, is not verified, for chains as for a plain SD-JWT+KB.
    pub async fn new(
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
        .await
    }

    /// Like [SDJWTVerifier::new], with explicit [SDJWTVerifierOptions]: the
    /// Issuer-signature policy and the acceptable window for the Key Binding
    /// JWT's `iat`.
    ///
    /// # Arguments
    /// * `options` - Verification settings, see [SDJWTVerifierOptions].
    ///
    /// The other arguments are those of [SDJWTVerifier::new].
    ///
    /// With the `delegate` feature and `SDJWTVerifierOptions::with_delegation(true)`,
    /// a Compact Delegate SD-JWT is verified as a chain (without it, it is
    /// rejected): every link, exactly one Delegate Payload alternative per link,
    /// and, when `expected_aud`/`expected_nonce` are given, the final KB-JWT,
    /// which is then required. The Delegate Payloads are in `delegation`;
    /// `verified_claims` holds the Issuer's claims only.
    pub async fn new_with_options(
        signature_verifier: Box<dyn SDJWTSignatureVerifier>,
        sd_jwt_presentation: String,
        expected_aud: Option<String>,
        expected_nonce: Option<String>,
        serialization_format: SDJWTSerializationFormat,
        options: SDJWTVerifierOptions,
    ) -> Result<Self> {
        Self::require_aud_nonce_pair(&expected_aud, &expected_nonce)?;
        let mut verifier = Self::parse(
            signature_verifier,
            sd_jwt_presentation,
            serialization_format,
        )?;
        let key_binding = expected_aud.zip(expected_nonce);
        #[cfg(feature = "delegate")]
        if let Some(chain) = verifier.sd_jwt_engine.delegation_chain.take() {
            if !options.accept_delegation {
                return Err(Error::InvalidInput(
                    "Delegate SD-JWT is not accepted; enable it in SDJWTVerifierOptions"
                        .to_string(),
                ));
            }
            verifier
                .verify_chain(&chain, false, key_binding, &options)
                .await?;
            return Ok(verifier);
        }
        verifier.verify_issuer_component(&options).await?;
        if let Some((expected_aud, expected_nonce)) = key_binding {
            verifier
                .verify_key_binding_jwt(expected_aud, expected_nonce, &options.kb_iat_window)
                .await?;
        }

        Ok(verifier)
    }

    /// Validates a delegation chain a Delegate Holder received, before it
    /// narrows the last link to one alternative or delegates further.
    ///
    /// Every link is verified as by [SDJWTVerifier::new_with_options], but the
    /// last link may still disclose several Delegate Payload alternatives;
    /// every earlier link must disclose exactly one.
    /// `expected_aud`/`expected_nonce` (both or neither) are compared with the
    /// last link's `aud` and `nonce`. Input that is not a chain, or that ends
    /// in a KB-JWT, is rejected. `verified_claims` holds the Issuer's claims
    /// only; the Delegate Payloads are in `delegation`.
    #[cfg(feature = "delegate")]
    pub async fn verify_delegation(
        signature_verifier: Box<dyn SDJWTSignatureVerifier>,
        dsd_jwt: String,
        expected_aud: Option<String>,
        expected_nonce: Option<String>,
        serialization_format: SDJWTSerializationFormat,
        options: SDJWTVerifierOptions,
    ) -> Result<Self> {
        Self::receive_chain(
            signature_verifier,
            dsd_jwt,
            expected_aud,
            expected_nonce,
            serialization_format,
            options,
        )
        .await
        .map(|(verified, _)| verified)
    }

    /// Verify a compact delegation and match its final link to the original request.
    #[cfg(feature = "delegate-transaction-data")]
    pub async fn verify_delegation_from_transaction_data(
        signature_verifier: Box<dyn SDJWTSignatureVerifier>,
        dsd_jwt: String,
        expected_aud: String,
        expected_nonce: String,
        request: &crate::DelegateTransactionRequest,
        options: SDJWTVerifierOptions,
    ) -> Result<Self> {
        if expected_aud.is_empty() || expected_nonce.is_empty() {
            return Err(Error::InvalidInput(
                "Expected a delegation audience and nonce".into(),
            ));
        }
        let (verified, chain) = Self::receive_chain(
            signature_verifier,
            dsd_jwt,
            Some(expected_aud),
            Some(expected_nonce),
            SDJWTSerializationFormat::Compact,
            options,
        )
        .await?;
        request.check_link(
            chain
                .links
                .last()
                .ok_or_else(|| Error::InvalidInput("Missing delegation link".into()))?,
        )?;
        Ok(verified)
    }

    #[cfg(feature = "delegate")]
    async fn receive_chain(
        signature_verifier: Box<dyn SDJWTSignatureVerifier>,
        dsd_jwt: String,
        expected_aud: Option<String>,
        expected_nonce: Option<String>,
        serialization_format: SDJWTSerializationFormat,
        options: SDJWTVerifierOptions,
    ) -> Result<(Self, DelegationChain)> {
        Self::require_aud_nonce_pair(&expected_aud, &expected_nonce)?;
        if serialization_format != SDJWTSerializationFormat::Compact {
            return Err(Error::InvalidInput(
                delegate::JSON_CHAIN_UNSUPPORTED.to_string(),
            ));
        }
        let mut verifier = Self::parse(signature_verifier, dsd_jwt, serialization_format)?;
        let chain = verifier
            .sd_jwt_engine
            .delegation_chain
            .take()
            .ok_or_else(|| Error::InvalidInput("Not a Delegate SD-JWT".to_string()))?;
        if chain.trailing_kb_jwt.is_some() {
            return Err(Error::InvalidInput(
                "A received delegation must not end with a Key Binding JWT".to_string(),
            ));
        }
        verifier
            .verify_chain(&chain, true, expected_aud.zip(expected_nonce), &options)
            .await?;
        Ok((verifier, chain))
    }

    fn require_aud_nonce_pair(
        expected_aud: &Option<String>,
        expected_nonce: &Option<String>,
    ) -> Result<()> {
        if expected_aud.is_some() != expected_nonce.is_some() {
            return Err(Error::InvalidInput(
                "Either both expected_aud and expected_nonce must be provided or both must be None"
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn parse(
        signature_verifier: Box<dyn SDJWTSignatureVerifier>,
        input: String,
        serialization_format: SDJWTSerializationFormat,
    ) -> Result<Self> {
        let mut verifier = SDJWTVerifier {
            sd_jwt_payload: serde_json::Map::new(),
            holder_public_key_payload: None,
            duplicate_hash_check: Vec::new(),
            signature_verifier,
            sd_jwt_engine: SDJWTCommon {
                serialization_format,
                ..Default::default()
            },
            verified_claims: Value::Null,
            #[cfg(feature = "delegate")]
            delegation: None,
        };
        verifier.sd_jwt_engine.parse_sd_jwt(input)?;
        Ok(verifier)
    }

    /// Verifies the Issuer-signed JWT and unpacks it with the parsed Disclosures.
    async fn verify_issuer_component(&mut self, options: &SDJWTVerifierOptions) -> Result<()> {
        self.sd_jwt_payload = self
            .sd_jwt_engine
            .process_issuer_jwt(self.signature_verifier.as_ref(), options.signature_policy)
            .await?;
        self.sd_jwt_engine
            .set_digest_algorithm(&self.sd_jwt_payload)?;
        self.sd_jwt_engine.create_hash_mappings()?;
        self.holder_public_key_payload = self
            .sd_jwt_payload
            .get(CNF_KEY)
            .and_then(Value::as_object)
            .cloned();
        self.verified_claims = self.extract_sd_claims()?;
        self.check_processed_payload(&options.required_claims)
    }

    /// Verifies the Issuer component and every link of `chain`; `open` allows several alternatives per link.
    #[cfg(feature = "delegate")]
    async fn verify_chain(
        &mut self,
        chain: &DelegationChain,
        open: bool,
        key_binding: Option<(String, String)>,
        options: &SDJWTVerifierOptions,
    ) -> Result<()> {
        self.verify_issuer_component(options).await?;

        let now = now_seconds()?;
        let mut preceding = PrecedingComponent {
            jwt: &chain.issuer_jwt,
            disclosures: &chain.issuer_disclosures,
            algorithm: self.sd_jwt_engine.digest_algorithm,
            keys: self
                .holder_public_key_payload
                .as_ref()
                .and_then(|cnf| cnf.get(JWK_KEY))
                .map(|jwk| vec![jwk.to_string()])
                .unwrap_or_default(),
        };
        let mut delegation = SDJWTVerifiedDelegation::default();
        // A digest may appear in one component only.
        let mut seen_digests: HashSet<String> = self.duplicate_hash_check.iter().cloned().collect();
        let mut last_claims = Map::new();
        for (n, link) in chain.links.iter().enumerate() {
            let terminal_allowed = n + 1 == chain.links.len() && chain.trailing_kb_jwt.is_none();
            let (header, claims) = self
                .verify_link_signature(n, &link.jwt, &preceding.keys)
                .await?;
            let delegable = check_link_typ(n, header.typ(), terminal_allowed)?;
            let algorithm = delegate::component_digest_algorithm(&claims)?;
            check_link_claims(n, &claims, now)?;
            check_link_binding(n, &claims, &preceding)?;
            let alternatives = delegate::resolve_alternatives(
                n,
                &claims,
                &link.disclosures,
                algorithm,
                open && n + 1 == chain.links.len(),
                &mut seen_digests,
            )?;
            check_chain_validity(n, &claims, now)?;
            for alternative in &alternatives {
                check_chain_validity(n, alternative, now)?;
            }
            let keys = bound_keys(n, delegable, &alternatives)?;

            delegation.delegate_payloads.push(alternatives);
            let (jwks, key_jsons): (Vec<Jwk>, Vec<String>) = keys.into_iter().unzip();
            delegation.cnfs.push(jwks);
            preceding = PrecedingComponent {
                jwt: &link.jwt,
                disclosures: &link.disclosures,
                algorithm,
                keys: key_jsons,
            };
            last_claims = claims;
        }

        if let Some((expected_aud, expected_nonce)) = key_binding {
            if open {
                // A received chain is addressed to its Delegate Holder by the last link.
                if last_claims.get("aud") != Some(&Value::String(expected_aud))
                    || last_claims.get("nonce") != Some(&Value::String(expected_nonce))
                {
                    return Err(Error::InvalidInput(
                        "The last chain link's `aud` or `nonce` is not the expected one"
                            .to_string(),
                    ));
                }
            } else {
                let key_binding_jwt = chain.trailing_kb_jwt.as_deref().ok_or_else(|| {
                    Error::InvalidInput(
                        "Key Binding is expected, but the chain has no final KB-JWT".to_string(),
                    )
                })?;
                let [jwk_json] = preceding.keys.as_slice() else {
                    return Err(Error::InvalidInput(
                        "The last chain link binds no single key for the final KB-JWT".to_string(),
                    ));
                };
                let sd_hash = delegate::compute_sd_hash(
                    preceding.jwt,
                    preceding.disclosures,
                    preceding.algorithm,
                );
                self.check_key_binding_jwt(KeyBindingCheck {
                    key_binding_jwt,
                    jwk_json: jwk_json.clone(),
                    sd_hash,
                    expected_aud,
                    expected_nonce,
                    kb_iat_window: &options.kb_iat_window,
                    header_key_hints: false,
                })
                .await?;
            }
        }

        self.delegation = Some(delegation);
        Ok(())
    }

    /// Verifies a link's signature with a key the preceding component binds; its header selects none.
    #[cfg(feature = "delegate")]
    async fn verify_link_signature(
        &self,
        n: usize,
        jwt: &str,
        keys: &[String],
    ) -> Result<(ProtectedHeader, Map<String, Value>)> {
        let failed = |reason: String| Error::ChainSignatureFailed { link: n, reason };
        let header = SDJWTCommon::parse_protected_header(jwt).map_err(|e| failed(e.to_string()))?;
        if keys.is_empty() {
            return Err(failed("the preceding component binds no key".to_string()));
        }
        let mut reasons = Vec::with_capacity(keys.len());
        for key in keys {
            let request = SDJWTKeyRequest {
                role: SDJWTSignatureRole::KeyBindingJwt,
                iss: None,
                kid: None,
                alg: header.alg().to_owned(),
                x5c: None,
                jwk: Some(key.clone()),
                jku: None,
                x5u: None,
                x5t: None,
                x5t_s256: None,
            };
            match SDJWTCommon::verify_compact_jws(jwt, &request, self.signature_verifier.as_ref())
                .await
            {
                Ok(claims) => return Ok((header, claims)),
                Err(e) => reasons.push(e.to_string()),
            }
        }
        Err(failed(reasons.join("; ")))
    }

    /// RFC 9901 §7.1 step 6 and §9.7, on the payload with the Disclosures applied.
    fn check_processed_payload(&self, required_claims: &[String]) -> Result<()> {
        let claims = self.verified_claims.as_object().ok_or_else(|| {
            Error::InvalidState("processed payload is not a JSON object".to_string())
        })?;
        SDJWTCommon::check_validity_period(claims)?;
        if let Some(missing) = required_claims
            .iter()
            .find(|claim| !claims.contains_key(claim.as_str()))
        {
            return Err(Error::InvalidInput(format!(
                "Required claim `{missing}` is missing"
            )));
        }
        Ok(())
    }

    async fn verify_key_binding_jwt(
        &self,
        expected_aud: String,
        expected_nonce: String,
        kb_iat_window: &KbJwtIatWindow,
    ) -> Result<()> {
        let holder_public_key_payload_jwk = match &self.holder_public_key_payload {
            None => {
                return Err(Error::KeyNotFound(
                    "No holder public key in SD-JWT".to_string(),
                ));
            }
            Some(payload) => {
                if let Some(jwk) = payload.get(JWK_KEY) {
                    jwk.clone()
                } else {
                    return Err(Error::InvalidInput("The holder_public_key_payload is malformed. It doesn't contain the claim jwk".to_string()));
                }
            }
        };
        let jwk_json = serde_json::to_string(&holder_public_key_payload_jwk)
            .map_err(|e| Error::DeserializationError(e.to_string()))?;
        let key_binding_jwt = self
            .sd_jwt_engine
            .unverified_input_key_binding_jwt
            .as_ref()
            .ok_or(Error::InvalidState(
                "Cannot take Key Binding JWK from String".to_string(),
            ))?;
        let sd_hash = self.key_binding_digest_hash()?;
        self.check_key_binding_jwt(KeyBindingCheck {
            key_binding_jwt,
            jwk_json,
            sd_hash,
            expected_aud,
            expected_nonce,
            kb_iat_window,
            header_key_hints: true,
        })
        .await
    }

    /// Checks a Key Binding JWT as `check` describes.
    async fn check_key_binding_jwt(&self, check: KeyBindingCheck<'_>) -> Result<()> {
        let KeyBindingCheck {
            key_binding_jwt,
            jwk_json,
            sd_hash,
            expected_aud,
            expected_nonce,
            kb_iat_window,
            header_key_hints,
        } = check;
        let header = SDJWTCommon::parse_protected_header(key_binding_jwt)?;
        if header.typ() != Some(KB_JWT_TYP_HEADER) {
            return Err(Error::InvalidInput("Invalid header type".to_string()));
        }
        let hint = |value: Option<&str>| value.filter(|_| header_key_hints).map(str::to_owned);
        let request = SDJWTKeyRequest {
            role: SDJWTSignatureRole::KeyBindingJwt,
            iss: None,
            kid: hint(header.kid()),
            alg: header.alg().to_owned(),
            x5c: if header_key_hints {
                header.x5c_der()?
            } else {
                None
            },
            jwk: Some(jwk_json),
            jku: hint(header.jku()),
            x5u: hint(header.x5u()),
            x5t: hint(header.x5t()),
            x5t_s256: hint(header.x5t_s256()),
        };
        let claims = SDJWTCommon::verify_compact_jws(
            key_binding_jwt,
            &request,
            self.signature_verifier.as_ref(),
        )
        .await?;
        SDJWTCommon::check_validity_period(&claims)?;
        if claims.get("nonce") != Some(&Value::String(expected_nonce)) {
            return Err(Error::InvalidInput("Invalid nonce".to_string()));
        }
        if !aud_matches(claims.get("aud"), &expected_aud) {
            return Err(Error::InvalidInput(
                "Invalid audience in KB-JWT".to_string(),
            ));
        }
        // RFC 9901 §4.3 requires `iat` in the KB-JWT, and §7.3 step 5e that
        // the creation time it gives is within an acceptable window.
        let iat = numeric_date(&claims, "iat")?.ok_or_else(|| {
            Error::InvalidInput("Missing required `iat` claim in KB-JWT".to_string())
        })?;
        check_kb_jwt_iat(iat, now_seconds()?, kb_iat_window)?;
        if claims.get(KB_DIGEST_KEY) != Some(&Value::String(sd_hash)) {
            return Err(Error::InvalidInput("Invalid digest in KB-JWT".to_string()));
        }

        Ok(())
    }

    fn key_binding_digest_hash(&self) -> Result<String> {
        let mut combined: Vec<&str> =
            Vec::with_capacity(self.sd_jwt_engine.input_disclosures.len() + 1);
        combined.push(
            self.sd_jwt_engine
                .unverified_sd_jwt
                .as_ref()
                .ok_or(Error::ConversionError("reference".to_string()))?,
        );
        combined.extend(
            self.sd_jwt_engine
                .input_disclosures
                .iter()
                .map(|s| s.as_str()),
        );
        let combined = combined
            .join(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
            .add(COMBINED_SERIALIZATION_FORMAT_SEPARATOR);

        Ok(self
            .sd_jwt_engine
            .digest_algorithm
            .base64_hash(combined.as_bytes()))
    }

    fn extract_sd_claims(&mut self) -> Result<Value> {
        for (key, value) in self.sd_jwt_payload.iter() {
            if key == DIGEST_ALG_KEY {
                continue;
            }
            Self::reject_nested_sd_alg(value)?;
        }

        self.duplicate_hash_check = Vec::new();
        let claims: Value = self.sd_jwt_payload.clone().into_iter().collect();
        let unpacked = DisclosureResolver::new(
            &self.sd_jwt_engine.hash_to_decoded_disclosure,
            &mut self.duplicate_hash_check,
        )
        .resolve(&claims)?;

        // RFC 9901 §7.1 step 5: if any presented Disclosure was not
        // referenced by digest value in the Issuer-signed JWT (directly or
        // recursively via other Disclosures), the SD-JWT MUST be rejected.
        // `duplicate_hash_check` accumulates every digest encountered during
        // the recursive unpack, so any disclosure whose hash is absent from
        // that list is unreferenced.
        for disclosure_hash in self.sd_jwt_engine.hash_to_decoded_disclosure.keys() {
            if !self.duplicate_hash_check.contains(disclosure_hash) {
                return Err(Error::InvalidDisclosure(format!(
                    "Disclosure was not referenced by any digest in the SD-JWT: {}",
                    disclosure_hash
                )));
            }
        }

        Ok(unpacked)
    }

    fn reject_nested_sd_alg(value: &Value) -> Result<()> {
        match value {
            Value::Object(obj) => {
                if obj.contains_key(DIGEST_ALG_KEY) {
                    return Err(Error::DataFieldMismatch(format!(
                        "`{}` is only allowed at the top level of the SD-JWT payload",
                        DIGEST_ALG_KEY
                    )));
                }
                obj.values().try_for_each(Self::reject_nested_sd_alg)
            }
            Value::Array(arr) => arr.iter().try_for_each(Self::reject_nested_sd_alg),
            _ => Ok(()),
        }
    }
}

pub(crate) struct DisclosureResolver<'a> {
    disclosures: &'a std::collections::HashMap<String, Value>,
    duplicate_hash_check: &'a mut Vec<String>,
    delegate_depth: Option<usize>,
}

impl<'a> DisclosureResolver<'a> {
    pub(crate) fn new(
        disclosures: &'a std::collections::HashMap<String, Value>,
        seen: &'a mut Vec<String>,
    ) -> Self {
        Self {
            disclosures,
            duplicate_hash_check: seen,
            delegate_depth: None,
        }
    }

    #[cfg(feature = "delegate")]
    pub(crate) fn resolve_delegate(mut self, payload: &Value) -> Result<Value> {
        self.delegate_depth = Some(0);
        self.resolve(payload)
    }

    pub(crate) fn resolve(&mut self, value: &Value) -> Result<Value> {
        let Some(depth) = self.delegate_depth else {
            return self.unpack_disclosed_claims(value);
        };
        // Bound the combined depth of independently decoded Disclosures.
        if depth >= 128 {
            return Err(Error::InvalidDisclosure(
                "Delegate Payload nesting limit exceeded".into(),
            ));
        }
        if value.get(DIGEST_ALG_KEY).is_some() {
            return Err(Error::InvalidDisclosure("Nested `_sd_alg`".into()));
        }
        if value.get(SD_DIGESTS_KEY).is_some_and(|sd| !sd.is_array()) {
            return Err(Error::InvalidDisclosure("`_sd` must be an array".into()));
        }
        self.delegate_depth = Some(depth + 1);
        let result = self.unpack_disclosed_claims(value);
        self.delegate_depth = Some(depth);
        result
    }

    fn unpack_disclosed_claims(&mut self, sd_jwt_claims: &Value) -> Result<Value> {
        match sd_jwt_claims {
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                Ok(sd_jwt_claims.to_owned())
            }
            Value::Array(arr) => self.unpack_disclosed_claims_in_array(arr),
            Value::Object(obj) => self.unpack_disclosed_claims_in_object(obj),
        }
    }

    fn unpack_disclosed_claims_in_array(&mut self, arr: &Vec<Value>) -> Result<Value> {
        let mut claims = vec![];
        for value in arr {
            match value {
                // case for SD objects in arrays
                Value::Object(obj) if obj.contains_key(SD_LIST_PREFIX) => {
                    if obj.len() > 1 {
                        return Err(Error::InvalidDisclosure(
                            "Disclosed claim object in an array must contain only one key"
                                .to_string(),
                        ));
                    }

                    let digest = obj.get(SD_LIST_PREFIX).unwrap();
                    let disclosed_claim = self.unpack_from_digest(digest)?;
                    if let Some(disclosed_claim) = disclosed_claim {
                        claims.push(disclosed_claim);
                    }
                }
                _ => {
                    let claim = self.resolve(value)?;
                    claims.push(claim);
                }
            }
        }
        Ok(Value::Array(claims))
    }

    fn unpack_disclosed_claims_in_object(
        &mut self,
        nested_sd_jwt_claims: &Map<String, Value>,
    ) -> Result<Value> {
        let mut disclosed_claims: Map<String, Value> = serde_json::Map::new();

        for (key, value) in nested_sd_jwt_claims {
            if key != SD_DIGESTS_KEY && key != DIGEST_ALG_KEY {
                disclosed_claims.insert(key.to_owned(), self.resolve(value)?);
            }
        }

        if let Some(Value::Array(digest_of_disclosures)) = nested_sd_jwt_claims.get(SD_DIGESTS_KEY)
        {
            self.unpack_from_digests(&mut disclosed_claims, digest_of_disclosures)?;
        }

        Ok(Value::Object(disclosed_claims))
    }

    fn unpack_from_digests(
        &mut self,
        pre_output: &mut Map<String, Value>,
        digests_of_disclosures: &Vec<Value>,
    ) -> Result<()> {
        for digest in digests_of_disclosures {
            let digest = digest
                .as_str()
                .ok_or(Error::ConversionError("str".to_string()))?;
            if self.duplicate_hash_check.contains(&digest.to_string()) {
                return Err(Error::DuplicateDigestError(digest.to_string()));
            }
            self.duplicate_hash_check.push(digest.to_string());

            if let Some(value_for_digest) = self.disclosures.get(digest) {
                let disclosure =
                    value_for_digest
                        .as_array()
                        .ok_or(Error::InvalidArrayDisclosureObject(
                            value_for_digest.to_string(),
                        ))?;
                if disclosure.len() != 3 {
                    return Err(Error::InvalidDisclosure(format!(
                        "Object-property Disclosure must be a 3-element array [salt, name, value]: {}",
                        value_for_digest
                    )));
                }
                let key = disclosure[1]
                    .as_str()
                    .ok_or(Error::ConversionError("str".to_string()))?
                    .to_owned();
                if key == SD_DIGESTS_KEY || key == SD_LIST_PREFIX {
                    return Err(Error::InvalidDisclosure(format!(
                        "Disclosure claim name must not be `_sd` or `...`: {}",
                        key
                    )));
                }
                let value = disclosure[2].clone();
                if pre_output.contains_key(&key) {
                    return Err(Error::DuplicateKeyError(key.to_string()));
                }
                let unpacked_value = self.resolve(&value)?;
                pre_output.insert(key, unpacked_value);
            } else {
                debug!("Digest {:?} skipped as decoy", digest)
            }
        }

        Ok(())
    }

    fn unpack_from_digest(&mut self, digest: &Value) -> Result<Option<Value>> {
        let digest = digest
            .as_str()
            .ok_or(Error::ConversionError("str".to_string()))?;
        if self.duplicate_hash_check.contains(&digest.to_string()) {
            return Err(Error::DuplicateDigestError(digest.to_string()));
        }
        self.duplicate_hash_check.push(digest.to_string());

        if let Some(value_for_digest) = self.disclosures.get(digest) {
            let disclosure =
                value_for_digest
                    .as_array()
                    .ok_or(Error::InvalidArrayDisclosureObject(
                        value_for_digest.to_string(),
                    ))?;
            if disclosure.len() != 2 {
                return Err(Error::InvalidArrayDisclosureObject(format!(
                    "Array-element Disclosure must be a 2-element array [salt, value]: {}",
                    value_for_digest
                )));
            }

            let value = disclosure[1].clone();
            let unpacked_value = self.resolve(&value)?;
            return Ok(Some(unpacked_value));
        } else {
            debug!("Digest {:?} skipped as decoy", digest)
        }

        Ok(None)
    }
}

/// The component a chain link binds to: the Issuer-signed JWT or the previous link.
#[cfg(feature = "delegate")]
struct PrecedingComponent<'a> {
    jwt: &'a str,
    disclosures: &'a [String],
    algorithm: SDJWTDigestAlgorithm,
    /// The `cnf.jwk` of each of its disclosed alternatives, as JSON.
    keys: Vec<String>,
}

/// Whether link `n` may be delegated further; a terminal `typ` is allowed only on a last link without a final KB-JWT.
#[cfg(feature = "delegate")]
fn check_link_typ(n: usize, typ: Option<&str>, terminal_allowed: bool) -> Result<bool> {
    match typ {
        Some(KB_SD_JWT_KB_TYP_HEADER) => Ok(true),
        Some(KB_SD_JWT_TYP_HEADER) if terminal_allowed => Ok(false),
        found => Err(Error::ChainTypMismatch {
            link: n,
            found: found.map(str::to_owned),
            expected: if terminal_allowed {
                "kb+sd-jwt or kb-sd-jwt+kb"
            } else {
                KB_SD_JWT_KB_TYP_HEADER
            },
        }),
    }
}

/// A link carries `iat` (not in the future, any age), `aud` and `nonce`, as a KB-JWT does.
#[cfg(feature = "delegate")]
fn check_link_claims(n: usize, claims: &Map<String, Value>, now: u64) -> Result<()> {
    let iat = numeric_date(claims, "iat")?
        .ok_or_else(|| Error::InvalidInput(format!("Chain link {n} has no `iat`")))?;
    if iat > now.saturating_add(CLOCK_SKEW_LEEWAY_SECONDS) as f64 {
        return Err(Error::InvalidInput(format!(
            "Chain link {n} `iat` is in the future"
        )));
    }
    for name in ["aud", "nonce"] {
        if !matches!(claims.get(name), Some(Value::String(_))) {
            return Err(Error::InvalidInput(format!(
                "Chain link {n} must carry `{name}` as a string"
            )));
        }
    }
    Ok(())
}

/// `sd_hash` when present, else `issuer_jwt_hash`, over the preceding component with its `_sd_alg`.
#[cfg(feature = "delegate")]
fn check_link_binding(
    n: usize,
    claims: &Map<String, Value>,
    preceding: &PrecedingComponent<'_>,
) -> Result<()> {
    let (claimed, expected) = match (claims.get(KB_DIGEST_KEY), claims.get(ISSUER_JWT_HASH_KEY)) {
        (Some(claimed), _) => (
            claimed,
            delegate::compute_sd_hash(preceding.jwt, preceding.disclosures, preceding.algorithm),
        ),
        (None, Some(claimed)) => (
            claimed,
            delegate::compute_issuer_jwt_hash(preceding.jwt, preceding.algorithm),
        ),
        (None, None) => return Err(Error::MissingChainBinding { link: n }),
    };
    if claimed.as_str() != Some(expected.as_str()) {
        return Err(Error::InvalidChainBinding { link: n });
    }
    Ok(())
}

/// `exp` and `nbf` of a link or one of its alternatives, with the clock-skew leeway.
#[cfg(feature = "delegate")]
fn check_chain_validity(n: usize, payload: &Map<String, Value>, now: u64) -> Result<()> {
    if let Some(exp) = numeric_date(payload, "exp")? {
        if exp < now.saturating_sub(CLOCK_SKEW_LEEWAY_SECONDS) as f64 {
            return Err(Error::ChainExpired {
                component: format!("chain link {n}"),
                exp,
            });
        }
    }
    if let Some(nbf) = numeric_date(payload, "nbf")? {
        if nbf > now.saturating_add(CLOCK_SKEW_LEEWAY_SECONDS) as f64 {
            return Err(Error::ChainNotYetValid {
                component: format!("chain link {n}"),
                nbf,
            });
        }
    }
    Ok(())
}

/// The `cnf.jwk` each alternative of a delegable link binds; a terminal link's alternatives bind none.
#[cfg(feature = "delegate")]
fn bound_keys(
    n: usize,
    delegable: bool,
    alternatives: &[Map<String, Value>],
) -> Result<Vec<(Jwk, String)>> {
    let mut keys = Vec::new();
    for alternative in alternatives {
        let cnf = alternative.get(CNF_KEY);
        if !delegable {
            if cnf.is_some() {
                return Err(Error::InvalidDelegatePayload(format!(
                    "chain link {n} has `typ` {KB_SD_JWT_TYP_HEADER} but an alternative has `cnf`"
                )));
            }
            continue;
        }
        let cnf = cnf.ok_or_else(|| {
            Error::InvalidDelegatePayload(format!(
            "chain link {n} has `typ` {KB_SD_JWT_KB_TYP_HEADER} but an alternative has no `cnf.jwk`"
        ))
        })?;
        keys.push(delegate::parse_delegate_jwk(cnf)?);
    }
    Ok(keys)
}

#[cfg(all(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
mod tests {
    use crate::issuer::ClaimsForSelectiveDisclosureStrategy;
    use crate::utils::{base64url_decode, base64url_encode};
    use crate::{
        SDJWTDigestAlgorithm, SDJWTFlattenedJson, SDJWTGeneralJson, SDJWTSerializationFormat,
        COMBINED_SERIALIZATION_FORMAT_SEPARATOR,
    };
    use crate::{SDJWTHolder, SDJWTIssuer, SDJWTVerifier};
    use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header};
    use rstest::rstest;
    use serde_json::{json, Map, Value};
    use std::time::Duration;

    use super::{KbJwtIatWindow, SDJWTVerifierOptions};
    use crate::error::{Error, Result};

    const PRIVATE_ISSUER_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgUr2bNKuBPOrAaxsR\nnbSH6hIhmNTxSGXshDSUD1a1y7ihRANCAARvbx3gzBkyPDz7TQIbjF+ef1IsxUwz\nX1KWpmlVv+421F7+c1sLqGk4HUuoVeN8iOoAcE547pJhUEJyf5Asc6pP\n-----END PRIVATE KEY-----\n";
    const PUBLIC_ISSUER_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEb28d4MwZMjw8+00CG4xfnn9SLMVM\nM19SlqZpVb/uNtRe/nNbC6hpOB1LqFXjfIjqAHBOeO6SYVBCcn+QLHOqTw==\n-----END PUBLIC KEY-----\n";
    const PRIVATE_ISSUER_ED25519_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMFECAQEwBQYDK2VwBCIEIF93k6rxZ8W38cm0rOwfGdH+YY3k10hP+7gd0falPLg0\ngSEAdW31QyWzfed4EPcw1rYuUa1QU+fXEL0HhdAfYZRkihc=\n-----END PRIVATE KEY-----\n";
    const PUBLIC_ISSUER_ED25519_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAdW31QyWzfed4EPcw1rYuUa1QU+fXEL0HhdAfYZRkihc=\n-----END PUBLIC KEY-----\n";

    // EdDSA (Ed25519)
    const HOLDER_KEY_ED25519: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIOeIDnHHMoPCUTiq206gR+FdCdNtc31SzF1nKX31hvhd\n-----END PRIVATE KEY-----";

    const HOLDER_JWK_KEY_ED25519: &str = r#"{
        "alg": "EdDSA",
        "crv": "Ed25519",
        "kid": "52128f2e-900e-414e-81c3-0b5f86f0f7b3",
        "kty": "OKP",
        "x": "24QLWXJ18wtbg3k_MDGhGM17Xh39UftuxbwJZzRLzkA"
    }"#;

    #[test]
    fn aud_matches_accepts_string_and_array_forms() {
        use super::aud_matches;
        assert!(aud_matches(
            Some(&json!("https://verifier.example")),
            "https://verifier.example"
        ));
        // RFC 7519 array form containing the expected audience.
        assert!(aud_matches(
            Some(&json!(["https://other", "https://verifier.example"])),
            "https://verifier.example"
        ));
        assert!(!aud_matches(
            Some(&json!("https://other")),
            "https://verifier.example"
        ));
        assert!(!aud_matches(Some(&json!([])), "https://verifier.example"));
        assert!(!aud_matches(None, "https://verifier.example"));
    }

    fn es256_signing_key() -> EncodingKey {
        EncodingKey::from_ec_pem(PRIVATE_ISSUER_PEM.as_bytes()).unwrap()
    }

    fn es256_verifying_key() -> DecodingKey {
        DecodingKey::from_ec_pem(PUBLIC_ISSUER_PEM.as_bytes()).unwrap()
    }

    fn ed25519_signing_key() -> EncodingKey {
        EncodingKey::from_ed_pem(PRIVATE_ISSUER_ED25519_PEM.as_bytes()).unwrap()
    }

    fn ed25519_verifying_key() -> DecodingKey {
        DecodingKey::from_ed_pem(PUBLIC_ISSUER_ED25519_PEM.as_bytes()).unwrap()
    }

    fn holder_ed25519_signing_key() -> EncodingKey {
        EncodingKey::from_ed_pem(HOLDER_KEY_ED25519.as_bytes()).unwrap()
    }

    fn issuer_signer() -> Box<dyn crate::SDJWTSigner> {
        Box::new(
            crate::SDJWTSignerBuiltin::new(crate::SDJWTKeyWithAlg::new(
                es256_signing_key(),
                crate::DEFAULT_SIGNING_ALG,
            ))
            .unwrap(),
        )
    }

    fn issuer_signer_ed25519() -> Box<dyn crate::SDJWTSigner> {
        Box::new(
            crate::SDJWTSignerBuiltin::new(crate::SDJWTKeyWithAlg::new(
                ed25519_signing_key(),
                "EdDSA",
            ))
            .unwrap(),
        )
    }

    /// Verifies the (EdDSA) Issuer signature [issuer_signer_ed25519]
    /// produces — used by both the Holder and the Verifier in the EdDSA
    /// round-trip test.
    fn ed25519_issuer_verifier() -> Box<dyn crate::SDJWTSignatureVerifier> {
        Box::new(
            crate::SDJWTSignatureVerifierBuiltin::new(&["EdDSA"], None)
                .with_issuer_verifying_key(crate::SDJWTKeyWithAlg::new(
                    ed25519_verifying_key(),
                    "EdDSA",
                ))
                .unwrap(),
        )
    }

    /// Verifier for a Holder in these tests: verifies the (ES256) Issuer
    /// signature.
    fn holder_verifier() -> Box<dyn crate::SDJWTSignatureVerifier> {
        Box::new(
            crate::SDJWTSignatureVerifierBuiltin::new(&["ES256"], None)
                .with_issuer_verifying_key(crate::SDJWTKeyWithAlg::new(
                    es256_verifying_key(),
                    "ES256",
                ))
                .unwrap(),
        )
    }

    /// Signs the Key Binding JWT with the (EdDSA) Holder key.
    fn holder_kb_signer() -> Box<dyn crate::SDJWTSigner> {
        Box::new(
            crate::SDJWTSignerBuiltin::new(crate::SDJWTKeyWithAlg::new(
                holder_ed25519_signing_key(),
                "EdDSA",
            ))
            .unwrap(),
        )
    }

    /// Signature verifier for a Verifier in these tests: verifies the (ES256)
    /// Issuer signature and accepts only the (EdDSA) Key Binding JWTs the
    /// Holder above produces.
    fn verifier_signature_verifier() -> Box<dyn crate::SDJWTSignatureVerifier> {
        Box::new(
            crate::SDJWTSignatureVerifierBuiltin::new(
                crate::ALLOWED_SIGNING_ALGS,
                Some(&["EdDSA"]),
            )
            .with_issuer_verifying_key(crate::SDJWTKeyWithAlg::new(
                es256_verifying_key(),
                crate::DEFAULT_SIGNING_ALG,
            ))
            .unwrap(),
        )
    }

    /// Signature verifier whose Key Binding allowlist admits only ES256, while
    /// the test Holder signs Key Binding JWTs with EdDSA — for proving the KB
    /// `alg` allowlist gate.
    fn kb_es256_only_verifier() -> Box<dyn crate::SDJWTSignatureVerifier> {
        Box::new(
            crate::SDJWTSignatureVerifierBuiltin::new(&["ES256"], Some(&["ES256"]))
                .with_issuer_verifying_key(crate::SDJWTKeyWithAlg::new(
                    es256_verifying_key(),
                    "ES256",
                ))
                .unwrap(),
        )
    }

    /// Signature verifier whose `verify` always fails, for exercising error
    /// propagation from a Verifier's signature verifier.
    fn erroring_verifier() -> Box<dyn crate::SDJWTSignatureVerifier> {
        struct ErroringVerifier;
        #[crate::async_trait]
        impl crate::SDJWTSignatureVerifier for ErroringVerifier {
            async fn verify(
                &self,
                _: &[u8],
                _: &[u8],
                _: &crate::SDJWTKeyRequest,
            ) -> crate::error::Result<()> {
                Err(crate::error::Error::KeyNotFound(
                    "unknown issuer".to_string(),
                ))
            }
            fn allowed_algs(
                &self,
                _: crate::SDJWTSignatureRole,
            ) -> crate::error::Result<Vec<String>> {
                Ok(vec![crate::DEFAULT_SIGNING_ALG.to_string()])
            }
        }
        Box::new(ErroringVerifier)
    }

    /// Signature verifier whose allowlist admits only ES384 and whose `verify`
    /// must never be reached — proves the library checks the allowlist first.
    fn es384_only_verifier() -> Box<dyn crate::SDJWTSignatureVerifier> {
        struct Es384OnlyVerifier;
        #[crate::async_trait]
        impl crate::SDJWTSignatureVerifier for Es384OnlyVerifier {
            async fn verify(
                &self,
                _: &[u8],
                _: &[u8],
                _: &crate::SDJWTKeyRequest,
            ) -> crate::error::Result<()> {
                panic!("verify must not be called for a non-allowlisted alg")
            }
            fn allowed_algs(
                &self,
                _: crate::SDJWTSignatureRole,
            ) -> crate::error::Result<Vec<String>> {
                Ok(vec!["ES384".to_string()])
            }
        }
        Box::new(Es384OnlyVerifier)
    }

    type CapturedRequests = std::sync::Arc<std::sync::Mutex<Vec<crate::SDJWTKeyRequest>>>;

    /// Wraps a signature verifier, recording every key request it is offered.
    struct Capturing(Box<dyn crate::SDJWTSignatureVerifier>, CapturedRequests);

    #[crate::async_trait]
    impl crate::SDJWTSignatureVerifier for Capturing {
        fn allowed_algs(
            &self,
            role: crate::SDJWTSignatureRole,
        ) -> crate::error::Result<Vec<String>> {
            self.0.allowed_algs(role)
        }
        async fn verify(
            &self,
            message: &[u8],
            signature: &[u8],
            request: &crate::SDJWTKeyRequest,
        ) -> crate::error::Result<()> {
            self.1.lock().unwrap().push(request.clone());
            self.0.verify(message, signature, request).await
        }
    }

    fn header_param_claims() -> Value {
        json!({"iss": "https://example.com/issuer", "exp": 1883000000, "sub": "user-1"})
    }

    fn issuer_signer_with_header_params() -> Box<dyn crate::SDJWTSigner> {
        Box::new(
            crate::SDJWTSignerBuiltin::new(crate::SDJWTKeyWithAlg::new(
                es256_signing_key(),
                crate::DEFAULT_SIGNING_ALG,
            ))
            .unwrap()
            .with_jku("https://example.com/jwks")
            .with_x5u("https://example.com/cert.pem")
            .with_x5t("dGh1bWI")
            .with_x5t_s256("dGh1bWIyNTY"),
        )
    }

    async fn issue_compact(
        signer: Box<dyn crate::SDJWTSigner>,
        holder_key: Option<&str>,
    ) -> String {
        SDJWTIssuer::new(signer)
            .issue_sd_jwt(
                header_param_claims(),
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                holder_key.map(|jwk| serde_json::from_str(jwk).unwrap()),
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap()
    }

    fn protected_header(compact_sd_jwt: &str) -> Value {
        let header = compact_sd_jwt.split('.').next().unwrap();
        serde_json::from_slice(&base64url_decode(header).unwrap()).unwrap()
    }

    #[pollster::test]
    async fn signer_header_params_reach_the_protected_header() {
        let header =
            protected_header(&issue_compact(issuer_signer_with_header_params(), None).await);
        assert_eq!(header["jku"], "https://example.com/jwks");
        assert_eq!(header["x5u"], "https://example.com/cert.pem");
        assert_eq!(header["x5t"], "dGh1bWI");
        assert_eq!(header["x5t#S256"], "dGh1bWIyNTY");
    }

    #[pollster::test]
    async fn unset_header_params_are_omitted() {
        let header = protected_header(&issue_compact(issuer_signer(), None).await);
        for param in ["jku", "x5u", "x5t", "x5t#S256"] {
            assert!(header.get(param).is_none(), "unexpected `{param}`");
        }
    }

    #[pollster::test]
    async fn key_request_carries_header_params() {
        let sd_jwt = issue_compact(issuer_signer_with_header_params(), None).await;
        let captured = CapturedRequests::default();
        SDJWTVerifier::new(
            Box::new(Capturing(verifier_signature_verifier(), captured.clone())),
            sd_jwt,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap();

        let requests = captured.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.role, crate::SDJWTSignatureRole::IssuerJwt);
        assert_eq!(request.jku.as_deref(), Some("https://example.com/jwks"));
        assert_eq!(request.x5u.as_deref(), Some("https://example.com/cert.pem"));
        assert_eq!(request.x5t.as_deref(), Some("dGh1bWI"));
        assert_eq!(request.x5t_s256.as_deref(), Some("dGh1bWIyNTY"));
    }

    #[pollster::test]
    async fn kb_jwt_key_request_carries_header_params() {
        let sd_jwt = issue_compact(issuer_signer(), Some(HOLDER_JWK_KEY_ED25519)).await;
        let kb_signer = crate::SDJWTSignerBuiltin::new(crate::SDJWTKeyWithAlg::new(
            holder_ed25519_signing_key(),
            "EdDSA",
        ))
        .unwrap()
        .with_x5t_s256("a2I");
        let nonce = Some(String::from("testNonce"));
        let aud = Some(String::from("testAud"));
        let presentation = SDJWTHolder::new(
            holder_verifier(),
            Some(Box::new(kb_signer)),
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
        .create_presentation(
            header_param_claims().as_object().unwrap().clone(),
            nonce.clone(),
            aud.clone(),
        )
        .await
        .unwrap();

        let captured = CapturedRequests::default();
        SDJWTVerifier::new(
            Box::new(Capturing(verifier_signature_verifier(), captured.clone())),
            presentation,
            aud,
            nonce,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap();

        let requests = captured.lock().unwrap();
        let kb_request = requests
            .iter()
            .find(|request| request.role == crate::SDJWTSignatureRole::KeyBindingJwt)
            .expect("no Key Binding JWT request");
        assert_eq!(kb_request.x5t_s256.as_deref(), Some("a2I"));
        assert_eq!(kb_request.jku, None);
    }

    #[rstest]
    #[case("jku")]
    #[case("x5u")]
    #[case("x5t")]
    #[case("x5t#S256")]
    #[pollster::test]
    async fn non_string_header_param_is_rejected(#[case] param: &str) {
        let sd_jwt = issue_compact(issuer_signer(), None).await;
        let (_, rest) = sd_jwt.split_once('.').unwrap();
        let header = base64url_encode(json!({"alg": "ES256", param: 7}).to_string().as_bytes());
        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            format!("{header}.{rest}"),
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        match result {
            Err(Error::InvalidInput(message)) => assert!(
                message.contains(&format!("`{param}` must be a string")),
                "got: {message}"
            ),
            Err(other) => panic!("expected InvalidInput, got: {other}"),
            Ok(_) => panic!("accepted a non-string `{param}` header parameter"),
        }
    }

    #[pollster::test]
    async fn reject_sd_jwt_with_nested_sd_alg() {
        let issuer_key = es256_signing_key();
        let payload = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1883000000,
            "_sd_alg": "sha-256",
            "address": { "_sd_alg": "sha-256" }
        });
        let header = Header::new(Algorithm::ES256);
        let signed = jsonwebtoken::encode(&header, &payload, &issuer_key).unwrap();
        let sd_jwt = format!("{signed}~");

        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            sd_jwt,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await;

        assert!(result.is_err(), "verifier accepted a nested `_sd_alg`");
        let err = format!("{}", result.err().unwrap());
        assert!(
            err.contains("only allowed at the top level"),
            "wrong error: {err}"
        );
    }

    #[pollster::test]
    async fn verify_full_presentation() {
        let user_claims = json!({
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1883000000,
            "address": {
                "street_address": "Schulstr. 12",
                "locality": "Schulpforta",
                "region": "Sachsen-Anhalt",
                "country": "DE"
            }
        });
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims.clone(),
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                None,
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();
        let presentation = SDJWTHolder::new(
            verifier_signature_verifier(),
            None,
            sd_jwt.clone(),
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
        .create_presentation(user_claims.as_object().unwrap().clone(), None, None)
        .await
        .unwrap();
        assert_eq!(sd_jwt, presentation);
        let verified_claims = SDJWTVerifier::new(
            verifier_signature_verifier(),
            presentation,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
        .verified_claims;
        assert_eq!(user_claims, verified_claims);
    }

    #[pollster::test]
    async fn verify_noclaim_presentation() {
        let user_claims = json!({
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1883000000,
            "address": {
                "street_address": "Schulstr. 12",
                "locality": "Schulpforta",
                "region": "Sachsen-Anhalt",
                "country": "DE"
            }
        });
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims.clone(),
                ClaimsForSelectiveDisclosureStrategy::NoSDClaims,
                None,
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();

        let presentation =
            SDJWTHolder::new_unverified(sd_jwt.clone(), SDJWTSerializationFormat::Compact)
                .unwrap()
                .create_presentation(user_claims.as_object().unwrap().clone(), None, None)
                .await
                .unwrap();
        assert_eq!(sd_jwt, presentation);
        let verified_claims = SDJWTVerifier::new(
            verifier_signature_verifier(),
            presentation,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
        .verified_claims;
        assert_eq!(user_claims, verified_claims);
    }

    #[pollster::test]
    async fn verify_arrayed_presentation() {
        let user_claims = json!(
            {
              "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
              "name": "Bois",
              "iss": "https://example.com/issuer",
              "iat": 1683000000,
              "exp": 1883000000,
              "addresses": [
                {
                "street_address": "Schulstr. 12",
                "locality": "Schulpforta",
                "region": "Sachsen-Anhalt",
                "country": "DE"
                },
                {
                "street_address": "456 Main St",
                "locality": "Anytown",
                "region": "NY",
                "country": "US"
                }
              ],
              "nationalities": [
                "US",
                "CA"
              ]
            }
        );
        let strategy = ClaimsForSelectiveDisclosureStrategy::Custom(vec![
            "$.name",
            "$.addresses[1]",
            "$.addresses[1].country",
            "$.nationalities[0]",
        ]);
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims.clone(),
                strategy,
                None,
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();

        let mut claims_to_disclose = user_claims.clone();
        claims_to_disclose["addresses"] = Value::Array(vec![Value::Bool(true), Value::Bool(true)]);
        claims_to_disclose["nationalities"] =
            Value::Array(vec![Value::Bool(true), Value::Bool(true)]);
        let presentation = SDJWTHolder::new_unverified(sd_jwt, SDJWTSerializationFormat::Compact)
            .unwrap()
            .create_presentation(claims_to_disclose.as_object().unwrap().clone(), None, None)
            .await
            .unwrap();

        let verified_claims = SDJWTVerifier::new(
            verifier_signature_verifier(),
            presentation.clone(),
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
        .verified_claims;

        let expected_verified_claims = json!(
            {
                "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
                "addresses": [
                    {
                        "street_address": "Schulstr. 12",
                        "locality": "Schulpforta",
                        "region": "Sachsen-Anhalt",
                        "country": "DE",
                    },
                    {
                        "street_address": "456 Main St",
                        "locality": "Anytown",
                        "region": "NY",
                    },
                ],
                "nationalities": [
                    "US",
                    "CA",
                ],
                "iss": "https://example.com/issuer",
                "iat": 1683000000,
                "exp": 1883000000,
                "name": "Bois"
            }
        );

        assert_eq!(verified_claims, expected_verified_claims);
    }

    #[pollster::test]
    async fn verify_arrayed_no_sd_presentation() {
        let user_claims = json!(
            {
                "iss": "https://example.com/issuer",
                "iat": 1683000000,
                "exp": 1883000000,
                "array_with_recursive_sd": [
                    "boring",
                    {
                        "foo": "bar",
                        "baz": {
                            "qux": "quux"
                        }
                    },
                    ["foo", "bar"]
                ],
                "test2": ["foo", "bar"]
            }
        );
        let strategy = ClaimsForSelectiveDisclosureStrategy::Custom(vec![
            "$.array_with_recursive_sd[1]",
            "$.array_with_recursive_sd[1].baz",
            "$.array_with_recursive_sd[2][0]",
            "$.array_with_recursive_sd[2][1]",
            "$.test2[0]",
            "$.test2[1]",
        ]);
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims.clone(),
                strategy,
                None,
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();

        let claims_to_disclose = json!({});

        let presentation = SDJWTHolder::new_unverified(sd_jwt, SDJWTSerializationFormat::Compact)
            .unwrap()
            .create_presentation(claims_to_disclose.as_object().unwrap().clone(), None, None)
            .await
            .unwrap();

        let verified_claims = SDJWTVerifier::new(
            verifier_signature_verifier(),
            presentation.clone(),
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
        .verified_claims;

        let expected_verified_claims = json!(
            {
                "iss": "https://example.com/issuer",
                "iat": 1683000000,
                "exp": 1883000000,
                "array_with_recursive_sd":  [
                    "boring",
                    [],
                ],
                "test2": [],
            }
        );

        assert_eq!(verified_claims, expected_verified_claims);
    }

    #[pollster::test]
    async fn verify_presentation_with_empty_arrays() {
        let user_claims = json!(
            {
                "iss": "https://example.com/issuer",
                "iat": 1683000000,
                "exp": 1883000000,
                "nationalities": [],
                "address": {
                    "street_address": "Schulstr. 12",
                    "aliases": []
                }
            }
        );
        let strategy = ClaimsForSelectiveDisclosureStrategy::Custom(vec!["$.address"]);
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims.clone(),
                strategy,
                None,
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();

        let claims_to_disclose = json!({"address": true});

        let presentation = SDJWTHolder::new_unverified(sd_jwt, SDJWTSerializationFormat::Compact)
            .unwrap()
            .create_presentation(claims_to_disclose.as_object().unwrap().clone(), None, None)
            .await
            .unwrap();

        let verified_claims = SDJWTVerifier::new(
            verifier_signature_verifier(),
            presentation,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
        .verified_claims;

        assert_eq!(verified_claims, user_claims);
    }

    #[pollster::test]
    async fn verify_full_presentation_to_allow_other_algorithms() {
        let user_claims = json!({
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1883000000,
            "address": {
                "street_address": "Schulstr. 12",
                "locality": "Schulpforta",
                "region": "Sachsen-Anhalt",
                "country": "DE"
            }
        });
        let sd_jwt = SDJWTIssuer::new(issuer_signer_ed25519())
            .issue_sd_jwt(
                user_claims.clone(),
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                None,
                false,
                SDJWTSerializationFormat::FlattenedJson,
            )
            .await
            .unwrap();

        let presentation = SDJWTHolder::new(
            ed25519_issuer_verifier(),
            None,
            sd_jwt.clone(),
            SDJWTSerializationFormat::FlattenedJson,
        )
        .await
        .unwrap()
        .create_presentation(user_claims.as_object().unwrap().clone(), None, None)
        .await
        .unwrap();
        assert_eq!(sd_jwt, presentation);
        let verified_claims = SDJWTVerifier::new(
            ed25519_issuer_verifier(),
            presentation,
            None,
            None,
            SDJWTSerializationFormat::FlattenedJson,
        )
        .await
        .unwrap()
        .verified_claims;
        assert_eq!(user_claims, verified_claims);
    }
    #[pollster::test]
    async fn verify_presentation_when_sd_jwt_uses_es256_and_key_binding_uses_eddsa() {
        let user_claims = json!({
            "address": {
                "street_address": "Schulstr. 12",
                "locality": "Schulpforta",
                "region": "Sachsen-Anhalt",
                "country": "DE"
            },
            "exp": 1883000000,
            "iat": 1683000000,
            "iss": "https://example.com/issuer",
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",

        });

        let mut issuer = SDJWTIssuer::new(issuer_signer());

        let sd_jwt = issuer
            .issue_sd_jwt(
                user_claims.clone(),
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                Some(serde_json::from_str(HOLDER_JWK_KEY_ED25519).unwrap()),
                false,
                SDJWTSerializationFormat::FlattenedJson,
            )
            .await
            .unwrap();

        let nonce = Some(String::from("testNonce"));
        let aud = Some(String::from("testAud"));

        let mut holder = SDJWTHolder::new(
            holder_verifier(),
            Some(holder_kb_signer()),
            sd_jwt.clone(),
            SDJWTSerializationFormat::FlattenedJson,
        )
        .await
        .unwrap();
        let presentation = holder
            .create_presentation(
                user_claims.as_object().unwrap().clone(),
                nonce.clone(),
                aud.clone(),
            )
            .await
            .unwrap();
        let verified_claims = SDJWTVerifier::new(
            verifier_signature_verifier(),
            presentation,
            aud.clone(),
            nonce.clone(),
            SDJWTSerializationFormat::FlattenedJson,
        )
        .await
        .unwrap()
        .verified_claims;

        let claims_to_check = json!({
            "iss": user_claims["iss"].clone(),
            "iat": user_claims["iat"].clone(),
            "exp": user_claims["exp"].clone(),
            "cnf": {
                "jwk": serde_json::from_str::<Value>(HOLDER_JWK_KEY_ED25519).unwrap(),
            },
            "sub": user_claims["sub"].clone(),
            "address": user_claims["address"].clone(),
        });

        assert_eq!(claims_to_check, verified_claims);
    }

    #[rstest]
    #[case::flattened(SDJWTSerializationFormat::FlattenedJson)]
    #[case::general(SDJWTSerializationFormat::GeneralJson)]
    #[case::compact(SDJWTSerializationFormat::Compact)]
    #[pollster::test]
    async fn reject_tampered_presentation_with_injected_disclosure(
        #[case] format: SDJWTSerializationFormat,
    ) {
        let user_claims = json!({
            "address": {
                "street_address": "Schulstr. 12",
                "locality": "Schulpforta",
                "region": "Sachsen-Anhalt",
                "country": "DE"
            },
            "exp": 1883000000,
            "iat": 1683000000,
            "iss": "https://example.com/issuer",
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
        });

        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims.clone(),
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                Some(serde_json::from_str(HOLDER_JWK_KEY_ED25519).unwrap()),
                false,
                format.clone(),
            )
            .await
            .unwrap();

        let nonce = Some(String::from("testNonce"));
        let aud = Some(String::from("testAud"));

        let presentation = SDJWTHolder::new(
            holder_verifier(),
            Some(holder_kb_signer()),
            sd_jwt,
            format.clone(),
        )
        .await
        .unwrap()
        .create_presentation(
            user_claims.as_object().unwrap().clone(),
            nonce.clone(),
            aud.clone(),
        )
        .await
        .unwrap();

        // Tamper: inject a syntactically-valid extra disclosure into the presentation.
        // The KB-JWT's sd_hash was computed by the holder over the original disclosure
        // list, so the verifier MUST detect the mismatch. Where the disclosure goes
        // differs by format: a `~`-separated segment before the KB-JWT (RFC 9901 §4),
        // a top-level `header` member (RFC 9901 §8.2, Flattened), or the first signature's
        // header (RFC 9901 §8.3, General).
        let injected_disclosure =
            base64url_encode(br#"["injectedsalt", "injected_claim", "value"]"#);
        let tampered = match format {
            SDJWTSerializationFormat::FlattenedJson => {
                let mut json: SDJWTFlattenedJson = serde_json::from_str(&presentation).unwrap();
                json.header
                    .disclosures
                    .get_or_insert_with(Vec::new)
                    .push(injected_disclosure);
                serde_json::to_string(&json).unwrap()
            }
            SDJWTSerializationFormat::GeneralJson => {
                let mut json: SDJWTGeneralJson = serde_json::from_str(&presentation).unwrap();
                json.signatures[0]
                    .header
                    .disclosures
                    .get_or_insert_with(Vec::new)
                    .push(injected_disclosure);
                serde_json::to_string(&json).unwrap()
            }
            SDJWTSerializationFormat::Compact => {
                // presentation = "<jwt>~<disclosures…>~<kb_jwt>"; splice the extra
                // disclosure in just before the trailing KB-JWT segment.
                let mut parts: Vec<&str> = presentation
                    .split(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
                    .collect();
                parts.insert(parts.len() - 1, &injected_disclosure);
                parts.join(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
            }
        };

        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            tampered,
            aud,
            nonce,
            format.clone(),
        )
        .await;

        assert!(
            result.is_err(),
            "Verifier accepted {format:?} presentation with tampered disclosure list",
        );
    }

    #[pollster::test]
    async fn reject_disclosures_outside_first_signature() {
        let user_claims = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
        });

        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims,
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                None,
                false,
                SDJWTSerializationFormat::GeneralJson,
            )
            .await
            .unwrap();

        // A second signature whose unprotected header carries `disclosures`,
        // which RFC 9901 §8.3 only allows in the first one.
        let mut json: SDJWTGeneralJson = serde_json::from_str(&sd_jwt).unwrap();
        let duplicated = json.signatures[0].clone();
        json.signatures.push(duplicated);
        let tampered = serde_json::to_string(&json).unwrap();

        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            tampered,
            None,
            None,
            SDJWTSerializationFormat::GeneralJson,
        )
        .await;

        let err = result
            .err()
            .expect("Verifier accepted `disclosures` in signatures[1]");
        assert!(
            err.to_string()
                .contains("must only be present in the first signature"),
            "got: {err}"
        );
    }

    #[pollster::test]
    async fn reject_kb_jwt_missing_iat_claim() {
        let user_claims = json!({
            "address": {
                "street_address": "Schulstr. 12",
                "locality": "Schulpforta",
                "region": "Sachsen-Anhalt",
                "country": "DE"
            },
            "exp": 1883000000,
            "iat": 1683000000,
            "iss": "https://example.com/issuer",
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
        });

        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims.clone(),
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                Some(serde_json::from_str(HOLDER_JWK_KEY_ED25519).unwrap()),
                false,
                SDJWTSerializationFormat::FlattenedJson,
            )
            .await
            .unwrap();

        let nonce = Some(String::from("testNonce"));
        let aud = Some(String::from("testAud"));

        let presentation = SDJWTHolder::new(
            holder_verifier(),
            Some(holder_kb_signer()),
            sd_jwt,
            SDJWTSerializationFormat::FlattenedJson,
        )
        .await
        .unwrap()
        .create_presentation(
            user_claims.as_object().unwrap().clone(),
            nonce.clone(),
            aud.clone(),
        )
        .await
        .unwrap();

        // Tamper: re-sign the KB-JWT with the `iat` claim stripped from the
        // payload. The KB-JWT remains validly signed by the holder key, so
        // signature verification will pass — but RFC 9901 §4.3 requires `iat` to
        // be present, and the verifier must reject this presentation.
        let mut json: SDJWTFlattenedJson = serde_json::from_str(&presentation).unwrap();
        let original_kb_jwt = json.header.kb_jwt.clone().unwrap();
        let kb_parts: Vec<&str> = original_kb_jwt.split('.').collect();
        let payload_bytes = base64url_decode(kb_parts[1]).unwrap();
        let mut kb_payload: Map<String, Value> = serde_json::from_slice(&payload_bytes).unwrap();
        kb_payload.remove("iat");

        let resign_key = holder_ed25519_signing_key();
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some(crate::KB_JWT_TYP_HEADER.to_string());
        let tampered_kb_jwt = jsonwebtoken::encode(&header, &kb_payload, &resign_key).unwrap();

        json.header.kb_jwt = Some(tampered_kb_jwt);
        let tampered_presentation = serde_json::to_string(&json).unwrap();

        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            tampered_presentation,
            aud,
            nonce,
            SDJWTSerializationFormat::FlattenedJson,
        )
        .await;

        assert!(
            result.is_err(),
            "Verifier accepted KB-JWT presentation missing required `iat` claim",
        );
    }

    /// A valid FlattenedJson presentation whose Key Binding JWT was re-signed
    /// by the Holder with `iat` replaced, plus the `aud` and `nonce` it binds.
    async fn presentation_with_kb_iat(iat: Value) -> (String, Option<String>, Option<String>) {
        let user_claims = json!({
            "address": {
                "street_address": "Schulstr. 12",
                "locality": "Schulpforta",
                "region": "Sachsen-Anhalt",
                "country": "DE"
            },
            "exp": 1883000000,
            "iat": 1683000000,
            "iss": "https://example.com/issuer",
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
        });

        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims.clone(),
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                Some(serde_json::from_str(HOLDER_JWK_KEY_ED25519).unwrap()),
                false,
                SDJWTSerializationFormat::FlattenedJson,
            )
            .await
            .unwrap();

        let nonce = Some(String::from("testNonce"));
        let aud = Some(String::from("testAud"));

        let presentation = SDJWTHolder::new(
            holder_verifier(),
            Some(holder_kb_signer()),
            sd_jwt,
            SDJWTSerializationFormat::FlattenedJson,
        )
        .await
        .unwrap()
        .create_presentation(
            user_claims.as_object().unwrap().clone(),
            nonce.clone(),
            aud.clone(),
        )
        .await
        .unwrap();

        // Re-sign the KB-JWT so its signature stays valid with the new `iat`.
        let mut json: SDJWTFlattenedJson = serde_json::from_str(&presentation).unwrap();
        let original_kb_jwt = json.header.kb_jwt.clone().unwrap();
        let kb_parts: Vec<&str> = original_kb_jwt.split('.').collect();
        let payload_bytes = base64url_decode(kb_parts[1]).unwrap();
        let mut kb_payload: Map<String, Value> = serde_json::from_slice(&payload_bytes).unwrap();
        kb_payload.insert("iat".to_string(), iat);

        let resign_key = holder_ed25519_signing_key();
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some(crate::KB_JWT_TYP_HEADER.to_string());
        json.header.kb_jwt = Some(jsonwebtoken::encode(&header, &kb_payload, &resign_key).unwrap());

        (serde_json::to_string(&json).unwrap(), aud, nonce)
    }

    async fn verify_with_kb_iat(
        iat: Value,
        options: SDJWTVerifierOptions,
    ) -> Result<SDJWTVerifier> {
        let (presentation, aud, nonce) = presentation_with_kb_iat(iat).await;
        SDJWTVerifier::new_with_options(
            verifier_signature_verifier(),
            presentation,
            aud,
            nonce,
            SDJWTSerializationFormat::FlattenedJson,
            options,
        )
        .await
    }

    fn window(max_age_secs: u64, max_future_skew_secs: u64) -> SDJWTVerifierOptions {
        SDJWTVerifierOptions::default().with_kb_iat_window(KbJwtIatWindow::new(
            Duration::from_secs(max_age_secs),
            Duration::from_secs(max_future_skew_secs),
        ))
    }

    fn now() -> u64 {
        crate::utils::now_seconds().unwrap()
    }

    #[pollster::test]
    async fn reject_kb_jwt_with_future_iat() {
        // The signature is valid, but RFC 9901 §7.3 requires the creation time
        // to be within an acceptable window, so the verifier must reject it.
        let (presentation, aud, nonce) = presentation_with_kb_iat(Value::from(9999999999u64)).await;

        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            presentation,
            aud,
            nonce,
            SDJWTSerializationFormat::FlattenedJson,
        )
        .await;

        assert!(
            result.is_err(),
            "Verifier accepted KB-JWT presentation with a future `iat`",
        );
    }

    #[pollster::test]
    async fn accept_kb_jwt_iat_inside_default_window() {
        let result = verify_with_kb_iat(Value::from(now() - 200), Default::default()).await;
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[pollster::test]
    async fn reject_kb_jwt_iat_older_than_default_window() {
        match verify_with_kb_iat(Value::from(now() - 400), Default::default()).await {
            Err(Error::InvalidInput(message)) => {
                assert!(message.contains("too old"), "got: {message}")
            }
            Err(other) => panic!("expected InvalidInput, got: {other}"),
            Ok(_) => panic!("Verifier accepted a KB-JWT older than the default window"),
        }
    }

    #[pollster::test]
    async fn accept_fractional_kb_jwt_iat() {
        let iat = (now() - 200) as f64 + 0.5;
        let result = verify_with_kb_iat(json!(iat), Default::default()).await;
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[pollster::test]
    async fn reject_non_numeric_kb_jwt_iat() {
        assert!(verify_with_kb_iat(json!("yesterday"), Default::default())
            .await
            .is_err());
    }

    #[pollster::test]
    async fn custom_window_tightens_max_age() {
        assert!(verify_with_kb_iat(Value::from(now() - 60), window(10, 60))
            .await
            .is_err());
    }

    #[pollster::test]
    async fn custom_window_widens_max_age() {
        let result = verify_with_kb_iat(Value::from(now() - 400), window(3600, 60)).await;
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[pollster::test]
    async fn custom_window_tightens_future_skew() {
        assert!(verify_with_kb_iat(Value::from(now() + 30), window(300, 0))
            .await
            .is_err());
    }

    #[pollster::test]
    async fn huge_max_age_does_not_overflow() {
        let options = SDJWTVerifierOptions::default()
            .with_kb_iat_window(KbJwtIatWindow::new(Duration::MAX, Duration::from_secs(60)));
        let result = verify_with_kb_iat(Value::from(1u64), options).await;
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[pollster::test]
    async fn new_uses_default_window() {
        let (presentation, aud, nonce) = presentation_with_kb_iat(Value::from(now() - 400)).await;
        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            presentation,
            aud,
            nonce,
            SDJWTSerializationFormat::FlattenedJson,
        )
        .await;
        assert!(result.is_err());
    }

    #[test]
    fn kb_jwt_iat_window_bounds_are_inclusive() {
        use super::check_kb_jwt_iat;
        let window = KbJwtIatWindow::default();
        let now = 1_000_000;
        assert!(check_kb_jwt_iat(999_700.0, now, &window).is_ok());
        assert!(check_kb_jwt_iat(1_000_060.0, now, &window).is_ok());
        assert!(check_kb_jwt_iat(999_699.0, now, &window).is_err());
        assert!(check_kb_jwt_iat(1_000_061.0, now, &window).is_err());
    }

    #[pollster::test]
    async fn reject_forged_hs256_key_binding_jwt() {
        // Algorithm confusion: an EC/OKP `cnf` key exposes only public key
        // bytes, so an attacker without the holder's private key can compute
        // a valid "HS256 signature" by HMAC-ing the signing input with those
        // public bytes — the symmetric `alg` must be rejected, not honored.
        let user_claims = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "address": { "country": "DE" },
        });

        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims.clone(),
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                Some(serde_json::from_str(HOLDER_JWK_KEY_ED25519).unwrap()),
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();

        // The legitimate holder builds one presentation for verifier A. The
        // attacker below never touches the holder's private key: they only
        // read the public presentation this produces.
        let legit_presentation = SDJWTHolder::new(
            holder_verifier(),
            Some(holder_kb_signer()),
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
        .create_presentation(
            user_claims.as_object().unwrap().clone(),
            Some("nonceA".to_string()),
            Some("https://verifierA.example.com".to_string()),
        )
        .await
        .unwrap();

        // Attacker: reuse the real (public) `sd_hash` from the legitimate
        // presentation, but forge a brand-new KB-JWT for a different
        // audience/nonce, "signed" with HS256 using the holder's PUBLIC cnf
        // key bytes as the HMAC secret.
        let parts: Vec<&str> = legit_presentation
            .split(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
            .collect();
        let real_kb = parts.last().unwrap();
        let kb_payload_b64 = real_kb.split('.').nth(1).unwrap();
        let kb_payload: Map<String, Value> =
            serde_json::from_slice(&base64url_decode(kb_payload_b64).unwrap()).unwrap();
        let sd_hash = kb_payload.get("sd_hash").unwrap().clone();

        let attacker_aud = "https://verifierB.example.com";
        let attacker_nonce = "nonceB";
        let forged_header = json!({ "alg": "HS256", "typ": "kb+jwt" });
        let forged_payload = json!({
            "nonce": attacker_nonce,
            "aud": attacker_aud,
            "iat": 1683000001,
            "sd_hash": sd_hash,
        });
        let signing_input = format!(
            "{}.{}",
            base64url_encode(&serde_json::to_vec(&forged_header).unwrap()),
            base64url_encode(&serde_json::to_vec(&forged_payload).unwrap()),
        );

        // Same raw bytes as the `x` coordinate in HOLDER_JWK_KEY_ED25519 — the
        // holder's PUBLIC key, never the private key.
        let public_key_bytes =
            base64url_decode("24QLWXJ18wtbg3k_MDGhGM17Xh39UftuxbwJZzRLzkA").unwrap();
        let forged_signature = jsonwebtoken::crypto::sign(
            signing_input.as_bytes(),
            &EncodingKey::from_secret(&public_key_bytes),
            Algorithm::HS256,
        )
        .unwrap();
        let forged_kb_jwt = format!("{signing_input}.{forged_signature}");

        let mut forged_parts = parts.clone();
        *forged_parts.last_mut().unwrap() = &forged_kb_jwt;
        let forged_presentation = forged_parts.join(COMBINED_SERIALIZATION_FORMAT_SEPARATOR);

        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            forged_presentation,
            Some(attacker_aud.to_string()),
            Some(attacker_nonce.to_string()),
            SDJWTSerializationFormat::Compact,
        )
        .await;

        assert!(
            result.is_err(),
            "Verifier accepted a forged HS256 Key Binding JWT signed with the \
             holder's PUBLIC cnf key bytes as the HMAC secret",
        );
    }

    #[pollster::test]
    async fn reject_sd_jwt_with_future_nbf() {
        // An SD-JWT whose `nbf` is in the future is not yet valid.
        let payload = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "nbf": 1883000000,
            "address": { "country": "DE" }
        });
        let issuer_key = es256_signing_key();
        let signed =
            jsonwebtoken::encode(&Header::new(Algorithm::ES256), &payload, &issuer_key).unwrap();
        let sd_jwt = format!("{signed}~");

        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            sd_jwt,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        match result {
            Ok(_) => panic!("verifier accepted a presentation with a future `nbf`"),
            Err(err) => assert!(
                err.to_string().contains("not yet valid"),
                "expected an immature-signature failure, got: {err}"
            ),
        }
    }

    #[pollster::test]
    async fn verify_presentation_with_past_nbf() {
        // A present `nbf` already in the past must not block verification.
        let user_claims = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "nbf": 1683000000,
            "address": { "country": "DE" }
        });
        let issuer_key = es256_signing_key();
        let signed =
            jsonwebtoken::encode(&Header::new(Algorithm::ES256), &user_claims, &issuer_key)
                .unwrap();
        let sd_jwt = format!("{signed}~");

        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            sd_jwt,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        assert!(
            result.is_ok(),
            "verifier rejected an SD-JWT with a past `nbf`"
        );
    }

    #[pollster::test]
    async fn verify_presentation_without_iss() {
        // `iss` is optional in the Issuer-signed JWT; a pinned-key verifier
        // does not need it.
        let user_claims = json!({
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "iat": 1683000000,
            "address": { "country": "DE" }
        });
        let issuer_key = es256_signing_key();
        let signed =
            jsonwebtoken::encode(&Header::new(Algorithm::ES256), &user_claims, &issuer_key)
                .unwrap();
        let sd_jwt = format!("{signed}~");

        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            sd_jwt,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        assert!(
            result.is_ok(),
            "verifier rejected a validly-signed SD-JWT without `iss`: {:?}",
            result.err()
        );
    }

    #[pollster::test]
    async fn verify_presentation_with_issuer_aud() {
        // An `aud` in the Issuer-signed JWT must not be rejected outright:
        // `expected_aud` applies to the Key Binding JWT, not to this claim.
        let user_claims = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "aud": "https://verifier.example.com",
            "address": { "country": "DE" }
        });
        let issuer_key = es256_signing_key();
        let signed =
            jsonwebtoken::encode(&Header::new(Algorithm::ES256), &user_claims, &issuer_key)
                .unwrap();
        let sd_jwt = format!("{signed}~");

        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            sd_jwt,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        assert!(
            result.is_ok(),
            "verifier rejected a validly-signed SD-JWT whose Issuer JWT carries `aud`: {:?}",
            result.err()
        );
    }

    #[pollster::test]
    async fn verify_propagates_signature_verifier_error() {
        let user_claims = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "address": { "country": "DE" }
        });
        let issuer_key = es256_signing_key();
        let signed =
            jsonwebtoken::encode(&Header::new(Algorithm::ES256), &user_claims, &issuer_key)
                .unwrap();
        let sd_jwt = format!("{signed}~");

        let result = SDJWTVerifier::new(
            erroring_verifier(),
            sd_jwt,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        match result {
            Ok(_) => panic!("verifier accepted an SD-JWT its signature verifier rejected"),
            Err(err) => assert!(
                err.to_string().contains("unknown issuer"),
                "expected the verifier's error, got: {err}"
            ),
        }
    }

    #[pollster::test]
    async fn reject_issuer_jwt_without_alg_header() {
        // The former silent ES256 fallback is gone: a protected header without
        // `alg` is an error, never an assumption.
        let header = base64url_encode(b"{\"typ\":\"JWT\"}");
        let payload = base64url_encode(
            json!({"iss": "https://example.com/issuer"})
                .to_string()
                .as_bytes(),
        );
        let sd_jwt = format!("{header}.{payload}.AAAA~");

        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            sd_jwt,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        match result {
            Ok(_) => panic!("verifier accepted an Issuer JWT without `alg`"),
            Err(err) => assert!(
                err.to_string().contains("missing the `alg`"),
                "expected a missing-`alg` rejection, got: {err}"
            ),
        }
    }

    #[pollster::test]
    async fn reject_issuer_jwt_with_alg_outside_verifier_allowlist() {
        // The header `alg` (ES256) is one the library supports, but the
        // verifier's allowlist admits only ES384: the library must reject the
        // JWT before the verifier's `verify` runs.
        let user_claims = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "address": { "country": "DE" }
        });
        let issuer_key = es256_signing_key();
        let signed =
            jsonwebtoken::encode(&Header::new(Algorithm::ES256), &user_claims, &issuer_key)
                .unwrap();
        let sd_jwt = format!("{signed}~");

        let result = SDJWTVerifier::new(
            es384_only_verifier(),
            sd_jwt,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        match result {
            Ok(_) => panic!("verifier accepted an `alg` outside the verifier's allowlist"),
            Err(err) => assert!(
                err.to_string()
                    .contains("not an allowed verification algorithm for the Issuer-signed JWT"),
                "expected an allowlist rejection, got: {err}"
            ),
        }
    }

    #[pollster::test]
    async fn reject_kb_jwt_with_alg_outside_verifier_allowlist() {
        // A Verifier may restrict which algorithms it accepts for the Key
        // Binding JWT independently of the Issuer JWT: the holder's EdDSA
        // KB-JWT is validly signed, but the verifier allows only ES256 there.
        let user_claims = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "address": { "country": "DE" },
        });
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims.clone(),
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                Some(serde_json::from_str(HOLDER_JWK_KEY_ED25519).unwrap()),
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();

        let presentation = SDJWTHolder::new(
            holder_verifier(),
            Some(holder_kb_signer()),
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
        .create_presentation(
            user_claims.as_object().unwrap().clone(),
            Some("testNonce".to_string()),
            Some("testAud".to_string()),
        )
        .await
        .unwrap();

        let result = SDJWTVerifier::new(
            kb_es256_only_verifier(),
            presentation,
            Some("testAud".to_string()),
            Some("testNonce".to_string()),
            SDJWTSerializationFormat::Compact,
        )
        .await;
        match result {
            Ok(_) => panic!("verifier accepted a KB-JWT `alg` outside the verifier's allowlist"),
            Err(err) => assert!(
                err.to_string()
                    .contains("not an allowed verification algorithm for the Key Binding JWT"),
                "expected a KB allowlist rejection, got: {err}"
            ),
        }
    }

    #[pollster::test]
    async fn reject_presentation_with_unreferenced_disclosure() {
        let user_claims = json!({
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1883000000,
            "address": {
                "street_address": "Schulstr. 12",
                "locality": "Schulpforta",
                "region": "Sachsen-Anhalt",
                "country": "DE"
            }
        });
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims.clone(),
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                None,
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();
        let presentation = SDJWTHolder::new_unverified(sd_jwt, SDJWTSerializationFormat::Compact)
            .unwrap()
            .create_presentation(user_claims.as_object().unwrap().clone(), None, None)
            .await
            .unwrap();

        // Append a syntactically-valid but unreferenced disclosure. The
        // legitimate disclosures still hash and unpack normally; only the
        // injected disclosure is not referenced by any digest in the
        // Issuer-signed JWT, so the verifier must reject per RFC 9901 §7.1.
        let injected = base64url_encode(br#"["unreferencedsalt", "unreferenced_claim", "value"]"#);
        let presentation = presentation.trim_end_matches(COMBINED_SERIALIZATION_FORMAT_SEPARATOR);
        let tampered = format!(
            "{}{}{}{}",
            presentation,
            COMBINED_SERIALIZATION_FORMAT_SEPARATOR,
            injected,
            COMBINED_SERIALIZATION_FORMAT_SEPARATOR,
        );

        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            tampered,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await;

        assert!(
            result.is_err(),
            "Verifier accepted presentation with unreferenced disclosure",
        );
    }

    #[pollster::test]
    async fn verify_presentation_without_exp() {
        let user_claims = json!({
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "address": { "country": "DE" }
        });
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims.clone(),
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                None,
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();

        let presentation = SDJWTHolder::new_unverified(sd_jwt, SDJWTSerializationFormat::Compact)
            .unwrap()
            .create_presentation(user_claims.as_object().unwrap().clone(), None, None)
            .await
            .unwrap();
        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            presentation,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        assert!(result.is_ok(), "verifier rejected `exp`-less SD-JWT");
    }

    /// A compact SD-JWT, signed by the test Issuer key, whose root claims
    /// `disclosed` are each in their own Disclosure, followed by the
    /// Disclosures listed in `presented` (indexes into `disclosed`).
    fn sd_jwt_with_disclosed_claims(disclosed: &[(&str, Value)], presented: &[usize]) -> String {
        use crate::utils::base64_hash;
        let disclosures: Vec<String> = disclosed
            .iter()
            .map(|(name, value)| {
                base64url_encode(json!(["c2FsdA", name, value]).to_string().as_bytes())
            })
            .collect();
        let digests: Vec<String> = disclosures
            .iter()
            .map(|disclosure| base64_hash(disclosure.as_bytes()))
            .collect();
        let payload = json!({
            "iss": "https://example.com/issuer",
            "_sd": digests,
            "_sd_alg": "sha-256",
        });
        let signed = jsonwebtoken::encode(
            &Header::new(Algorithm::ES256),
            &payload,
            &es256_signing_key(),
        )
        .unwrap();
        let mut sd_jwt = signed;
        for index in presented {
            sd_jwt.push('~');
            sd_jwt.push_str(&disclosures[*index]);
        }
        sd_jwt.push('~');
        sd_jwt
    }

    async fn verify_compact(
        sd_jwt: String,
        options: SDJWTVerifierOptions,
    ) -> Result<SDJWTVerifier> {
        SDJWTVerifier::new_with_options(
            verifier_signature_verifier(),
            sd_jwt,
            None,
            None,
            SDJWTSerializationFormat::Compact,
            options,
        )
        .await
    }

    fn assert_invalid_input<T>(result: Result<T>, needle: &str) {
        match result {
            Err(Error::InvalidInput(message)) => {
                assert!(message.contains(needle), "got: {message}")
            }
            Err(other) => panic!("expected InvalidInput containing {needle:?}, got: {other}"),
            Ok(_) => panic!("expected InvalidInput containing {needle:?}, got Ok"),
        }
    }

    #[pollster::test]
    async fn reject_selectively_disclosed_expired_exp() {
        // RFC 9901 §7.1 step 6: validity is checked on the processed payload.
        let sd_jwt = sd_jwt_with_disclosed_claims(&[("exp", json!(1683000300))], &[0]);
        assert_invalid_input(verify_compact(sd_jwt, Default::default()).await, "expired");
    }

    #[pollster::test]
    async fn reject_selectively_disclosed_future_nbf() {
        let sd_jwt = sd_jwt_with_disclosed_claims(&[("nbf", json!(9999999999u64))], &[0]);
        assert_invalid_input(
            verify_compact(sd_jwt, Default::default()).await,
            "not yet valid",
        );
    }

    #[pollster::test]
    async fn accept_selectively_disclosed_valid_exp() {
        let sd_jwt = sd_jwt_with_disclosed_claims(&[("exp", json!(9999999999u64))], &[0]);
        let verifier = verify_compact(sd_jwt, Default::default()).await.unwrap();
        assert_eq!(verifier.verified_claims["exp"], json!(9999999999u64));
    }

    #[pollster::test]
    async fn reject_missing_required_claim() {
        // RFC 9901 §9.7: the Verifier ensures the claims it needs are present.
        let sd_jwt = sd_jwt_with_disclosed_claims(&[("sub", json!("user-1"))], &[0]);
        let options = SDJWTVerifierOptions::default().with_required_claims(&["exp"]);
        assert_invalid_input(verify_compact(sd_jwt, options).await, "`exp`");
    }

    #[pollster::test]
    async fn reject_withheld_required_claim() {
        // The Holder leaves out the Disclosure of a required claim.
        let disclosed = [("exp", json!(9999999999u64)), ("sub", json!("user-1"))];
        let sd_jwt = sd_jwt_with_disclosed_claims(&disclosed, &[1]);
        let options = SDJWTVerifierOptions::default().with_required_claims(&["exp"]);
        assert_invalid_input(verify_compact(sd_jwt, options).await, "`exp`");
    }

    #[pollster::test]
    async fn accept_disclosed_required_claim() {
        let disclosed = [("exp", json!(9999999999u64)), ("sub", json!("user-1"))];
        let sd_jwt = sd_jwt_with_disclosed_claims(&disclosed, &[0, 1]);
        let options = SDJWTVerifierOptions::default().with_required_claims(&["exp", "iss"]);
        assert!(verify_compact(sd_jwt, options).await.is_ok());
    }

    #[pollster::test]
    async fn reject_disclosure_with_reserved_claim_name() {
        use crate::utils::base64_hash;
        let issuer_key = es256_signing_key();
        for reserved in ["_sd", "..."] {
            // A well-formed (3-element) Disclosure that discloses a claim named
            // `_sd` or `...`; RFC 9901 §7.1 requires the Verifier to reject it.
            let disclosure =
                base64url_encode(format!(r#"["salt", "{reserved}", "value"]"#).as_bytes());
            let digest = base64_hash(disclosure.as_bytes());
            let payload = json!({
                "iss": "https://example.com/issuer",
                "iat": 1683000000,
                "_sd": [digest],
                "_sd_alg": "sha-256",
            });
            let signed =
                jsonwebtoken::encode(&Header::new(Algorithm::ES256), &payload, &issuer_key)
                    .unwrap();
            let sd_jwt = format!("{signed}~{disclosure}~");

            let result = SDJWTVerifier::new(
                verifier_signature_verifier(),
                sd_jwt,
                None,
                None,
                SDJWTSerializationFormat::Compact,
            )
            .await;
            assert!(
                result.is_err(),
                "verifier accepted a Disclosure with reserved claim name `{reserved}`",
            );
        }
    }

    #[pollster::test]
    async fn reject_presentation_with_expired_exp() {
        let user_claims = json!({
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1683000300,
            "address": { "country": "DE" }
        });
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims.clone(),
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                None,
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();

        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            sd_jwt,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        match result {
            Ok(_) => panic!("verifier accepted a presentation with an expired `exp`"),
            Err(err) => assert!(
                err.to_string().contains("expired"),
                "expected an expiry failure, got: {err}"
            ),
        }
    }

    #[pollster::test]
    async fn reject_object_property_disclosure_with_wrong_element_count() {
        use crate::utils::base64_hash;
        // A conforming object-property Disclosure is a 3-element array
        // [salt, claim name, claim value]. Craft a malformed 2-element one
        // and reference its digest from the signed `_sd` array.
        let malformed = base64url_encode(br#"["salt", "valuewithoutname"]"#);
        let digest = base64_hash(malformed.as_bytes());
        let payload = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "_sd": [digest],
            "_sd_alg": "sha-256",
        });
        let issuer_key = es256_signing_key();
        let signed =
            jsonwebtoken::encode(&Header::new(Algorithm::ES256), &payload, &issuer_key).unwrap();
        let sd_jwt = format!("{signed}~{malformed}~");

        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            sd_jwt,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        assert!(
            result.is_err(),
            "verifier accepted a malformed (non-3-element) object-property Disclosure",
        );
    }

    #[pollster::test]
    async fn reject_array_element_disclosure_with_wrong_element_count() {
        use crate::utils::base64_hash;
        // A conforming array-element Disclosure is a 2-element array
        // [salt, value]. Craft a malformed 3-element one and reference it
        // via {"...": digest}.
        let malformed = base64url_encode(br#"["salt", "claimname", "value"]"#);
        let digest = base64_hash(malformed.as_bytes());
        let payload = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "arr": [ { "...": digest } ],
            "_sd_alg": "sha-256",
        });
        let issuer_key = es256_signing_key();
        let signed =
            jsonwebtoken::encode(&Header::new(Algorithm::ES256), &payload, &issuer_key).unwrap();
        let sd_jwt = format!("{signed}~{malformed}~");

        let result = SDJWTVerifier::new(
            verifier_signature_verifier(),
            sd_jwt,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        assert!(
            result.is_err(),
            "verifier accepted a malformed (non-2-element) array-element Disclosure",
        );
    }

    #[pollster::test]
    async fn verify_non_default_digests_with_key_binding_in_all_formats() {
        for algorithm in [SDJWTDigestAlgorithm::Sha384, SDJWTDigestAlgorithm::Sha512] {
            for format in [
                SDJWTSerializationFormat::Compact,
                SDJWTSerializationFormat::FlattenedJson,
                SDJWTSerializationFormat::GeneralJson,
            ] {
                let holder_jwk = serde_json::from_str(HOLDER_JWK_KEY_ED25519).unwrap();
                let sd_jwt = SDJWTIssuer::new(issuer_signer())
                    .with_digest_algorithm(algorithm)
                    .issue_sd_jwt(
                        json!({"iss": "https://issuer.example", "email": "alice@example.com", "nationalities": ["DE", "FR"]}),
                        ClaimsForSelectiveDisclosureStrategy::Custom(vec![
                            "$.email",
                            "$.nationalities[0]",
                            "$.nationalities[1]",
                        ]),
                        Some(holder_jwk),
                        true,
                        format.clone(),
                    ).await
                    .unwrap();
                let presentation = SDJWTHolder::new(
                    holder_verifier(),
                    Some(holder_kb_signer()),
                    sd_jwt,
                    format.clone(),
                )
                .await
                .unwrap()
                .create_presentation(
                    json!({"email": true, "nationalities": [false, true]})
                        .as_object()
                        .unwrap()
                        .clone(),
                    Some("nonce".to_string()),
                    Some("audience".to_string()),
                )
                .await
                .unwrap();

                let claims = SDJWTVerifier::new(
                    verifier_signature_verifier(),
                    presentation,
                    Some("audience".to_string()),
                    Some("nonce".to_string()),
                    format.clone(),
                )
                .await
                .unwrap()
                .verified_claims;
                assert_eq!(claims["email"], "alice@example.com");
                assert_eq!(claims["nationalities"], json!(["FR"]));
                assert!(claims.get("_sd_alg").is_none());
            }
        }
    }

    #[pollster::test]
    async fn reject_invalid_digest_algorithms() {
        for sd_alg in [json!("SHA-256"), json!("sha-1"), json!(null), json!(384)] {
            let payload = json!({"iss": "https://issuer.example", "_sd_alg": sd_alg});
            let signed = jsonwebtoken::encode(
                &Header::new(Algorithm::ES256),
                &payload,
                &es256_signing_key(),
            )
            .unwrap();
            let sd_jwt = format!("{signed}~");
            assert!(SDJWTHolder::new(
                holder_verifier(),
                None,
                sd_jwt.clone(),
                SDJWTSerializationFormat::Compact,
            )
            .await
            .is_err());
            assert!(SDJWTVerifier::new(
                verifier_signature_verifier(),
                sd_jwt,
                None,
                None,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .is_err());
        }
    }

    #[pollster::test]
    async fn verify_missing_digest_algorithm_as_sha256() {
        use crate::utils::base64_hash;
        let disclosure = base64url_encode(br#"["salt", "email", "alice@example.com"]"#);
        let payload = json!({"_sd": [base64_hash(disclosure.as_bytes())]});
        let signed = jsonwebtoken::encode(
            &Header::new(Algorithm::ES256),
            &payload,
            &es256_signing_key(),
        )
        .unwrap();
        let sd_jwt = format!("{signed}~{disclosure}~");
        let presentation = SDJWTHolder::new(
            holder_verifier(),
            None,
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
        .create_presentation(
            json!({"email": true}).as_object().unwrap().clone(),
            None,
            None,
        )
        .await
        .unwrap();
        let claims = SDJWTVerifier::new(
            verifier_signature_verifier(),
            presentation,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
        .verified_claims;
        assert_eq!(claims["email"], "alice@example.com");
    }

    #[pollster::test]
    async fn reject_key_binding_hash_with_wrong_digest_algorithm() {
        use sha2::{Digest, Sha256, Sha512};

        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .with_digest_algorithm(SDJWTDigestAlgorithm::Sha512)
            .issue_sd_jwt(
                json!({"email": "alice@example.com"}),
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                Some(serde_json::from_str(HOLDER_JWK_KEY_ED25519).unwrap()),
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();
        let presentation = SDJWTHolder::new(
            holder_verifier(),
            Some(holder_kb_signer()),
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
        .create_presentation(
            json!({"email": true}).as_object().unwrap().clone(),
            Some("nonce".to_string()),
            Some("audience".to_string()),
        )
        .await
        .unwrap();

        let (sd_jwt_part, kb_jwt) = presentation.rsplit_once('~').unwrap();
        let sd_jwt_part = format!("{sd_jwt_part}~");
        let mut kb_payload =
            crate::utils::jwt_payload_decode(kb_jwt.split('.').nth(1).unwrap()).unwrap();
        assert_eq!(
            kb_payload["sd_hash"],
            base64url_encode(&Sha512::digest(sd_jwt_part.as_bytes()))
        );
        kb_payload.insert(
            "sd_hash".to_owned(),
            json!(base64url_encode(&Sha256::digest(sd_jwt_part.as_bytes()))),
        );
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some("kb+jwt".to_owned());
        let wrong_kb_jwt =
            jsonwebtoken::encode(&header, &kb_payload, &holder_ed25519_signing_key()).unwrap();
        let wrong_presentation = format!("{sd_jwt_part}{wrong_kb_jwt}");
        let err = SDJWTVerifier::new(
            verifier_signature_verifier(),
            wrong_presentation,
            Some("audience".to_string()),
            Some("nonce".to_string()),
            SDJWTSerializationFormat::Compact,
        )
        .await
        .err()
        .expect("SHA-256 sd_hash must be rejected for a SHA-512 SD-JWT");
        assert!(err.to_string().contains("Invalid digest in KB-JWT"));
    }
}
