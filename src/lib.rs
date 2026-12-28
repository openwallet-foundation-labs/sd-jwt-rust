// Copyright (c) 2024 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! Selective Disclosure for JSON Web Tokens (SD-JWT,
//! [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901.html)), for Issuers, Holders and Verifiers.
//!
//! An Issuer signs all claims once. The Holder then decides, for each Verifier, which of
//! them to disclose, and the Verifier can still check that the Issuer signed them.
//!
#![doc = include_str!("../assets/sd-jwt-flow.svg")]
//!
//! # Where to start
//!
//! | Role | Type | Guide |
//! |---|---|---|
//! | Issuer | [`SDJWTIssuer`] | [`guide::issuing`] |
//! | Holder | [`SDJWTHolder`] | [`guide::presenting`] |
//! | Verifier | [`SDJWTVerifier`] | [`guide::verifying`] |
//!
//! Keys come in through an [`SDJWTSigner`] and an [`SDJWTSignatureVerifier`], see
//! [`guide::signers`]. The other topics are in the [`guide`].
//!
//! ```
//! # mod support { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/guide/support.rs")); }
//! # use support::*;
//! # #[pollster::main] async fn main() -> Result<()> {
//! # let (issuer_key, issuer_public_key) = (EncodingKey::from_ec_pem(ISSUER_KEY.as_bytes()).unwrap(), DecodingKey::from_ec_pem(ISSUER_PUBLIC_KEY.as_bytes()).unwrap());
//! // Issuer: sign two claims, both selectively disclosable.
//! let signer = SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(issuer_key, "ES256"))?;
//! let sd_jwt = SDJWTIssuer::new(Box::new(signer))
//!     .issue_sd_jwt(
//!         json!({"given_name": "John", "birthdate": "1940-01-01"}),
//!         ClaimsForSelectiveDisclosureStrategy::TopLevel,
//!         None,  // no Key Binding
//!         false, // no decoy digests
//!         SDJWTSerializationFormat::Compact,
//!     )
//!     .await?;
//!
//! // Holder: disclose one of them. Without Key Binding there is no signature to make.
//! let mut holder = SDJWTHolder::new_unverified(sd_jwt, SDJWTSerializationFormat::Compact)?;
//! let disclose = json!({"given_name": true}).as_object().unwrap().clone();
//! let presentation = holder.create_presentation(disclose, None, None).await?;
//!
//! // Verifier: check the Issuer's signature and the Disclosures.
//! let trusted = SDJWTSignatureVerifierBuiltin::new(&["ES256"], None)
//!     .with_issuer_verifying_key(SDJWTKeyWithAlg::new(issuer_public_key, "ES256"))?;
//! let format = SDJWTSerializationFormat::Compact;
//! let verifier = SDJWTVerifier::new(Box::new(trusted), presentation, None, None, format).await?;
//! assert_eq!(verifier.verified_claims, json!({"given_name": "John"}));
//! # Ok(()) }
//! ```
//!
//! The [README](https://github.com/openwallet-foundation-labs/sd-jwt-rust#readme) has an example
//! with Key Binding, the cargo features, and what to check before production use.

use crate::error::{Error, SDJWTComponent};
use crate::utils::{
    base64_standard_decode, base64_standard_encode, base64url_decode, is_same_media_type,
    json_object, jwt_payload_decode, now_seconds, numeric_date,
};

pub use async_trait::async_trait;
#[cfg(feature = "delegate")]
pub use delegate::{ChainBindingMode, ClaimsToForward, DelegateDisclosure, DelegationOptions};
use error::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;
use strum::Display;
#[cfg(feature = "delegate")]
pub use verifier::SDJWTVerifiedDelegation;
pub use {
    crypto_provider::{
        SDJWTKeyRequest, SDJWTKeyWithAlg, SDJWTSignatureRole, SDJWTSignatureVerifier,
        SDJWTSignatureVerifierBuiltin, SDJWTSigner, SDJWTSignerBuiltin, SDJWTSignerHeader,
    },
    digest::SDJWTDigestAlgorithm,
    holder::SDJWTHolder,
    issuer::ClaimsForSelectiveDisclosureStrategy,
    issuer::SDJWTIssuer,
    utils::{MaybeSend, MaybeSync},
    verifier::{KbJwtIatWindow, SDJWTVerifier, SDJWTVerifierOptions},
};

pub mod crypto_provider;
#[cfg(feature = "delegate")]
mod delegate;
#[cfg(feature = "delegate-transaction-data")]
pub use delegate::transaction_data::{
    DelegateFormat, DelegateTransactionData, DelegateTransactionRequest,
    EncodedDelegateTransaction, TransactionHashing,
};
pub mod digest;
mod disclosure;
pub mod error;
#[cfg(any(doc, doctest))]
pub mod guide;
pub mod holder;
pub mod issuer;
mod processing;
mod selection;
#[cfg(feature = "sync")]
pub mod sync;
pub mod utils;
pub mod verifier;

pub const DEFAULT_SIGNING_ALG: &str = "ES256";
pub const ALLOWED_SIGNING_ALGS: &[&str] = &[DEFAULT_SIGNING_ALG];
const SD_DIGESTS_KEY: &str = "_sd";
const DIGEST_ALG_KEY: &str = "_sd_alg";
pub const DEFAULT_DIGEST_ALG: &str = "sha-256";
const CLOCK_SKEW_LEEWAY_SECONDS: u64 = 60;
const SD_LIST_PREFIX: &str = "...";
const _SD_JWT_TYP_HEADER: &str = "sd+jwt";
const KB_JWT_TYP_HEADER: &str = "kb+jwt";
const KB_DIGEST_KEY: &str = "sd_hash";
pub const COMBINED_SERIALIZATION_FORMAT_SEPARATOR: &str = "~";
const JWT_SEPARATOR: &str = ".";
const CNF_KEY: &str = "cnf";
const JWK_KEY: &str = "jwk";
const CRIT_KEY: &str = "crit";
#[cfg(feature = "delegate")]
const KB_SD_JWT_TYP_HEADER: &str = "kb+sd-jwt";
#[cfg(feature = "delegate")]
const KB_SD_JWT_KB_TYP_HEADER: &str = "kb-sd-jwt+kb";
#[cfg(feature = "delegate")]
const ISSUER_JWT_HASH_KEY: &str = "issuer_jwt_hash";
#[cfg(feature = "delegate")]
const DELEGATE_PAYLOAD_KEY: &str = "delegate_payload";

/// The most links a delegation chain may have.
#[cfg(feature = "delegate")]
pub const MAX_DELEGATION_DEPTH: usize = 32;

/// The most Delegate Payload alternatives one link may have.
#[cfg(feature = "delegate")]
pub const MAX_DELEGATE_ALTERNATIVES: usize = 32;

#[derive(Debug)]
#[allow(dead_code)]
pub(crate) struct SDJWTHasSDClaimException(String);

impl SDJWTHasSDClaimException {}

/// SDJWTSerializationFormat is used to determine how an SD-JWT is serialized to String
#[derive(Default, Clone, PartialEq, Debug, Display)]
pub enum SDJWTSerializationFormat {
    /// Flattened JWS JSON representation
    #[default]
    FlattenedJson,
    /// General JWS JSON representation
    GeneralJson,
    /// Base64-encoded representation
    Compact,
}

/// RFC 7515 §4.1.7, §4.1.8: a certificate thumbprint is the base64url
/// encoding of a `len`-byte digest.
fn thumbprint(name: &str, value: Option<String>, len: usize) -> Result<Option<String>> {
    match value {
        Some(value) if base64url_decode(&value).map_or(true, |digest| digest.len() != len) => {
            Err(Error::InvalidInput(format!(
                "`{name}` must be the base64url encoding of a {len}-byte thumbprint"
            )))
        }
        value => Ok(value),
    }
}

/// The JWS protected header, minted (`encode_jws`) and parsed
/// (`parse_protected_header`) by the library — one type for both directions,
/// used instead of `jsonwebtoken::Header` so `alg` can carry any JWS wire
/// name a signer or verifier supports, not just `jsonwebtoken`'s closed enum.
/// [Self::new] is the single chokepoint where `alg` values SD-JWT must never
/// use (`none`, symmetric `HS*`) are rejected: fields are private and both
/// paths construct through it, so neither a minted nor an accepted header can
/// carry one. `x5c` stays in wire form (base64 strings); [Self::x5c_der]
/// decodes it where [SDJWTKeyRequest] needs DER.
#[derive(Serialize, Debug)]
pub(crate) struct ProtectedHeader {
    alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    typ: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x5c: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jwk: Option<Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jku: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x5u: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x5t: Option<String>,
    #[serde(rename = "x5t#S256", skip_serializing_if = "Option::is_none")]
    x5t_s256: Option<String>,
}

impl ProtectedHeader {
    pub(crate) fn new(alg: String, typ: Option<String>) -> Result<Self> {
        crate::crypto_provider::reject_unacceptable_alg(&alg)?;
        Ok(Self {
            alg,
            typ,
            kid: None,
            x5c: None,
            jwk: None,
            jku: None,
            x5u: None,
            x5t: None,
            x5t_s256: None,
        })
    }

    /// The header an [SDJWTSigner] signs under, with the library's `typ`.
    pub(crate) fn from_signer(signer: SDJWTSignerHeader, typ: Option<String>) -> Result<Self> {
        let mut header = Self::new(signer.alg, typ)?;
        header.kid = signer.kid;
        header.x5c = signer.x5c.map(|certs| {
            certs
                .iter()
                .map(|cert| base64_standard_encode(cert))
                .collect()
        });
        header.jwk = signer
            .jwk
            .map(|jwk| {
                let jwk = serde_json::to_value(jwk).unwrap_or_default();
                crate::crypto_provider::check_public_jwk(&jwk)
                    .map_err(|e| Error::InvalidInput(format!("The signer's `jwk` {e}")))?;
                Ok(jwk.as_object().cloned().unwrap_or_default())
            })
            .transpose()?;
        header.jku = signer.jku;
        header.x5u = signer.x5u;
        header.x5t = thumbprint("x5t", signer.x5t, 20)?;
        header.x5t_s256 = thumbprint("x5t#S256", signer.x5t_s256, 32)?;
        Ok(header)
    }

    pub(crate) fn alg(&self) -> &str {
        &self.alg
    }

    pub(crate) fn typ(&self) -> Option<&str> {
        self.typ.as_deref()
    }

    pub(crate) fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    pub(crate) fn jku(&self) -> Option<&str> {
        self.jku.as_deref()
    }

    pub(crate) fn x5u(&self) -> Option<&str> {
        self.x5u.as_deref()
    }

    pub(crate) fn x5t(&self) -> Option<&str> {
        self.x5t.as_deref()
    }

    pub(crate) fn x5t_s256(&self) -> Option<&str> {
        self.x5t_s256.as_deref()
    }

    /// The `jwk` as a JSON string, as [SDJWTKeyRequest] carries it.
    pub(crate) fn jwk_json(&self) -> Option<String> {
        self.jwk
            .as_ref()
            .map(|jwk| Value::Object(jwk.clone()).to_string())
    }

    /// The `x5c` chain base64-decoded to DER, as [SDJWTKeyRequest] carries it.
    pub(crate) fn x5c_der(&self) -> Result<Option<Vec<Vec<u8>>>> {
        self.x5c
            .as_ref()
            .map(|certs| {
                certs
                    .iter()
                    .map(|cert| {
                        base64_standard_decode(cert).map_err(|e| {
                            Error::DeserializationError(format!(
                                "Invalid base64 in `x5c` certificate: {}",
                                e
                            ))
                        })
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()
    }
}

/// Which of the Issuer signatures *present* in a JWS JSON serialized SD-JWT
/// must verify for it to be accepted (RFC 7515 §5.2 leaves this to the
/// application).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SDJWTSignaturePolicy {
    /// Every signature present must verify.
    #[default]
    All,
    /// At least one signature must verify.
    Any,
}

#[derive(Clone, Default)]
pub(crate) struct SDJWTCommon {
    serialization_format: SDJWTSerializationFormat,
    unverified_input_key_binding_jwt: Option<String>,
    /// Compact form of the first Issuer signature — the one `sd_hash` binds to
    /// (RFC 9901 §8.1).
    unverified_sd_jwt: Option<String>,
    /// Every Issuer signature in input order; the first one's `disclosures`
    /// and `kb_jwt` are moved out into `input_disclosures` and
    /// `unverified_input_key_binding_jwt`.
    signatures: Vec<SDJWTGeneralJsonSignature>,
    unverified_input_sd_jwt_payload: Option<Map<String, Value>>,
    hash_to_decoded_disclosure: HashMap<String, Value>,
    hash_to_disclosure: HashMap<String, String>,
    input_disclosures: Vec<String>,
    digest_algorithm: SDJWTDigestAlgorithm,
    #[cfg(feature = "delegate")]
    pub(crate) delegation_chain: Option<delegate::DelegationChain>,
}

#[derive(Default, Serialize, Deserialize, Clone, Eq, PartialEq, Debug)]
pub struct SDJWTFlattenedJson {
    protected: String,
    payload: String,
    signature: String,
    #[serde(default, skip_serializing_if = "SDJWTUnprotectedHeader::is_empty")]
    pub header: SDJWTUnprotectedHeader,
}

#[derive(Default, Serialize, Deserialize, Clone, Eq, PartialEq, Debug)]
pub struct SDJWTGeneralJson {
    payload: String,
    pub signatures: Vec<SDJWTGeneralJsonSignature>,
}

#[derive(Default, Serialize, Deserialize, Clone, Eq, PartialEq, Debug)]
pub struct SDJWTGeneralJsonSignature {
    protected: String,
    signature: String,
    /// Absent on the wire when empty (RFC 7515 §7.2.1).
    #[serde(default, skip_serializing_if = "SDJWTUnprotectedHeader::is_empty")]
    pub header: SDJWTUnprotectedHeader,
}

/// JWS unprotected header of an SD-JWT in JWS JSON Serialization
/// (RFC 9901 §8.1). `disclosures` and `kb_jwt` are only allowed in the first
/// signature's header (§8.3). `kid` is read for key selection when a peer
/// puts it here; this library writes `kid` to the protected header instead.
#[non_exhaustive]
#[derive(Default, Serialize, Deserialize, Clone, Eq, PartialEq, Debug)]
pub struct SDJWTUnprotectedHeader {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosures: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kb_jwt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

impl SDJWTUnprotectedHeader {
    fn is_empty(&self) -> bool {
        self.disclosures.is_none() && self.kb_jwt.is_none() && self.kid.is_none()
    }
}

// Define the SDJWTCommon struct to hold common properties.
impl SDJWTCommon {
    fn parse_protected_header(jwt: &str, component: SDJWTComponent) -> Result<ProtectedHeader> {
        let header_b64 = jwt
            .split(JWT_SEPARATOR)
            .next()
            .ok_or(Error::InvalidInput("Cannot extract JWT header".to_string()))?;
        let decoded = base64url_decode(header_b64)?;
        let header: Value = serde_json::from_slice(&decoded)
            .map_err(|e| Error::DeserializationError(e.to_string()))?;
        let alg = header
            .get("alg")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Error::InvalidInput("JWT header is missing the `alg` parameter".to_string())
            })?
            .to_owned();
        if let Some(reason) = crypto_provider::unacceptable_alg(&alg) {
            return Err(Error::AlgorithmNotAllowed { component, reason });
        }
        // RFC 7515 §5.2 step 5: every `crit` extension must be understood, and
        // this library implements none.
        if header.get(CRIT_KEY).is_some() {
            return Err(Error::InvalidInput(
                "JWT header `crit` extensions are not supported".to_string(),
            ));
        }
        let typ = header.get("typ").and_then(Value::as_str).map(str::to_owned);
        // `ProtectedHeader::new` rejects an unacceptable `alg` too — the
        // chokepoint the minting side passes through.
        let mut protected = ProtectedHeader::new(alg, typ)?;
        protected.kid = header.get("kid").and_then(Value::as_str).map(str::to_owned);
        protected.x5c = header
            .get("x5c")
            .map(|certs| {
                certs
                    .as_array()
                    .ok_or_else(|| Error::InvalidInput("`x5c` must be an array".to_string()))?
                    .iter()
                    .map(|cert| {
                        cert.as_str().map(str::to_owned).ok_or_else(|| {
                            Error::InvalidInput("`x5c` entries must be strings".to_string())
                        })
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        protected.jwk = match header.get("jwk") {
            None => None,
            Some(Value::Object(jwk)) => Some(jwk.clone()),
            Some(_) => {
                return Err(Error::InvalidInput(
                    "`jwk` must be a JSON object".to_string(),
                ))
            }
        };
        protected.jku = Self::string_header_param(&header, "jku")?;
        protected.x5u = Self::string_header_param(&header, "x5u")?;
        protected.x5t = Self::string_header_param(&header, "x5t")?;
        protected.x5t_s256 = Self::string_header_param(&header, "x5t#S256")?;
        Ok(protected)
    }

    /// A header parameter that, when present, must be a string.
    fn string_header_param(header: &Value, name: &str) -> Result<Option<String>> {
        match header.get(name) {
            None => Ok(None),
            Some(Value::String(value)) => Ok(Some(value.clone())),
            Some(_) => Err(Error::InvalidInput(format!("`{name}` must be a string"))),
        }
    }

    /// The key request for one Issuer signature (`jwt` in compact form).
    /// `unprotected_kid` is that signature's unprotected-header `kid`, used
    /// when the protected header has none (both at once is rejected at parse).
    fn build_key_request(
        &self,
        jwt: &str,
        unprotected_kid: Option<&str>,
    ) -> Result<SDJWTKeyRequest> {
        let header = Self::parse_protected_header(jwt, SDJWTComponent::IssuerJwt)?;
        let iss = self
            .unverified_input_sd_jwt_payload
            .as_ref()
            .ok_or(Error::InvalidState("Cannot reference payload".to_string()))?
            .get("iss")
            .and_then(Value::as_str)
            .map(str::to_owned);
        Ok(SDJWTKeyRequest {
            role: SDJWTSignatureRole::IssuerJwt,
            iss,
            kid: header.kid().or(unprotected_kid).map(str::to_owned),
            alg: header.alg().to_owned(),
            x5c: header.x5c_der()?,
            jwk: header.jwk_json(),
            jku: header.jku().map(str::to_owned),
            x5u: header.x5u().map(str::to_owned),
            x5t: header.x5t().map(str::to_owned),
            x5t_s256: header.x5t_s256().map(str::to_owned),
        })
    }

    /// Verify a compact JWS with `signature_verifier` and return its decoded
    /// payload claims. Shared by Issuer-JWT and Key Binding JWT verification so
    /// the signing-input reconstruction stays identical for both. Enforces the
    /// verifier's algorithm allowlist (RFC 8725 §3.1) before invoking
    /// `verify`, so the (attacker-controlled) header `alg` can never select
    /// the verification algorithm regardless of the verifier implementation.
    async fn verify_compact_jws(
        jwt: &str,
        request: &SDJWTKeyRequest,
        signature_verifier: &dyn SDJWTSignatureVerifier,
    ) -> Result<Map<String, Value>> {
        let allowed = signature_verifier.allowed_algs(request.role)?;
        Self::check_allowed_alg(&request.alg, &allowed, request.role.into())?;
        let (protected, payload, signature) = Self::split_jwt(jwt)?;
        let message = format!("{protected}.{payload}");
        let signature = base64url_decode(&signature)?;
        signature_verifier
            .verify(message.as_bytes(), &signature, request)
            .await?;
        jwt_payload_decode(&payload)
    }

    fn check_allowed_alg(alg: &str, allowed: &[String], component: SDJWTComponent) -> Result<()> {
        if allowed.iter().any(|allowed| allowed == alg) {
            return Ok(());
        }
        Err(Error::AlgorithmNotAllowed {
            component,
            reason: format!("JWT `alg` {alg:?} is not an allowed verification algorithm"),
        })
    }

    /// Rejects an Issuer signature whose protected header has none of the `expected` `typ` values.
    fn check_issuer_typ(jwt: &str, expected: Option<&[String]>) -> Result<()> {
        let Some(expected) = expected else {
            return Ok(());
        };
        let header = Self::parse_protected_header(jwt, SDJWTComponent::IssuerJwt)?;
        let found = header.typ();
        if found.is_some_and(|typ| expected.iter().any(|e| is_same_media_type(e, typ))) {
            return Ok(());
        }
        Err(Error::IssuerTypMismatch {
            found: found.map(str::to_owned),
        })
    }

    /// Verifies the Issuer signatures under `signature_policy` and returns the claims.
    async fn process_issuer_jwt(
        &self,
        signature_verifier: &dyn SDJWTSignatureVerifier,
        signature_policy: SDJWTSignaturePolicy,
        expected_typ: Option<&[String]>,
    ) -> Result<Map<String, Value>> {
        let signatures = self.issuer_signature_requests()?;
        Self::verify_issuer_signatures(
            &signatures,
            signature_verifier,
            signature_policy,
            expected_typ,
        )
        .await?;
        self.issuer_claims()
    }

    /// Like [Self::process_issuer_jwt], without verifying any signature.
    fn process_issuer_jwt_unverified(&self) -> Result<Map<String, Value>> {
        self.issuer_signature_requests()?;
        self.issuer_claims()
    }

    /// Each Issuer signature as a compact JWS with its key request.
    fn issuer_signature_requests(&self) -> Result<Vec<(String, SDJWTKeyRequest)>> {
        let (_, payload, _) = Self::split_jwt(self.issuer_jwt()?)?;
        self.signatures
            .iter()
            .map(|signature| {
                let jwt = format!("{}.{payload}.{}", signature.protected, signature.signature);
                let request = self.build_key_request(&jwt, signature.header.kid.as_deref())?;
                Ok((jwt, request))
            })
            .collect()
    }

    /// The Issuer-signed JWT's payload claims, with `exp` and `nbf` checked.
    fn issuer_claims(&self) -> Result<Map<String, Value>> {
        let (_, payload, _) = Self::split_jwt(self.issuer_jwt()?)?;
        let claims = jwt_payload_decode(&payload)?;
        // A present `aud` in the Issuer-signed JWT is deliberately not checked
        // here: `expected_aud` applies to the Key Binding JWT.
        Self::check_validity_period(&claims, SDJWTComponent::IssuerJwt)?;
        Ok(claims)
    }

    fn issuer_jwt(&self) -> Result<&String> {
        self.unverified_sd_jwt
            .as_ref()
            .ok_or(Error::InvalidState("Cannot reference jwt".to_string()))
    }

    /// Verify the Issuer signatures under `signature_policy`; one without an
    /// expected `typ` counts as failed.
    /// [SDJWTSignaturePolicy::All] - the first failure is returned unchanged;
    /// [SDJWTSignaturePolicy::Any] the first success accepts — later
    /// signatures are not offered to `signature_verifier` — and if none
    /// verifies, a single signature's error is returned unchanged while
    /// several are combined into one [Error::InvalidInput].
    async fn verify_issuer_signatures(
        signatures: &[(String, SDJWTKeyRequest)],
        signature_verifier: &dyn SDJWTSignatureVerifier,
        signature_policy: SDJWTSignaturePolicy,
        expected_typ: Option<&[String]>,
    ) -> Result<()> {
        let mut failures = Vec::new();
        for (index, (jwt, request)) in signatures.iter().enumerate() {
            let result = match Self::check_issuer_typ(jwt, expected_typ) {
                Ok(()) => Self::verify_compact_jws(jwt, request, signature_verifier).await,
                Err(err) => Err(err),
            };
            match result {
                Ok(_) if signature_policy == SDJWTSignaturePolicy::Any => return Ok(()),
                Ok(_) => {}
                Err(err) if signature_policy == SDJWTSignaturePolicy::All => return Err(err),
                Err(err) => failures.push((index, &request.kid, err)),
            }
        }
        if failures.is_empty() {
            return Ok(());
        }
        if failures.len() == 1 {
            return Err(failures.remove(0).2);
        }
        let reasons: Vec<String> = failures
            .iter()
            .map(|(index, kid, err)| format!("signature {index} (kid {kid:?}): {err}"))
            .collect();
        Err(Error::InvalidInput(format!(
            "No Issuer signature verified: {}",
            reasons.join("; ")
        )))
    }

    fn check_validity_period(
        payload: &Map<String, Value>,
        component: SDJWTComponent,
    ) -> Result<()> {
        // `exp`/`nbf` are optional and checked only when present. NumericDate
        // may be fractional, so parse as f64; a present-but-non-numeric value
        // fails closed instead of being skipped.
        let now = now_seconds()?;
        if let Some(exp) = numeric_date(payload, "exp")? {
            if exp < now.saturating_sub(CLOCK_SKEW_LEEWAY_SECONDS) as f64 {
                return Err(Error::Expired(component));
            }
        }
        if let Some(nbf) = numeric_date(payload, "nbf")? {
            if nbf > now.saturating_add(CLOCK_SKEW_LEEWAY_SECONDS) as f64 {
                return Err(Error::NotYetValid(component));
            }
        }
        Ok(())
    }

    fn set_digest_algorithm(&mut self, payload: &Map<String, Value>) -> Result<()> {
        self.digest_algorithm = match payload.get(DIGEST_ALG_KEY) {
            None => SDJWTDigestAlgorithm::default(),
            Some(Value::String(name)) => SDJWTDigestAlgorithm::from_name(name)?,
            Some(_) => {
                return Err(Error::InvalidInput(
                    "`_sd_alg` must be a string".to_string(),
                ))
            }
        };
        Ok(())
    }

    fn create_hash_mappings(&mut self) -> Result<()> {
        self.hash_to_decoded_disclosure = HashMap::new();
        self.hash_to_disclosure = HashMap::new();

        for (index, disclosure) in self.input_disclosures.iter().enumerate() {
            let decoded_disclosure = base64url_decode(disclosure).map_err(|err| {
                Error::InvalidDisclosure(format!(
                    "Disclosure {index} is not valid base64url: {err}"
                ))
            })?;
            let decoded_disclosure: Value =
                serde_json::from_slice(&decoded_disclosure).map_err(|err| {
                    Error::InvalidDisclosure(format!("Disclosure {index} is not valid JSON: {err}"))
                })?;

            let hash = self.digest_algorithm.base64_hash(disclosure.as_bytes());
            if self.hash_to_decoded_disclosure.contains_key(&hash) {
                return Err(Error::DuplicateDigestError(hash));
            }
            self.hash_to_decoded_disclosure
                .insert(hash.clone(), decoded_disclosure);
            self.hash_to_disclosure
                .insert(hash.clone(), disclosure.to_owned());
        }

        Ok(())
    }

    fn check_for_sd_claim(the_object: &Value) -> Result<()> {
        match the_object {
            Value::Object(obj) => {
                for (key, value) in obj.iter() {
                    if [SD_DIGESTS_KEY, SD_LIST_PREFIX, DIGEST_ALG_KEY].contains(&key.as_str()) {
                        return Err(Error::DataFieldMismatch(format!(
                            "Claim object cannot have `{}` field",
                            key
                        )));
                    } else {
                        Self::check_for_sd_claim(value)?;
                    }
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    Self::check_for_sd_claim(item)?;
                }
            }
            _ => {}
        }

        Ok(())
    }

    fn parse_compact_sd_jwt(&mut self, sd_jwt_with_disclosures: String) -> Result<()> {
        #[cfg(feature = "delegate")]
        if let Some(chain) = delegate::DelegationChain::try_parse_compact(&sd_jwt_with_disclosures)?
        {
            return self.set_delegation_chain(chain);
        }
        let parts: Vec<&str> = sd_jwt_with_disclosures
            .split(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
            .collect();
        if parts.len() < 2 {
            // minimal number of SD-JWT parts according to the standard
            return Err(Error::InvalidInput(format!(
                "Invalid SD-JWT length: {}",
                parts.len()
            )));
        }
        let mut parts = parts.into_iter();
        let sd_jwt = parts.next().ok_or(Error::IndexOutOfBounds {
            idx: 0,
            length: parts.len(),
            msg: "Invalid SD-JWT".to_string(),
        })?;
        let trailing = parts.next_back().unwrap_or("");
        self.unverified_input_key_binding_jwt = if trailing.is_empty() {
            None
        } else {
            Some(trailing.to_owned())
        };
        self.input_disclosures = parts.map(str::to_owned).collect();
        self.unverified_sd_jwt = Some(sd_jwt.to_owned());

        let mut sd_jwt = sd_jwt.split(JWT_SEPARATOR);
        sd_jwt.next();
        let jwt_body = sd_jwt.next().ok_or(Error::IndexOutOfBounds {
            idx: 1,
            length: 3,
            msg: "Invalid JWT: Cannot extract JWT payload".to_string(),
        })?;
        self.unverified_input_sd_jwt_payload = Some(jwt_payload_decode(jwt_body)?);
        let (protected, _, signature) =
            Self::split_jwt(self.unverified_sd_jwt.as_deref().unwrap_or(""))?;
        self.signatures = vec![SDJWTGeneralJsonSignature {
            protected,
            signature,
            header: SDJWTUnprotectedHeader::default(),
        }];
        Ok(())
    }

    #[cfg(feature = "delegate")]
    fn set_delegation_chain(&mut self, chain: delegate::DelegationChain) -> Result<()> {
        let (protected, payload, signature) = Self::split_jwt(&chain.issuer_jwt)?;
        self.unverified_input_sd_jwt_payload = Some(jwt_payload_decode(&payload)?);
        self.signatures = vec![SDJWTGeneralJsonSignature {
            protected,
            signature,
            header: SDJWTUnprotectedHeader::default(),
        }];
        self.unverified_input_key_binding_jwt = chain.trailing_kb_jwt.clone();
        // Each link's Disclosures are resolved with that link's own `_sd_alg`.
        self.input_disclosures = chain.issuer_disclosures.clone();
        self.unverified_sd_jwt = Some(chain.issuer_jwt.clone());
        self.delegation_chain = Some(chain);
        Ok(())
    }

    fn parse_flattened_json_sd_jwt(&mut self, sd_jwt_with_disclosures: String) -> Result<()> {
        // RFC 7515 §7.2.2: Flattened is processed identically to General, so
        // the object itself is the single `signatures[]` entry.
        let mut parsed = Self::parse_json_object(&sd_jwt_with_disclosures)?;
        let payload = Self::take_json_payload(&mut parsed)?;
        self.parse_json_signatures(payload, vec![Value::Object(parsed)])
    }

    fn parse_general_json_sd_jwt(&mut self, sd_jwt_with_disclosures: String) -> Result<()> {
        let mut parsed = Self::parse_json_object(&sd_jwt_with_disclosures)?;
        let payload = Self::take_json_payload(&mut parsed)?;
        let Some(Value::Array(signatures)) = parsed.remove("signatures") else {
            return Err(Error::DeserializationError(
                "General JSON SD-JWT must contain a `signatures` array".to_string(),
            ));
        };
        self.parse_json_signatures(payload, signatures)
    }

    fn parse_json_object(sd_jwt_with_disclosures: &str) -> Result<Map<String, Value>> {
        json_object(sd_jwt_with_disclosures, "JWS JSON SD-JWT")
    }

    fn take_json_payload(parsed: &mut Map<String, Value>) -> Result<String> {
        match parsed.remove("payload") {
            Some(Value::String(payload)) => Ok(payload),
            _ => Err(Error::DeserializationError(
                "JWS JSON SD-JWT must contain a string `payload`".to_string(),
            )),
        }
    }

    /// Shared tail of the JWS JSON parsers: `signatures` holds the raw
    /// `signatures[]` entries (one for Flattened). The header checks run on the
    /// raw JSON because the typed structs drop unknown members and read a
    /// `null` member as absent.
    fn parse_json_signatures(&mut self, payload: String, signatures: Vec<Value>) -> Result<()> {
        if signatures.is_empty() {
            return Err(Error::InvalidInput(
                "General JSON SD-JWT must contain at least one signature".to_string(),
            ));
        }
        let mut signatures = signatures
            .into_iter()
            .enumerate()
            .map(|(index, signature)| {
                Self::check_signature_headers(index, &signature)?;
                // serde_json's error would repeat a value of the wrong type, such as a Disclosure.
                serde_json::from_value::<SDJWTGeneralJsonSignature>(signature).map_err(|_| {
                    Error::DeserializationError(format!(
                        "Signature {index} must contain a string `signature`; in its `header`, `disclosures` must be an array of strings, `kb_jwt` and `kid` strings"
                    ))
                })
            })
            .collect::<Result<Vec<_>>>()?;
        // RFC 9901 §8.3: the Disclosures and the optional KB-JWT live in the
        // first signature's unprotected header.
        let first = &mut signatures[0];
        self.input_disclosures = first.header.disclosures.take().unwrap_or_default();
        self.unverified_input_key_binding_jwt = first.header.kb_jwt.take();
        self.unverified_sd_jwt = Some(format!("{}.{payload}.{}", first.protected, first.signature));
        self.unverified_input_sd_jwt_payload = Some(jwt_payload_decode(&payload)?);
        self.signatures = signatures;
        #[cfg(feature = "delegate")]
        self.reject_json_chain()?;
        Ok(())
    }

    /// Fails if the JWS JSON input carries a delegation chain, which is only supported in Compact.
    #[cfg(feature = "delegate")]
    fn reject_json_chain(&self) -> Result<()> {
        // A JSON chain nests the next component in `kb_jwt`; a Compact one would put JWTs or `~` there.
        let nested = self
            .unverified_input_key_binding_jwt
            .as_deref()
            .is_some_and(|kb_jwt| {
                kb_jwt.trim_start().starts_with('{')
                    || kb_jwt.contains(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
            });
        let jwt_in_disclosures = self.input_disclosures.iter().any(|d| {
            d.contains(JWT_SEPARATOR) || d.contains(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
        });
        if nested || jwt_in_disclosures {
            return Err(Error::InvalidInput(
                delegate::JSON_CHAIN_UNSUPPORTED.to_string(),
            ));
        }
        Ok(())
    }

    /// Header checks on one raw `signatures[]` entry (`index` 0 is the first):
    /// protected and unprotected Header Parameter names are disjoint
    /// (RFC 7515 §7.2.1, §5.2 step 4), `crit` is not used, and only the first
    /// unprotected header may carry `disclosures` / `kb_jwt` (RFC 9901 §8.3).
    fn check_signature_headers(index: usize, signature: &Value) -> Result<()> {
        let empty = Map::new();
        let unprotected = match signature.get("header") {
            None => &empty,
            Some(Value::Object(header)) => header,
            Some(_) => {
                return Err(Error::DeserializationError(format!(
                    "Unprotected `header` of signature {index} must be a JSON object"
                )))
            }
        };
        let protected = signature
            .get("protected")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Error::DeserializationError(format!(
                    "Signature {index} must contain a string `protected` header"
                ))
            })?;
        let protected: Value = serde_json::from_slice(&base64url_decode(protected)?)
            .map_err(|e| Error::DeserializationError(e.to_string()))?;
        // A non-object protected header is rejected by `parse_protected_header`.
        let protected = protected.as_object().cloned().unwrap_or_default();
        if let Some(name) = unprotected
            .keys()
            .find(|name| protected.contains_key(*name))
        {
            return Err(Error::InvalidInput(format!(
                "Header Parameter {name:?} of signature {index} is present in both the protected and the unprotected header"
            )));
        }
        if unprotected.contains_key(CRIT_KEY) {
            return Err(Error::InvalidInput(format!(
                "Unprotected header of signature {index} must not contain `crit`"
            )));
        }
        if index > 0 {
            if let Some(name) = ["disclosures", "kb_jwt"]
                .into_iter()
                .find(|name| unprotected.contains_key(*name))
            {
                return Err(Error::InvalidInput(format!(
                    "`{name}` must only be present in the first signature's unprotected header, found in signature {index}"
                )));
            }
        }
        Ok(())
    }

    fn parse_sd_jwt(&mut self, sd_jwt_with_disclosures: String) -> Result<()> {
        match self.serialization_format {
            SDJWTSerializationFormat::Compact => self.parse_compact_sd_jwt(sd_jwt_with_disclosures),
            SDJWTSerializationFormat::FlattenedJson => {
                self.parse_flattened_json_sd_jwt(sd_jwt_with_disclosures)
            }
            SDJWTSerializationFormat::GeneralJson => {
                self.parse_general_json_sd_jwt(sd_jwt_with_disclosures)
            }
        }
    }
    /// Splits a signed JWT (`protected.payload.signature`) into its three parts.
    fn split_jwt(jwt: &str) -> Result<(String, String, String)> {
        let parts: Vec<&str> = jwt.split('.').collect();
        let [protected, payload, signature] = parts.as_slice() else {
            return Err(Error::InvalidState(format!(
                "Invalid signed JWT, expected three parts, found {}",
                parts.len()
            )));
        };
        Ok((
            protected.to_string(),
            payload.to_string(),
            signature.to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use crate::error::SDJWTComponent;
    use crate::{utils, SDJWTCommon};
    use serde_json::json;

    #[test]
    fn test_parse_compact_sd_jwt() {
        let mut sdjwt = SDJWTCommon::default();
        let encoded_empty_object = utils::base64url_encode("{}".as_bytes());
        sdjwt
            .parse_compact_sd_jwt(format!(
                "jwt1.{encoded_empty_object}.jwt3~disc1~disc2~kbjwt"
            ))
            .unwrap();
        assert_eq!(
            sdjwt.unverified_sd_jwt.unwrap(),
            format!("jwt1.{encoded_empty_object}.jwt3")
        );
        assert_eq!(
            sdjwt.unverified_input_key_binding_jwt.as_deref(),
            Some("kbjwt")
        );
        assert_eq!(
            sdjwt.input_disclosures,
            vec!["disc1".to_string(), "disc2".to_string()]
        );

        let mut sdjwt = SDJWTCommon::default();
        sdjwt
            .parse_compact_sd_jwt(format!("jwt1.{encoded_empty_object}.jwt3~disc1~disc2~"))
            .unwrap();
        assert!(sdjwt.unverified_input_key_binding_jwt.is_none());
        assert_eq!(
            sdjwt.input_disclosures,
            vec!["disc1".to_string(), "disc2".to_string()]
        );
    }

    #[test]
    fn test_parse_flattened_json_sd_jwt() {
        let mut sdjwt = SDJWTCommon::default();
        let encoded_empty_object = utils::base64url_encode("{}".as_bytes());
        let protected = utils::base64url_encode(br#"{"alg":"ES256"}"#);
        sdjwt.parse_flattened_json_sd_jwt(format!(
            r#"{{"protected":"{protected}","payload":"{encoded_empty_object}","signature":"jwt3","header":{{"disclosures":["disc1","disc2"],"kb_jwt":"kbjwt"}}}}"#
        )).unwrap();
        assert_eq!(
            sdjwt.unverified_sd_jwt.unwrap(),
            format!("{protected}.{encoded_empty_object}.jwt3")
        );
        assert_eq!(sdjwt.unverified_input_key_binding_jwt.unwrap(), "kbjwt");
        assert_eq!(
            sdjwt.input_disclosures,
            vec!["disc1".to_string(), "disc2".to_string()]
        );
    }

    #[test]
    fn test_parse_general_json_rejects_empty_signatures() {
        // `signatures` is a Vec, so serde accepts `[]`; the parser must reject a
        // signature-less input explicitly rather than panic on `signatures[0]`.
        let mut sdjwt = SDJWTCommon::default();
        let err = sdjwt
            .parse_general_json_sd_jwt(r#"{"payload":"e30","signatures":[]}"#.to_string())
            .unwrap_err();
        assert!(
            format!("{err}").contains("at least one signature"),
            "empty `signatures` array should be rejected: {err}"
        );
    }

    #[test]
    fn check_validity_period_rejects_expired_fractional_exp() {
        // A fractional NumericDate in the past must be rejected, not skipped.
        let payload = json!({ "exp": 1000.5 }).as_object().unwrap().clone();
        let err = SDJWTCommon::check_validity_period(&payload, SDJWTComponent::KeyBindingJwt)
            .unwrap_err();
        assert!(format!("{err}").contains("expired"), "got: {err}");
    }

    #[test]
    fn check_validity_period_rejects_non_numeric_exp() {
        // A present-but-non-numeric `exp` fails closed instead of being ignored.
        let payload = json!({ "exp": "1883000000" }).as_object().unwrap().clone();
        let err = SDJWTCommon::check_validity_period(&payload, SDJWTComponent::KeyBindingJwt)
            .unwrap_err();
        assert!(format!("{err}").contains("NumericDate"), "got: {err}");
    }

    #[test]
    fn check_validity_period_rejects_future_fractional_nbf() {
        let payload = json!({ "nbf": 9999999999.0_f64 })
            .as_object()
            .unwrap()
            .clone();
        let err = SDJWTCommon::check_validity_period(&payload, SDJWTComponent::KeyBindingJwt)
            .unwrap_err();
        assert!(format!("{err}").contains("not yet valid"), "got: {err}");
    }

    #[test]
    fn check_validity_period_accepts_absent_and_valid() {
        assert!(SDJWTCommon::check_validity_period(
            &json!({}).as_object().unwrap().clone(),
            SDJWTComponent::KeyBindingJwt
        )
        .is_ok());
        let payload = json!({ "exp": 9999999999_u64, "nbf": 1_u64 })
            .as_object()
            .unwrap()
            .clone();
        assert!(
            SDJWTCommon::check_validity_period(&payload, SDJWTComponent::KeyBindingJwt).is_ok()
        );
    }

    #[test]
    fn test_disallow_reserved_words_as_claim_names() {
        for (claims, reserved) in [
            (json!({ "_sd": "x" }), "_sd"),
            (json!({ "...": "x" }), "..."),
            (json!({ "address": [{ "_sd_alg": "sha-256" }] }), "_sd_alg"),
        ] {
            let err = SDJWTCommon::check_for_sd_claim(&claims).unwrap_err();
            assert!(
                format!("{err}").contains("cannot have"),
                "reserved word `{reserved}` was allowed as a claim name: {err}"
            );
        }
        assert!(
            SDJWTCommon::check_for_sd_claim(&json!({ "address": { "street": "x" } })).is_ok(),
            "a claim object without reserved words was rejected"
        );
    }
}
