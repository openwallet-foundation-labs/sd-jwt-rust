// Copyright (c) 2024 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

use crate::{
    error, SDJWTFlattenedJson, SDJWTGeneralJson, SDJWTSerializationFormat, SDJWTSignaturePolicy,
    SDJWTUnprotectedHeader,
};
use error::{Error, Result, SDJWTComponent};
use serde_json::{Map, Value};
use std::collections::HashMap;
#[cfg(feature = "delegate")]
use std::collections::HashSet;
use std::ops::Add;

use crate::crypto_provider::{self, SDJWTSignatureVerifier, SDJWTSigner};
use crate::utils::now_seconds;
use crate::SDJWTCommon;
#[cfg(feature = "delegate")]
use crate::{
    delegate::{self, ChainBindingMode, ChainLink, DelegationChain},
    DELEGATE_PAYLOAD_KEY, DIGEST_ALG_KEY, ISSUER_JWT_HASH_KEY, MAX_DELEGATION_DEPTH,
};
use crate::{
    COMBINED_SERIALIZATION_FORMAT_SEPARATOR, KB_DIGEST_KEY, KB_JWT_TYP_HEADER, SD_DIGESTS_KEY,
    SD_LIST_PREFIX,
};

/// As a value in `claims_to_disclose`: disclose the claim if the SD-JWT
/// carries it, skip it otherwise.
const OPTIONAL_CLAIM_MARKER: &str = "optional";

/// The Key Binding JWT claims the library sets itself (RFC 9901 §4.3).
const RESERVED_KB_CLAIMS: [&str; 4] = ["iat", "aud", "nonce", KB_DIGEST_KEY];

/// Whether an entry of an array in `claims_to_disclose` asks for the array
/// element at its position: `true`, or the optional marker (an element at a
/// position that exists is always there to disclose).
fn is_disclose_request(claim_to_disclose: &Value) -> bool {
    match claim_to_disclose {
        Value::Bool(disclose) => *disclose,
        Value::String(marker) => marker == OPTIONAL_CLAIM_MARKER,
        _ => false,
    }
}

pub struct SDJWTHolder {
    sd_jwt_engine: SDJWTCommon,
    hs_disclosures: Vec<String>,
    signature_verifier: Option<Box<dyn SDJWTSignatureVerifier>>,
    key_binding_signer: Option<Box<dyn SDJWTSigner>>,
    key_binding_jwt_payload: HashMap<String, Value>,
    serialized_key_binding_jwt: String,
    sd_jwt_payload: Map<String, Value>,
    serialized_sd_jwt: String,
    #[cfg(feature = "delegate")]
    selected_alternative: usize,
    #[cfg(feature = "delegate")]
    withheld_disclosures: HashSet<String>,
}

impl SDJWTHolder {
    /// Build an instance of holder to create one or more presentations based on SD JWT provided by issuer.
    ///
    /// # Arguments
    /// * `signature_verifier` - Verifies the Issuer signature. Use [`SDJWTHolder::new_unverified`] to skip Issuer-signature verification.
    /// * `key_binding_signer` - Signs the Key Binding JWT with the Holder's key; `None` if no presentation needs Key Binding.
    /// * `sd_jwt_with_disclosures` - SD JWT with disclosures in the format specified by `serialization_format`
    /// * `serialization_format` - Serialization format of the SD JWT, see [SDJWTSerializationFormat].
    ///
    /// # Returns
    /// * `SDJWTHolder` - Instance of SDJWTHolder
    ///
    /// # Errors
    /// * `InvalidInput` - If the serialization format is not supported
    /// * `InvalidState` - If the SD JWT data is not valid
    /// * `DeserializationError` - If the SD JWT serialization is not valid
    /// * `AlgorithmNotAllowed` - If the `alg` of the Issuer-signed JWT is not accepted
    pub async fn new(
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
        .await
    }

    /// Like [`SDJWTHolder::new`], with an explicit policy for which Issuer
    /// signatures of a multi-signature (General JSON) SD-JWT must verify;
    /// `new` requires all of them.
    ///
    /// # Arguments
    /// * `signature_verifier` - Verifies the Issuer signatures.
    /// * `key_binding_signer` - Signs the Key Binding JWT with the Holder's key; `None` if no presentation needs Key Binding.
    /// * `sd_jwt_with_disclosures` - SD JWT with disclosures in the format specified by `serialization_format`
    /// * `serialization_format` - Serialization format of the SD JWT, see [SDJWTSerializationFormat].
    /// * `signature_policy` - Which Issuer signatures must verify, see [SDJWTSignaturePolicy].
    pub async fn new_with_policy(
        signature_verifier: Box<dyn SDJWTSignatureVerifier>,
        key_binding_signer: Option<Box<dyn SDJWTSigner>>,
        sd_jwt_with_disclosures: String,
        serialization_format: SDJWTSerializationFormat,
        signature_policy: SDJWTSignaturePolicy,
    ) -> Result<Self> {
        let mut holder = Self::parse(
            sd_jwt_with_disclosures,
            serialization_format,
            Some(signature_verifier),
            key_binding_signer,
        )?;
        let signature_verifier =
            holder
                .signature_verifier
                .as_deref()
                .ok_or(Error::InvalidState(
                    "Missing signature verifier".to_string(),
                ))?;
        let sd_jwt_payload = holder
            .sd_jwt_engine
            .process_issuer_jwt(signature_verifier, signature_policy)
            .await?;
        holder.finish_build(sd_jwt_payload)?;
        Ok(holder)
    }

    /// Like [`SDJWTHolder::new`], but skips the cryptographic Issuer-signature
    /// check — for inputs already verified out of band or for test fixtures.
    /// The keyless checks (header `alg` sanity, `exp`/`nbf` validation) still
    /// run. No Key Binding signer is attached, so `create_presentation` cannot
    /// create a Key Binding JWT.
    ///
    /// # Arguments
    /// * `sd_jwt_with_disclosures` - SD JWT with disclosures in the format specified by `serialization_format`
    /// * `serialization_format` - Serialization format of the SD JWT, see [SDJWTSerializationFormat].
    ///
    /// # Returns
    /// * `SDJWTHolder` - Instance of SDJWTHolder
    ///
    /// # Errors
    /// * `InvalidInput` - If the serialization format is not supported
    /// * `InvalidState` - If the SD JWT data is not valid
    /// * `DeserializationError` - If the SD JWT serialization is not valid
    /// * `AlgorithmNotAllowed` - If the `alg` of the Issuer-signed JWT is not accepted
    pub fn new_unverified(
        sd_jwt_with_disclosures: String,
        serialization_format: SDJWTSerializationFormat,
    ) -> Result<Self> {
        let mut holder = Self::parse(sd_jwt_with_disclosures, serialization_format, None, None)?;
        let sd_jwt_payload = holder.sd_jwt_engine.process_issuer_jwt_unverified()?;
        holder.finish_build(sd_jwt_payload)?;
        Ok(holder)
    }

    /// Parses an SD-JWT received from an Issuer; no signature is checked.
    fn parse(
        sd_jwt_with_disclosures: String,
        serialization_format: SDJWTSerializationFormat,
        signature_verifier: Option<Box<dyn SDJWTSignatureVerifier>>,
        key_binding_signer: Option<Box<dyn SDJWTSigner>>,
    ) -> Result<Self> {
        let mut holder = SDJWTHolder {
            sd_jwt_engine: SDJWTCommon {
                serialization_format,
                ..Default::default()
            },
            hs_disclosures: Vec::new(),
            signature_verifier,
            key_binding_signer,
            key_binding_jwt_payload: HashMap::new(),
            serialized_key_binding_jwt: "".to_string(),
            sd_jwt_payload: Map::new(),
            serialized_sd_jwt: "".to_string(),
            #[cfg(feature = "delegate")]
            selected_alternative: 0,
            #[cfg(feature = "delegate")]
            withheld_disclosures: HashSet::new(),
        };

        holder
            .sd_jwt_engine
            .parse_sd_jwt(sd_jwt_with_disclosures.clone())?;

        if holder
            .sd_jwt_engine
            .unverified_input_key_binding_jwt
            .is_some()
        {
            return Err(Error::InvalidInput(
                "Holder received an SD-JWT+KB; a Key Binding JWT must not be present".to_string(),
            ));
        }

        Ok(holder)
    }

    /// Takes the processed Issuer-signed JWT payload and indexes the Disclosures.
    fn finish_build(&mut self, sd_jwt_payload: Map<String, Value>) -> Result<()> {
        self.sd_jwt_payload = sd_jwt_payload;
        self.sd_jwt_engine
            .set_digest_algorithm(&self.sd_jwt_payload)?;
        self.serialized_sd_jwt = self
            .sd_jwt_engine
            .unverified_sd_jwt
            .take()
            .ok_or(Error::InvalidState("Cannot take jwt".to_string()))?;

        self.sd_jwt_engine.create_hash_mappings()?;

        // RFC 9901 §7.2: the Holder processes the SD-JWT as defined in §7.1.
        let processed = crate::processing::process_payload(
            &self.sd_jwt_payload,
            &self.sd_jwt_engine.hash_to_decoded_disclosure,
        )?;
        let processed = processed.as_object().ok_or_else(|| {
            Error::InvalidState("processed payload is not a JSON object".to_string())
        })?;
        SDJWTCommon::check_validity_period(processed, SDJWTComponent::IssuerJwt)?;

        Ok(())
    }

    /// Create a presentation based on the SD JWT provided by issuer.
    ///
    /// # Arguments
    /// * `claims_to_disclose` - Claims to disclose in the presentation. A claim
    ///   whose value is `true` must exist in the SD-JWT; one whose value is the
    ///   string `"optional"` is disclosed if the SD-JWT carries it and skipped
    ///   otherwise. In an array, `"optional"` discloses the element at its
    ///   position, like `true`; positions do not count decoy digests. For a delegated
    ///   SD-JWT it must be empty; use `withhold_disclosures` instead.
    /// * `nonce` - Nonce to be used in the key-binding JWT
    /// * `aud` - Audience to be used in the key-binding JWT
    ///
    /// # Returns
    /// * `String` - Presentation in the format specified by `serialization_format` in the constructor. It can be either compact or json.
    pub async fn create_presentation(
        &mut self,
        claims_to_disclose: Map<String, Value>,
        nonce: Option<String>,
        aud: Option<String>,
    ) -> Result<String> {
        self.present(claims_to_disclose, nonce, aud, Map::new())
            .await
    }

    /// Like [`SDJWTHolder::create_presentation`], with extra claims in the Key Binding JWT.
    ///
    /// # Arguments
    /// * `claims_to_disclose` - Claims to disclose, as in [`SDJWTHolder::create_presentation`]
    /// * `nonce` - Nonce to be used in the key-binding JWT
    /// * `aud` - Audience to be used in the key-binding JWT
    /// * `kb_claims` - Claims to add to the key-binding JWT, for example OpenID4VP `transaction_data_hashes`
    ///
    /// # Returns
    /// * `String` - Presentation, as from [`SDJWTHolder::create_presentation`]
    ///
    /// # Errors
    /// * `InvalidInput` - If `kb_claims` has `iat`, `aud`, `nonce` or `sd_hash`, which the library sets
    pub async fn create_presentation_with_kb_claims(
        &mut self,
        claims_to_disclose: Map<String, Value>,
        nonce: String,
        aud: String,
        kb_claims: Map<String, Value>,
    ) -> Result<String> {
        if let Some(name) = RESERVED_KB_CLAIMS
            .iter()
            .find(|name| kb_claims.contains_key(**name))
        {
            return Err(Error::InvalidInput(format!(
                "`{name}` cannot be an extra claim of the Key Binding JWT: the library sets it"
            )));
        }
        self.present(claims_to_disclose, Some(nonce), Some(aud), kb_claims)
            .await
    }

    /// Creates a presentation; `kb_claims` are added to its Key Binding JWT.
    async fn present(
        &mut self,
        claims_to_disclose: Map<String, Value>,
        nonce: Option<String>,
        aud: Option<String>,
        kb_claims: Map<String, Value>,
    ) -> Result<String> {
        if nonce.is_some() != aud.is_some() {
            return Err(Error::InvalidInput(
                "Inconsistency in parameters to determine JWT KB by holder".to_string(),
            ));
        }
        self.key_binding_jwt_payload = kb_claims.into_iter().collect();
        self.serialized_key_binding_jwt = Default::default();
        #[cfg(feature = "delegate")]
        if self.sd_jwt_engine.delegation_chain.is_some() {
            if !claims_to_disclose.is_empty() {
                return Err(Error::InvalidInput(
                    "Disclosures of a Delegate SD-JWT are left out with `withhold_disclosures`"
                        .to_string(),
                ));
            }
            return self.create_chain_presentation(nonce, aud).await;
        }
        self.hs_disclosures = self.select_disclosures(&self.sd_jwt_payload, claims_to_disclose)?;

        if let (Some(nonce), Some(aud)) = (nonce, aud) {
            self.serialized_key_binding_jwt = self.create_key_binding_jwt(nonce, aud).await?;
        }

        let sd_jwt_presentation = match self.sd_jwt_engine.serialization_format {
            SDJWTSerializationFormat::Compact => {
                let mut combined: Vec<&str> = Vec::with_capacity(self.hs_disclosures.len() + 2);
                combined.push(&self.serialized_sd_jwt);
                combined.extend(self.hs_disclosures.iter().map(|s| s.as_str()));
                combined.push(&self.serialized_key_binding_jwt);
                combined.join(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
            }
            SDJWTSerializationFormat::FlattenedJson => {
                let (protected, payload, signature) =
                    SDJWTCommon::split_jwt(&self.serialized_sd_jwt)?;
                serde_json::to_string(&SDJWTFlattenedJson {
                    protected,
                    payload,
                    signature,
                    header: self.presentation_unprotected_header(),
                })
                .map_err(|e| Error::DeserializationError(e.to_string()))?
            }
            SDJWTSerializationFormat::GeneralJson => {
                let (_, payload, _) = SDJWTCommon::split_jwt(&self.serialized_sd_jwt)?;
                // Co-signatures are carried over: dropping them would lose
                // the other Issuers' signatures and their `kid`s.
                let mut signatures = self.sd_jwt_engine.signatures.clone();
                signatures[0].header = self.presentation_unprotected_header();
                serde_json::to_string(&SDJWTGeneralJson {
                    payload,
                    signatures,
                })
                .map_err(|e| Error::DeserializationError(e.to_string()))?
            }
        };

        Ok(sd_jwt_presentation)
    }

    /// The first signature's unprotected header in a JWS JSON presentation:
    /// the selected Disclosures, the Key Binding JWT if one was created, and
    /// the `kid` the input carried there, if any.
    fn presentation_unprotected_header(&self) -> SDJWTUnprotectedHeader {
        SDJWTUnprotectedHeader {
            disclosures: Some(self.hs_disclosures.clone()),
            kb_jwt: (!self.serialized_key_binding_jwt.is_empty())
                .then(|| self.serialized_key_binding_jwt.clone()),
            kid: self.sd_jwt_engine.signatures[0].header.kid.clone(),
        }
    }

    fn select_disclosures(
        &self,
        sd_jwt_claims: &Map<String, Value>,
        claims_to_disclose: Map<String, Value>,
    ) -> Result<Vec<String>> {
        let mut hash_to_disclosure = Vec::new();
        let default_list = Vec::new();
        let sd_map: HashMap<&str, (&Value, &str)> = sd_jwt_claims
            .get(SD_DIGESTS_KEY)
            .and_then(Value::as_array)
            .unwrap_or(&default_list)
            .iter()
            .filter_map(|digest| {
                let digest = digest.as_str()?;
                let disclosure = self.sd_jwt_engine.hash_to_decoded_disclosure.get(digest)?;
                let key = disclosure[1].as_str()?;
                Some((key, (&disclosure[2], digest)))
            })
            .collect(); //TODO split to 2 maps
        for (key_to_disclose, value_to_disclose) in claims_to_disclose {
            match value_to_disclose {
                Value::String(marker)
                    if marker == OPTIONAL_CLAIM_MARKER
                        && !sd_map.contains_key(key_to_disclose.as_str())
                        && !sd_jwt_claims.contains_key(&key_to_disclose) =>
                {
                    // An optional claim the SD-JWT does not carry is skipped.
                    continue;
                }
                Value::Bool(true) | Value::Number(_) | Value::String(_) => {
                    /* disclose without children */
                }
                Value::Array(claims_to_disclose) => {
                    if let Some(sd_jwt_claims) = sd_jwt_claims
                        .get(&key_to_disclose)
                        .and_then(Value::as_array)
                    {
                        hash_to_disclosure.append(
                            &mut self.select_disclosures_from_disclosed_list(
                                sd_jwt_claims,
                                &claims_to_disclose,
                            )?,
                        )
                    } else if let Some(sd_jwt_claims) = sd_map
                        .get(key_to_disclose.as_str())
                        .and_then(|(sd, _)| sd.as_array())
                    {
                        hash_to_disclosure.append(
                            &mut self.select_disclosures_from_disclosed_list(
                                sd_jwt_claims,
                                &claims_to_disclose,
                            )?,
                        )
                    }
                }
                Value::Object(claims_to_disclose) if (!claims_to_disclose.is_empty()) => {
                    let sd_jwt_claims = if let Some(next) = sd_jwt_claims
                        .get(&key_to_disclose)
                        .and_then(Value::as_object)
                    {
                        next
                    } else {
                        sd_map
                            .get(key_to_disclose.as_str())
                            .ok_or_else(|| {
                                Error::InvalidState("Requested claim doesn't exist".to_string())
                            })?
                            .0
                            .as_object()
                            .ok_or(Error::ConversionError("json object".to_string()))?
                    };
                    hash_to_disclosure
                        .append(&mut self.select_disclosures(sd_jwt_claims, claims_to_disclose)?);
                }
                Value::Object(_) => { /* disclose without children */ }
                Value::Bool(false) | Value::Null => {
                    // skip unrevealed
                    continue;
                }
            }
            if sd_jwt_claims.contains_key(&key_to_disclose) {
                continue;
            } else if let Some((_, digest)) = sd_map.get(key_to_disclose.as_str()) {
                hash_to_disclosure.push(self.disclosure_for_digest(digest)?.to_owned());
            } else {
                return Err(Error::InvalidState(
                    "Requested claim doesn't exist".to_string(),
                ));
            }
        }

        Ok(hash_to_disclosure)
    }

    /// Whether an array element is a digest with no Disclosure (RFC 9901 §4.2.5).
    fn is_decoy(&self, element: &Value) -> bool {
        match element {
            Value::Object(object) if object.len() == 1 => match object.get(SD_LIST_PREFIX) {
                Some(Value::String(digest)) => {
                    !self.sd_jwt_engine.hash_to_disclosure.contains_key(digest)
                }
                _ => false,
            },
            _ => false,
        }
    }

    /// The Disclosure a digest refers to; the digest is known to have one.
    fn disclosure_for_digest(&self, digest: &str) -> Result<&String> {
        self.sd_jwt_engine
            .hash_to_disclosure
            .get(digest)
            .ok_or_else(|| Error::InvalidState("Disclosure not found for digest".to_string()))
    }

    fn select_disclosures_from_disclosed_list(
        &self,
        sd_jwt_claims: &[Value],
        claims_to_disclose: &[Value],
    ) -> Result<Vec<String>> {
        let mut hash_to_disclosure: Vec<String> = Vec::new();
        // Positions refer to the array as verified, so decoys are not counted.
        let sd_jwt_claims = sd_jwt_claims
            .iter()
            .filter(|element| !self.is_decoy(element));
        for (claim_to_disclose, sd_jwt_claims) in claims_to_disclose.iter().zip(sd_jwt_claims) {
            match (claim_to_disclose, sd_jwt_claims) {
                (request, Value::Object(sd_jwt_claims)) if is_disclose_request(request) => {
                    if let Some(Value::String(digest)) = sd_jwt_claims.get(SD_LIST_PREFIX) {
                        // RFC 9901 §7.1 step 3c.i: a digest with no Disclosure
                        // (a decoy) is ignored.
                        if let Some(disclosure) = self.sd_jwt_engine.hash_to_disclosure.get(digest)
                        {
                            hash_to_disclosure.push(disclosure.to_owned());
                        }
                    }
                }
                (claim_to_disclose, Value::Object(sd_jwt_claims)) => {
                    if let Some(Value::String(digest)) = sd_jwt_claims.get(SD_LIST_PREFIX) {
                        let Some(disclosure) =
                            self.sd_jwt_engine.hash_to_decoded_disclosure.get(digest)
                        else {
                            // A decoy digest: nothing to disclose.
                            continue;
                        };
                        let disclosure = disclosure
                            .as_array()
                            .ok_or(Error::ConversionError("json array".to_string()))?;
                        match (claim_to_disclose, disclosure.get(1)) {
                            (
                                Value::Array(claim_to_disclose),
                                Some(Value::Array(sd_jwt_claims)),
                            ) => {
                                hash_to_disclosure
                                    .push(self.disclosure_for_digest(digest)?.to_owned());
                                hash_to_disclosure.append(
                                    &mut self.select_disclosures_from_disclosed_list(
                                        sd_jwt_claims,
                                        claim_to_disclose,
                                    )?,
                                );
                            }
                            (
                                Value::Object(claim_to_disclose),
                                Some(Value::Object(sd_jwt_claims)),
                            ) => {
                                hash_to_disclosure
                                    .push(self.disclosure_for_digest(digest)?.to_owned());
                                hash_to_disclosure.append(&mut self.select_disclosures(
                                    sd_jwt_claims,
                                    claim_to_disclose.to_owned(),
                                )?);
                            }
                            _ => {}
                        }
                    } else if let Some(claim_to_disclose) = claim_to_disclose.as_object() {
                        hash_to_disclosure.append(
                            &mut self
                                .select_disclosures(sd_jwt_claims, claim_to_disclose.to_owned())?,
                        );
                    }
                }
                (Value::Array(claim_to_disclose), Value::Array(sd_jwt_claims)) => {
                    hash_to_disclosure.append(&mut self.select_disclosures_from_disclosed_list(
                        sd_jwt_claims,
                        claim_to_disclose,
                    )?);
                }
                _ => {}
            }
        }

        Ok(hash_to_disclosure)
    }
    async fn create_key_binding_jwt(&mut self, nonce: String, aud: String) -> Result<String> {
        let sd_hash = self.key_binding_digest_hash();
        self.sign_key_binding_jwt(nonce, aud, sd_hash).await
    }

    /// Signs a Key Binding JWT carrying `sd_hash` and the extra claims already in its payload.
    async fn sign_key_binding_jwt(
        &mut self,
        nonce: String,
        aud: String,
        sd_hash: String,
    ) -> Result<String> {
        let signer = self.key_binding_signer.as_deref().ok_or_else(|| {
            Error::InvalidInput("Key Binding requires a Key Binding signer".to_string())
        })?;
        let header =
            crypto_provider::signer_protected_header(signer, Some(KB_JWT_TYP_HEADER.to_string()))?;
        self.key_binding_jwt_payload
            .insert("nonce".to_string(), nonce.into());
        self.key_binding_jwt_payload
            .insert("aud".to_string(), aud.into());
        self.key_binding_jwt_payload
            .insert("iat".to_string(), now_seconds()?.into());
        self.key_binding_jwt_payload
            .insert(KB_DIGEST_KEY.to_owned(), Value::String(sd_hash));
        crypto_provider::encode_jws(&header, &self.key_binding_jwt_payload, signer).await
    }

    /// The `sd_hash` input for the Key Binding JWT — the counterpart of
    /// `SDJWTVerifier::key_binding_digest_hash` on the presentation side.
    fn key_binding_digest_hash(&self) -> String {
        let mut combined: Vec<&str> = Vec::with_capacity(self.hs_disclosures.len() + 1);
        combined.push(&self.serialized_sd_jwt);
        combined.extend(self.hs_disclosures.iter().map(|s| s.as_str()));
        let combined = combined
            .join(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
            .add(COMBINED_SERIALIZATION_FORMAT_SEPARATOR);
        self.sd_jwt_engine
            .digest_algorithm
            .base64_hash(combined.as_bytes())
    }
}

#[cfg(feature = "delegate")]
impl SDJWTHolder {
    /// Whether this Holder holds a delegation chain rather than a plain SD-JWT.
    pub fn is_delegated(&self) -> bool {
        self.sd_jwt_engine.delegation_chain.is_some()
    }

    /// The number of links in the held chain; 0 for a plain SD-JWT.
    pub fn delegation_depth(&self) -> usize {
        self.sd_jwt_engine
            .delegation_chain
            .as_ref()
            .map_or(0, |chain| chain.links.len())
    }

    /// Appends a link signed with this Holder's Key Binding signer.
    ///
    /// Returns the compact dSD-JWT with the new link; the Holder itself is unchanged.
    /// On re-delegation the previous link is first narrowed to the selected alternative,
    /// see [`SDJWTHolder::select_delegate_alternative`].
    /// The Key Binding signer must hold the key the preceding component binds in `cnf`;
    /// the Holder cannot check this.
    ///
    /// # Arguments
    /// * `delegate_payloads` - The Delegate Payload alternatives, JSON objects that either
    ///   all carry `cnf` (the link can be delegated further) or none does. Each becomes an
    ///   array-element Disclosure; a presentation discloses one of them.
    /// * `aud` - The party delegated to, put in the link's `aud`.
    /// * `nonce` - The link's `nonce`.
    /// * `claims_to_disclose` - First delegation only: which Issuer Disclosures to forward,
    ///   as in [`SDJWTHolder::create_presentation`]; `None` forwards every Issuer Disclosure the Holder has.
    /// * `drop_disclosures` - Re-delegation only: Disclosures to remove from the chain. The
    ///   last link's are always removable, an earlier component's only if the link after it
    ///   binds with `issuer_jwt_hash`.
    /// * `binding_mode` - How the new link binds to the component before it.
    ///
    /// # Errors
    /// * `InvalidDelegatePayload` - If the alternatives are empty, more than [`crate::MAX_DELEGATE_ALTERNATIVES`], not objects, contain `_sd`
    ///   or `...`, or disagree on having `cnf`
    /// * `InvalidInput` - If there is no Key Binding signer, `aud` or `nonce` is empty, the
    ///   serialization is not compact, the preceding component binds no key, the selected
    ///   alternative is missing, or the Disclosure arguments do not fit this delegation
    /// * `ChainDepthLimitExceeded` - If the chain already has [`MAX_DELEGATION_DEPTH`] links
    pub async fn delegate(
        &mut self,
        delegate_payloads: Vec<Value>,
        aud: String,
        nonce: String,
        claims_to_disclose: Option<Map<String, Value>>,
        drop_disclosures: Option<HashSet<String>>,
        binding_mode: ChainBindingMode,
    ) -> Result<String> {
        let disclosures = delegate_payloads
            .into_iter()
            .map(crate::DelegateDisclosure::new)
            .collect::<Result<Vec<_>>>()?;
        self.delegate_with_disclosures(
            disclosures,
            aud,
            nonce,
            crate::DelegationOptions {
                claims_to_disclose,
                drop_disclosures,
                binding_mode,
                digest_algorithm: None,
            },
        )
        .await
    }

    /// Delegate using the supplied encoded alternatives and their nested Disclosures.
    ///
    /// Top-level `iss`, `aud`, `exp`, `nbf` and `cnf` must not be selectively disclosable (RFC 9901 §9.7).
    pub async fn delegate_with_disclosures(
        &mut self,
        disclosures: Vec<crate::DelegateDisclosure>,
        aud: String,
        nonce: String,
        options: crate::DelegationOptions,
    ) -> Result<String> {
        self.append_link(aud, nonce, options, |algorithm| {
            Ok((
                delegate::link_alternatives(disclosures, algorithm)?,
                Map::new(),
            ))
        })
        .await
    }

    /// Appends a link that signs the delegation transactions in `request`.
    #[cfg(feature = "delegate-transaction-data")]
    pub async fn delegate_from_transaction_data(
        &mut self,
        request: &crate::DelegateTransactionRequest,
        aud: String,
        nonce: String,
        mut options: crate::DelegationOptions,
    ) -> Result<String> {
        let (algorithm, alternatives, claims) = request.prepare(options.digest_algorithm)?;
        options.digest_algorithm = Some(algorithm);
        self.append_link(aud, nonce, options, |_| Ok((alternatives, claims)))
            .await
    }

    async fn append_link(
        &mut self,
        aud: String,
        nonce: String,
        options: crate::DelegationOptions,
        prepare: impl FnOnce(
            crate::SDJWTDigestAlgorithm,
        ) -> Result<(delegate::LinkAlternatives, Map<String, Value>)>,
    ) -> Result<String> {
        let crate::DelegationOptions {
            claims_to_disclose,
            drop_disclosures,
            binding_mode,
            digest_algorithm,
        } = options;
        if self.sd_jwt_engine.serialization_format != SDJWTSerializationFormat::Compact {
            return Err(Error::InvalidInput(
                "Delegation chains are only supported in compact serialization".to_string(),
            ));
        }
        if aud.is_empty() || nonce.is_empty() {
            return Err(Error::InvalidInput(
                "A delegation link needs a non-empty `aud` and `nonce`".to_string(),
            ));
        }
        let depth = self.delegation_depth() + 1;
        if depth > MAX_DELEGATION_DEPTH {
            return Err(Error::ChainDepthLimitExceeded(depth));
        }
        let signer = self.key_binding_signer.as_deref().ok_or_else(|| {
            Error::InvalidInput("Delegation requires a Key Binding signer".to_string())
        })?;

        let mut chain = match self.sd_jwt_engine.delegation_chain.clone() {
            None => {
                let chain = self.first_hop_chain(claims_to_disclose, drop_disclosures)?;
                let forwarded = delegate::apply_disclosures(
                    &self.sd_jwt_payload,
                    &chain.issuer_disclosures,
                    self.sd_jwt_engine.digest_algorithm,
                )?;
                if !delegate::binds_a_jwk(&forwarded) {
                    return Err(Error::InvalidInput(
                        "The SD-JWT binds no key (`cnf.jwk`), so it cannot be delegated"
                            .to_string(),
                    ));
                }
                chain
            }
            Some(chain) => {
                // The selection indexes the alternatives as received, before any drop.
                let selected = chain
                    .links
                    .last()
                    .map(|last| {
                        delegate::disclosed_alternative_digest(last, self.selected_alternative)
                    })
                    .transpose()?;
                let mut chain =
                    self.redelegated_chain(chain, claims_to_disclose, drop_disclosures)?;
                let n = chain.links.len().saturating_sub(1);
                if let (Some(last), Some(selected)) = (chain.links.last_mut(), selected) {
                    if !delegate::link_binds_a_key(n, last)? {
                        return Err(Error::InvalidInput(
                            "The last link binds no key (`cnf`), so it cannot be delegated further"
                                .to_string(),
                        ));
                    }
                    delegate::narrow_to_digest(last, selected.as_deref())?;
                    if !delegate::narrowed_alternative_binds_a_jwk(last)? {
                        return Err(Error::InvalidInput(
                            "The selected alternative binds no key (`cnf.jwk`), so it cannot be delegated further"
                                .to_string(),
                        ));
                    }
                }
                delegate::ensure_narrowed(&chain.links)?;
                chain
            }
        };
        let (preceding_jwt, preceding_disclosures, algorithm) = match chain.links.last() {
            None => (
                &chain.issuer_jwt,
                &chain.issuer_disclosures,
                self.sd_jwt_engine.digest_algorithm,
            ),
            Some(link) => (
                &link.jwt,
                &link.disclosures,
                delegate::component_digest_algorithm(&link.payload)?,
            ),
        };
        let (binding_key, binding_hash) = match binding_mode {
            ChainBindingMode::SdHash => (
                KB_DIGEST_KEY,
                delegate::compute_sd_hash(preceding_jwt, preceding_disclosures, algorithm),
            ),
            ChainBindingMode::IssuerJwtHash => (
                ISSUER_JWT_HASH_KEY,
                delegate::compute_issuer_jwt_hash(preceding_jwt, algorithm),
            ),
        };
        let algorithm = digest_algorithm.unwrap_or(algorithm);
        let (alternatives, mut payload) = prepare(algorithm)?;
        payload.insert(
            DELEGATE_PAYLOAD_KEY.to_owned(),
            Value::Array(alternatives.stubs),
        );
        payload.insert(DIGEST_ALG_KEY.to_owned(), algorithm.name().into());
        payload.insert("iat".to_owned(), now_seconds()?.into());
        payload.insert("aud".to_owned(), aud.into());
        payload.insert("nonce".to_owned(), nonce.into());
        payload.insert(binding_key.to_owned(), binding_hash.into());
        let header =
            crypto_provider::signer_protected_header(signer, Some(alternatives.typ.to_owned()))?;
        let jwt = crypto_provider::encode_jws(&header, &payload, signer).await?;

        chain.links.push(ChainLink {
            jwt,
            payload,
            disclosures: alternatives.disclosures,
        });
        Ok(chain.serialize_compact())
    }

    /// Chooses which Delegate Payload alternative of the last link a presentation discloses.
    ///
    /// `index` counts only the alternatives the link discloses, in `delegate_payload` order,
    /// the same index as in a Verifier's `delegation.delegate_payloads`; it is 0 until this is
    /// called. An index the link does not have fails the presentation.
    /// [`SDJWTHolder::delegate`] narrows the last link to the same alternative before re-delegating.
    pub fn select_delegate_alternative(&mut self, index: usize) {
        self.selected_alternative = index;
    }

    /// Chooses the Disclosures a presentation of the held chain leaves out.
    ///
    /// Takes encoded Disclosures; each call replaces the previous set, which is empty at first.
    /// The last link's can always be withheld, an earlier component's only if the link after it
    /// binds with `issuer_jwt_hash`. A Disclosure that is not in the chain or cannot be withheld
    /// fails the presentation. [`SDJWTHolder::delegate`] uses its own `drop_disclosures` instead.
    pub fn withhold_disclosures(&mut self, disclosures: HashSet<String>) {
        self.withheld_disclosures = disclosures;
    }

    /// The chain a first delegation starts from: the Issuer JWT and the forwarded Disclosures.
    fn first_hop_chain(
        &self,
        claims_to_disclose: Option<Map<String, Value>>,
        drop_disclosures: Option<HashSet<String>>,
    ) -> Result<DelegationChain> {
        if drop_disclosures.is_some() {
            return Err(Error::InvalidInput(
                "`drop_disclosures` applies to re-delegation; use `claims_to_disclose`".to_string(),
            ));
        }
        let issuer_disclosures = match claims_to_disclose {
            None => self.sd_jwt_engine.input_disclosures.clone(),
            Some(claims) => self.select_disclosures(&self.sd_jwt_payload, claims)?,
        };
        Ok(DelegationChain {
            issuer_jwt: self.serialized_sd_jwt.clone(),
            issuer_disclosures,
            links: Vec::new(),
            trailing_kb_jwt: None,
        })
    }

    /// The held chain prepared for another link, without `drop_disclosures`.
    fn redelegated_chain(
        &self,
        chain: DelegationChain,
        claims_to_disclose: Option<Map<String, Value>>,
        drop_disclosures: Option<HashSet<String>>,
    ) -> Result<DelegationChain> {
        if claims_to_disclose.is_some() {
            return Err(Error::InvalidInput(
                "`claims_to_disclose` applies to the first delegation; use `drop_disclosures`"
                    .to_string(),
            ));
        }
        self.without_disclosures(chain, &drop_disclosures.unwrap_or_default())
    }

    /// `chain` with `drops` removed where no `sd_hash` binding covers them.
    fn without_disclosures(
        &self,
        mut chain: DelegationChain,
        drops: &HashSet<String>,
    ) -> Result<DelegationChain> {
        if drops.is_empty() {
            return Ok(chain);
        }
        // Component n is the Issuer for 0 and link n-1 otherwise; link n binds it.
        let bindings: Vec<Option<ChainBindingMode>> = chain
            .links
            .iter()
            .map(delegate::link_binding_mode)
            .collect();
        let last = chain.links.len();
        let mut dropped: HashSet<String> = HashSet::new();
        let segments = std::iter::once(&mut chain.issuer_disclosures)
            .chain(chain.links.iter_mut().map(|link| &mut link.disclosures));
        for (component, disclosures) in segments.enumerate() {
            let droppable = component == last
                || bindings.get(component) == Some(&Some(ChainBindingMode::IssuerJwtHash));
            for disclosure in disclosures.iter().filter(|d| drops.contains(*d)) {
                if !droppable {
                    return Err(Error::InvalidInput(format!(
                        "Cannot drop a Disclosure of chain component {component}: the next link's `sd_hash` covers it"
                    )));
                }
                dropped.insert(disclosure.clone());
            }
            disclosures.retain(|d| !drops.contains(d));
        }
        if dropped.len() != drops.len() {
            return Err(Error::InvalidInput(
                "A Disclosure to leave out is not in the chain".to_string(),
            ));
        }
        self.check_earlier_components(&chain)?;
        Ok(chain)
    }

    /// Fails if a component before the last link has lost a Disclosure it needs.
    fn check_earlier_components(&self, chain: &DelegationChain) -> Result<()> {
        let incomplete = |component: usize, e: Error| {
            Error::InvalidInput(format!(
                "Chain component {component} is invalid without the Disclosures left out: {e}"
            ))
        };
        let binds_a_key = |payload: Value| {
            if delegate::binds_a_jwk(&payload) {
                Ok(())
            } else {
                Err(Error::InvalidInput("it binds no key (`cnf.jwk`)".into()))
            }
        };
        delegate::apply_disclosures(
            &self.sd_jwt_payload,
            &chain.issuer_disclosures,
            self.sd_jwt_engine.digest_algorithm,
        )
        .and_then(binds_a_key)
        .map_err(|e| incomplete(0, e))?;
        let earlier = chain.links.len().saturating_sub(1);
        for (n, link) in chain.links.iter().take(earlier).enumerate() {
            delegate::component_digest_algorithm(&link.payload)
                .and_then(|algorithm| {
                    delegate::resolve_alternatives(
                        n,
                        &link.payload,
                        &link.disclosures,
                        algorithm,
                        false,
                    )
                })
                .and_then(|mut alternatives| binds_a_key(Value::Object(alternatives.remove(0))))
                .map_err(|e| incomplete(n + 1, e))?;
        }
        Ok(())
    }

    /// Presents the held chain with the selected alternative of its last link.
    async fn create_chain_presentation(
        &mut self,
        nonce: Option<String>,
        aud: Option<String>,
    ) -> Result<String> {
        let chain = self
            .sd_jwt_engine
            .delegation_chain
            .clone()
            .ok_or_else(|| Error::InvalidState("No delegation chain".to_string()))?;
        let no_link = || Error::InvalidState("The delegation chain has no link".to_string());
        // The selection indexes the alternatives as received, before any is left out.
        let selected = delegate::disclosed_alternative_digest(
            chain.links.last().ok_or_else(no_link)?,
            self.selected_alternative,
        )?;
        let mut chain = self.without_disclosures(chain, &self.withheld_disclosures)?;
        let n = chain.links.len().saturating_sub(1);
        let last = chain.links.last_mut().ok_or_else(no_link)?;
        delegate::narrow_to_digest(last, selected.as_deref())?;
        let key_binding = match (nonce, aud) {
            (Some(nonce), Some(aud)) if delegate::link_binds_a_key(n, last)? => {
                let algorithm = delegate::component_digest_algorithm(&last.payload)?;
                let sd_hash = delegate::compute_sd_hash(&last.jwt, &last.disclosures, algorithm);
                Some((nonce, aud, sd_hash))
            }
            (Some(_), Some(_)) => {
                return Err(Error::InvalidInput(
                    "The last link binds no key (`cnf`), so no final KB-JWT can follow it"
                        .to_string(),
                ))
            }
            _ => None,
        };
        delegate::ensure_narrowed(&chain.links)?;
        if let Some((nonce, aud, sd_hash)) = key_binding {
            chain.trailing_kb_jwt = Some(self.sign_key_binding_jwt(nonce, aud, sd_hash).await?);
        }
        Ok(chain.serialize_compact())
    }
}

#[cfg(all(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
mod tests {
    use crate::issuer::ClaimsForSelectiveDisclosureStrategy;
    use crate::{SDJWTHolder, SDJWTIssuer};
    use crate::{SDJWTSerializationFormat, COMBINED_SERIALIZATION_FORMAT_SEPARATOR};
    use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header};
    use serde_json::{json, Map, Value};
    use std::collections::HashSet;

    const PRIVATE_ISSUER_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgUr2bNKuBPOrAaxsR\nnbSH6hIhmNTxSGXshDSUD1a1y7ihRANCAARvbx3gzBkyPDz7TQIbjF+ef1IsxUwz\nX1KWpmlVv+421F7+c1sLqGk4HUuoVeN8iOoAcE547pJhUEJyf5Asc6pP\n-----END PRIVATE KEY-----\n";
    const PUBLIC_ISSUER_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEb28d4MwZMjw8+00CG4xfnn9SLMVM\nM19SlqZpVb/uNtRe/nNbC6hpOB1LqFXjfIjqAHBOeO6SYVBCcn+QLHOqTw==\n-----END PUBLIC KEY-----\n";

    fn es256_signing_key() -> EncodingKey {
        EncodingKey::from_ec_pem(PRIVATE_ISSUER_PEM.as_bytes()).unwrap()
    }

    fn es256_verifying_key() -> DecodingKey {
        DecodingKey::from_ec_pem(PUBLIC_ISSUER_PEM.as_bytes()).unwrap()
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

    fn issuer_verifier() -> crate::SDJWTSignatureVerifierBuiltin {
        crate::SDJWTSignatureVerifierBuiltin::new(crate::ALLOWED_SIGNING_ALGS, None)
            .with_issuer_verifying_key(crate::SDJWTKeyWithAlg::new(
                es256_verifying_key(),
                crate::DEFAULT_SIGNING_ALG,
            ))
            .unwrap()
    }

    /// Signature verifier that runs the caller's `assert` closure against the
    /// [crate::SDJWTKeyRequest] the library hands to `verify` — pinning the
    /// library→verifier key-selection contract (unverified `iss`/`kid`/`x5c`
    /// arrive as documented) or simulating a verifier-side rejection — then
    /// delegates the actual verification to the builtin.
    fn key_request_asserting_verifier<F>(assert: F) -> Box<dyn crate::SDJWTSignatureVerifier>
    where
        F: Fn(&crate::SDJWTKeyRequest) -> crate::error::Result<()> + Send + Sync + 'static,
    {
        struct KeyRequestAssertingVerifier<F> {
            assert: F,
        }
        #[crate::async_trait]
        impl<F: Fn(&crate::SDJWTKeyRequest) -> crate::error::Result<()> + Send + Sync>
            crate::SDJWTSignatureVerifier for KeyRequestAssertingVerifier<F>
        {
            async fn verify(
                &self,
                message: &[u8],
                signature: &[u8],
                request: &crate::SDJWTKeyRequest,
            ) -> crate::error::Result<()> {
                (self.assert)(request)?;
                issuer_verifier().verify(message, signature, request).await
            }
            fn allowed_algs(
                &self,
                _: crate::SDJWTSignatureRole,
            ) -> crate::error::Result<Vec<String>> {
                Ok(vec![crate::DEFAULT_SIGNING_ALG.to_string()])
            }
        }
        Box::new(KeyRequestAssertingVerifier { assert })
    }

    /// Signer whose `sign` fails, for exercising error propagation from Key
    /// Binding JWT signing.
    fn kb_sign_failing_signer() -> Box<dyn crate::SDJWTSigner> {
        struct KbSignFailingSigner;
        #[crate::async_trait]
        impl crate::SDJWTSigner for KbSignFailingSigner {
            fn header(&self) -> crate::error::Result<crate::SDJWTSignerHeader> {
                Ok(crate::SDJWTSignerHeader::new(crate::DEFAULT_SIGNING_ALG))
            }
            async fn sign(&self, _: &[u8]) -> crate::error::Result<Vec<u8>> {
                Err(crate::error::Error::KeyNotFound(
                    "keystore unavailable".to_string(),
                ))
            }
        }
        Box::new(KbSignFailingSigner)
    }

    async fn issue_compact(claims: &Value, add_decoy_claims: bool) -> String {
        SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                claims.clone(),
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                None,
                add_decoy_claims,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap()
    }

    fn name_and_nationalities() -> Value {
        json!({
            "iss": "https://example.com/issuer",
            "exp": 1883000000,
            "name": "Alice",
            "nationalities": ["DE", "US"]
        })
    }

    /// Presents `claims_to_disclose` from a compact SD-JWT without Key Binding.
    async fn present(sd_jwt: String, claims_to_disclose: Value) -> crate::error::Result<String> {
        SDJWTHolder::new_unverified(sd_jwt, SDJWTSerializationFormat::Compact)
            .unwrap()
            .create_presentation(claims_to_disclose.as_object().unwrap().clone(), None, None)
            .await
    }

    /// The Disclosures of a compact presentation, decoded.
    fn presented_disclosures(presentation: &str) -> Vec<Value> {
        presentation
            .split(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
            .skip(1)
            .filter(|part| !part.is_empty())
            .map(|part| {
                serde_json::from_slice(&crate::utils::base64url_decode(part).unwrap()).unwrap()
            })
            .collect()
    }

    /// A Disclosure for `content` and its sha-256 digest.
    fn disclosure_and_digest(content: Value) -> (String, String) {
        let disclosure = crate::utils::base64url_encode(content.to_string().as_bytes());
        let digest = crate::utils::base64_hash(disclosure.as_bytes());
        (disclosure, digest)
    }

    /// A compact SD-JWT signed by the test Issuer key with `payload`, followed
    /// by `disclosures`.
    fn signed_sd_jwt(payload: Value, disclosures: &[String]) -> String {
        let issuer_jwt = jsonwebtoken::encode(
            &Header::new(Algorithm::ES256),
            &payload,
            &es256_signing_key(),
        )
        .unwrap();
        let mut sd_jwt = issuer_jwt;
        for disclosure in disclosures {
            sd_jwt.push('~');
            sd_jwt.push_str(disclosure);
        }
        sd_jwt.push('~');
        sd_jwt
    }

    /// The error `SDJWTHolder::new` returns for `sd_jwt`.
    async fn holder_error(sd_jwt: String) -> crate::error::Error {
        match SDJWTHolder::new(
            Box::new(issuer_verifier()),
            None,
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await
        {
            Ok(_) => panic!("Holder accepted an SD-JWT a Verifier must reject"),
            Err(err) => err,
        }
    }

    async fn assert_both_reject(token: String) {
        let _ = holder_error(token.clone()).await;
        assert!(crate::verifier::SDJWTVerifier::new(
            Box::new(issuer_verifier()),
            token,
            None,
            None,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .is_err());
    }

    #[rstest::rstest]
    #[case(json!({"_sd": "bad"}))]
    #[case(json!({"address": {"_sd": null}}))]
    #[pollster::test]
    async fn reject_non_array_sd(#[case] mut payload: Value) {
        payload["iss"] = json!("https://example.com/issuer");
        assert_both_reject(signed_sd_jwt(payload, &[])).await;
    }

    #[rstest::rstest]
    #[case(json!([123, "name", "Alice"]))]
    #[case(json!(["salt", "address", {"_sd": {}}]))]
    #[case(json!(["salt", "address", {"_sd_alg": "sha-512"}]))]
    #[case(json!(["salt", "_sd_alg", "sha-384"]))]
    #[pollster::test]
    async fn reject_invalid_object_disclosure(#[case] content: Value) {
        let (disclosure, digest) = disclosure_and_digest(content);
        let payload = json!({
            "iss": "https://example.com/issuer",
            "_sd_alg": "sha-256",
            "_sd": [digest]
        });
        assert_both_reject(signed_sd_jwt(payload, &[disclosure])).await;
    }

    #[pollster::test]
    async fn reject_non_string_array_disclosure_salt() {
        let (disclosure, digest) = disclosure_and_digest(json!([null, "DE"]));
        let payload = json!({
            "iss": "https://example.com/issuer",
            "countries": [{"...": digest}]
        });
        assert_both_reject(signed_sd_jwt(payload, &[disclosure])).await;
    }

    #[pollster::test]
    async fn holder_rejects_object_disclosure_with_two_elements() {
        // RFC 9901 §7.2 has the Holder process the SD-JWT as in §7.1.
        let (disclosure, digest) = disclosure_and_digest(json!(["c2FsdA", "name"]));
        let payload =
            json!({"iss": "https://example.com/issuer", "_sd": [digest], "_sd_alg": "sha-256"});
        let err = holder_error(signed_sd_jwt(payload, &[disclosure])).await;
        assert!(
            matches!(err, crate::error::Error::InvalidDisclosure(_)),
            "got: {err}"
        );
    }

    #[pollster::test]
    async fn holder_rejects_unreferenced_disclosure() {
        let (referenced, digest) = disclosure_and_digest(json!(["c2FsdA", "name", "Alice"]));
        let (unreferenced, _) = disclosure_and_digest(json!(["c2FsdA", "age", 42]));
        let payload =
            json!({"iss": "https://example.com/issuer", "_sd": [digest], "_sd_alg": "sha-256"});
        let err = holder_error(signed_sd_jwt(payload, &[referenced, unreferenced])).await;
        assert!(
            matches!(err, crate::error::Error::InvalidDisclosure(_)),
            "got: {err}"
        );
    }

    #[pollster::test]
    async fn holder_rejects_repeated_digest() {
        let (disclosure, digest) = disclosure_and_digest(json!(["c2FsdA", "name", "Alice"]));
        let payload = json!({
            "iss": "https://example.com/issuer",
            "_sd": [digest],
            "alias": {"_sd": [digest]},
            "_sd_alg": "sha-256"
        });
        let err = holder_error(signed_sd_jwt(payload, &[disclosure])).await;
        assert!(
            matches!(err, crate::error::Error::DuplicateDigestError(_)),
            "got: {err}"
        );
    }

    #[pollster::test]
    async fn holder_rejects_array_digest_object_with_other_keys() {
        let (disclosure, digest) = disclosure_and_digest(json!(["c2FsdA", "DE"]));
        let payload = json!({
            "iss": "https://example.com/issuer",
            "nationalities": [{"...": digest, "extra": 1}],
            "_sd_alg": "sha-256"
        });
        let err = holder_error(signed_sd_jwt(payload, &[disclosure])).await;
        assert!(
            matches!(err, crate::error::Error::InvalidDisclosure(_)),
            "got: {err}"
        );
    }

    #[pollster::test]
    async fn holder_rejects_selectively_disclosed_expired_exp() {
        let (disclosure, digest) = disclosure_and_digest(json!(["c2FsdA", "exp", 1683000300]));
        let payload =
            json!({"iss": "https://example.com/issuer", "_sd": [digest], "_sd_alg": "sha-256"});
        let err = holder_error(signed_sd_jwt(payload, &[disclosure])).await;
        assert!(err.to_string().contains("expired"), "got: {err}");
    }

    #[pollster::test]
    async fn holder_accepts_well_formed_crafted_sd_jwt() {
        let (disclosure, digest) = disclosure_and_digest(json!(["c2FsdA", "name", "Alice"]));
        let payload =
            json!({"iss": "https://example.com/issuer", "_sd": [digest], "_sd_alg": "sha-256"});
        let presentation = SDJWTHolder::new(
            Box::new(issuer_verifier()),
            None,
            signed_sd_jwt(payload, &[disclosure]),
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
        .create_presentation(
            json!({"name": true}).as_object().unwrap().clone(),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(presented_disclosures(&presentation).len(), 1);
    }

    #[pollster::test]
    async fn optional_claim_absent_is_skipped() {
        let sd_jwt = issue_compact(&name_and_nationalities(), false).await;
        let presentation = present(sd_jwt, json!({"name": true, "nickname": "optional"}))
            .await
            .unwrap();
        let disclosures = presented_disclosures(&presentation);
        assert_eq!(disclosures.len(), 1);
        assert_eq!(disclosures[0][1], "name");
    }

    #[pollster::test]
    async fn optional_claim_present_is_disclosed() {
        let sd_jwt = issue_compact(&name_and_nationalities(), false).await;
        let presentation = present(sd_jwt, json!({"name": "optional"})).await.unwrap();
        let disclosures = presented_disclosures(&presentation);
        assert_eq!(disclosures.len(), 1);
        assert_eq!(disclosures[0][1], "name");
    }

    #[pollster::test]
    async fn optional_object_claim_absent_is_skipped() {
        let sd_jwt = issue_compact(&name_and_nationalities(), false).await;
        let presentation = present(sd_jwt, json!({"address": "optional"}))
            .await
            .unwrap();
        assert!(presented_disclosures(&presentation).is_empty());
    }

    #[pollster::test]
    async fn required_claim_absent_still_errors() {
        let sd_jwt = issue_compact(&name_and_nationalities(), false).await;
        let result = present(sd_jwt, json!({"nickname": true})).await;
        assert!(matches!(result, Err(crate::error::Error::InvalidState(_))));
    }

    #[pollster::test]
    async fn children_of_missing_claim_error_instead_of_panic() {
        let sd_jwt = issue_compact(&name_and_nationalities(), false).await;
        let result = present(sd_jwt, json!({"address": {"street": true}})).await;
        assert!(matches!(result, Err(crate::error::Error::InvalidState(_))));
    }

    #[pollster::test]
    async fn optional_array_element_is_disclosed() {
        let sd_jwt = issue_compact(&name_and_nationalities(), false).await;
        let presentation = present(sd_jwt, json!({"nationalities": ["optional", true]}))
            .await
            .unwrap();
        let disclosed: Vec<Value> = presented_disclosures(&presentation)
            .into_iter()
            .filter(|disclosure| disclosure.as_array().unwrap().len() == 2)
            .map(|disclosure| disclosure[1].clone())
            .collect();
        assert_eq!(disclosed, vec![json!("DE"), json!("US")]);
    }

    #[pollster::test]
    async fn optional_nested_claim_absent_is_skipped() {
        let claims = json!({
            "iss": "https://example.com/issuer",
            "exp": 1883000000,
            "address": {"country": "DE"}
        });
        let sd_jwt = issue_compact(&claims, false).await;
        let presentation = present(
            sd_jwt,
            json!({"address": {"country": true, "region": "optional"}}),
        )
        .await
        .unwrap();
        let mut names: Vec<String> = presented_disclosures(&presentation)
            .into_iter()
            .map(|disclosure| disclosure[1].as_str().unwrap().to_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["address", "country"]);
    }

    /// `nationalities` issued as `[DE, US]`, then a decoy digest injected at position 0.
    ///
    /// This Issuer does not put decoys in arrays, so the payload is edited; the
    /// Holder is built unverified as that breaks the Issuer signature.
    async fn nationalities_after_a_decoy() -> String {
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                name_and_nationalities(),
                ClaimsForSelectiveDisclosureStrategy::Custom(vec![
                    "$.nationalities[0]",
                    "$.nationalities[1]",
                ]),
                None,
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();
        let (issuer_jwt, disclosures) = sd_jwt
            .split_once(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
            .unwrap();
        let jwt_parts: Vec<&str> = issuer_jwt.split('.').collect();
        let mut payload = crate::utils::jwt_payload_decode(jwt_parts[1]).unwrap();
        payload["nationalities"].as_array_mut().unwrap().insert(
            0,
            json!({"...": "ZGVjb3ktZGlnZXN0LXdpdGgtbm8tZGlzY2xvc3VyZQ"}),
        );
        let payload = crate::utils::base64url_encode(&serde_json::to_vec(&payload).unwrap());
        format!(
            "{}.{}.{}~{}",
            jwt_parts[0], payload, jwt_parts[2], disclosures
        )
    }

    async fn disclosed_nationalities(claims_to_disclose: Value) -> Vec<Value> {
        let presentation = present(nationalities_after_a_decoy().await, claims_to_disclose)
            .await
            .unwrap();
        presented_disclosures(&presentation)
            .into_iter()
            .map(|disclosure| disclosure[1].clone())
            .collect()
    }

    #[pollster::test]
    async fn decoy_digest_in_array_does_not_panic() {
        // RFC 9901 §4.2.5 allows decoys among array elements; §7.1 step 3c.i ignores them.
        let disclosed = disclosed_nationalities(json!({"nationalities": [true, true]})).await;
        assert_eq!(disclosed, vec![json!("DE"), json!("US")]);
    }

    #[pollster::test]
    async fn array_positions_do_not_count_decoys() {
        // Positions refer to the array as verified, which has no decoys.
        let second_only = disclosed_nationalities(json!({"nationalities": [false, true]})).await;
        assert_eq!(second_only, vec![json!("US")]);
        let first_only = disclosed_nationalities(json!({"nationalities": [true]})).await;
        assert_eq!(first_only, vec![json!("DE")]);
        let optional_second =
            disclosed_nationalities(json!({"nationalities": [false, "optional"]})).await;
        assert_eq!(optional_second, vec![json!("US")]);
    }

    #[pollster::test]
    async fn new_unverified_still_rejects_expired_issuer_jwt() {
        // `new_unverified` skips only the signature check; the keyless temporal
        // check still runs, so an expired Issuer JWT is rejected.
        let user_claims = json!({
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1683000000,
            "address": { "country": "DE" }
        });
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims,
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                None,
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();
        let err = match SDJWTHolder::new_unverified(sd_jwt, SDJWTSerializationFormat::Compact) {
            Ok(_) => panic!("new_unverified must still reject an expired Issuer JWT"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("expired"),
            "new_unverified must still reject an expired Issuer JWT: {err}"
        );
    }

    #[pollster::test]
    async fn new_accepts_valid_signature() {
        let user_claims = json!({
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1883000000,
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

        let holder = SDJWTHolder::new(
            Box::new(issuer_verifier()),
            None,
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        assert!(holder.is_ok());
    }

    #[pollster::test]
    async fn new_rejects_tampered_signature() {
        let user_claims = json!({
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1883000000,
            "address": { "country": "DE" }
        });
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims,
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                None,
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();

        // Corrupt the first character of the JWT signature segment. A leading
        // base64url character maps to full signature bytes, so this yields a
        // well-formed but cryptographically invalid signature and exercises the
        // ECDSA rejection path — unlike flipping the trailing character, whose
        // spare bits can fail base64 decoding before verification is reached.
        let parts: Vec<&str> = sd_jwt.split('~').collect();
        let jwt_pieces: Vec<&str> = parts[0].split('.').collect();
        let mut sig: Vec<char> = jwt_pieces[2].chars().collect();
        sig[0] = if sig[0] == 'A' { 'B' } else { 'A' };
        let sig: String = sig.into_iter().collect();
        let tampered_jwt = format!("{}.{}.{}", jwt_pieces[0], jwt_pieces[1], sig);
        let tampered = std::iter::once(tampered_jwt.as_str())
            .chain(parts.iter().skip(1).copied())
            .collect::<Vec<_>>()
            .join("~");

        let result = SDJWTHolder::new(
            Box::new(issuer_verifier()),
            None,
            tampered,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        assert!(result.is_err());
    }

    #[pollster::test]
    async fn new_unverified_accepts_tampered_signature() {
        // `new_unverified` is the explicit opt-out of Issuer-signature
        // verification, for inputs already verified out of band or for test
        // fixtures: an SD-JWT whose signature would not verify is accepted.
        let user_claims = json!({
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1883000000,
            "address": { "country": "DE" }
        });
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims,
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                None,
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();

        let parts: Vec<&str> = sd_jwt.split('~').collect();
        let jwt_pieces: Vec<&str> = parts[0].split('.').collect();
        let mut sig: Vec<char> = jwt_pieces[2].chars().collect();
        sig[0] = if sig[0] == 'A' { 'B' } else { 'A' };
        let sig: String = sig.into_iter().collect();
        let tampered_jwt = format!("{}.{}.{}", jwt_pieces[0], jwt_pieces[1], sig);
        let tampered = std::iter::once(tampered_jwt.as_str())
            .chain(parts.iter().skip(1).copied())
            .collect::<Vec<_>>()
            .join("~");

        let result = SDJWTHolder::new_unverified(tampered, SDJWTSerializationFormat::Compact);
        assert!(
            result.is_ok(),
            "new_unverified must accept an SD-JWT without verifying its signature",
        );
    }

    #[pollster::test]
    async fn new_accepts_issuer_jwt_with_aud() {
        // An Issuer-signed JWT may legitimately carry an `aud` claim; the Holder's
        // signature check must accept it rather than reject it for lack of an
        // expected audience. NoSDClaims keeps `aud` as a plaintext top-level claim.
        let user_claims = json!({
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1883000000,
            "aud": "https://verifier.example.com",
            "address": { "country": "DE" }
        });
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims,
                ClaimsForSelectiveDisclosureStrategy::NoSDClaims,
                None,
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();

        let holder = SDJWTHolder::new(
            Box::new(issuer_verifier()),
            None,
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        assert!(
            holder.is_ok(),
            "Holder rejected a validly-signed Issuer JWT carrying an `aud` claim",
        );
    }

    #[pollster::test]
    async fn new_rejects_issuer_jwt_with_future_nbf() {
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

        let result = SDJWTHolder::new(
            Box::new(issuer_verifier()),
            None,
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        match result {
            Ok(_) => panic!("holder accepted an SD-JWT with a future `nbf`"),
            Err(err) => assert!(
                err.to_string().contains("not yet valid"),
                "expected an immature-signature failure, got: {err}"
            ),
        }
    }

    #[pollster::test]
    async fn new_accepts_issuer_jwt_without_iss() {
        // `iss` is optional in the Issuer-signed JWT; a pinned-key verifier
        // does not need it.
        let payload = json!({
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "iat": 1683000000,
            "address": { "country": "DE" }
        });
        let issuer_key = es256_signing_key();
        let signed =
            jsonwebtoken::encode(&Header::new(Algorithm::ES256), &payload, &issuer_key).unwrap();
        let sd_jwt = format!("{signed}~");

        let holder = SDJWTHolder::new(
            Box::new(issuer_verifier()),
            None,
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        assert!(
            holder.is_ok(),
            "Holder rejected a validly-signed SD-JWT without `iss`: {:?}",
            holder.err()
        );
    }

    #[pollster::test]
    async fn new_propagates_signature_verifier_error() {
        let user_claims = json!({
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1883000000,
            "address": { "country": "DE" }
        });
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims,
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                None,
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();

        let result = SDJWTHolder::new(
            key_request_asserting_verifier(|_| {
                Err(crate::error::Error::KeyNotFound(
                    "unknown issuer".to_string(),
                ))
            }),
            None,
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        match result {
            Ok(_) => panic!("holder accepted an SD-JWT its signature verifier rejected"),
            Err(err) => assert!(
                err.to_string().contains("unknown issuer"),
                "expected the verifier's error, got: {err}"
            ),
        }
    }

    #[pollster::test]
    async fn signature_verifier_receives_kid_from_header() {
        let user_claims = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "address": { "country": "DE" }
        });
        let issuer_key = es256_signing_key();
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some("issuer-key-1".to_string());
        let signed = jsonwebtoken::encode(&header, &user_claims, &issuer_key).unwrap();
        let sd_jwt = format!("{signed}~");

        let result = SDJWTHolder::new(
            key_request_asserting_verifier(|req| {
                assert_eq!(req.kid.as_deref(), Some("issuer-key-1"));
                assert_eq!(req.iss.as_deref(), Some("https://example.com/issuer"));
                Ok(())
            }),
            None,
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[pollster::test]
    async fn new_verifies_with_kid_selected_key() {
        // End to end: the library extracts the header `kid` and the builtin
        // selects the matching pinned key from its key set.
        let user_claims = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "address": { "country": "DE" }
        });
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some("issuer-key-1".to_string());
        let signed = jsonwebtoken::encode(&header, &user_claims, &es256_signing_key()).unwrap();
        let sd_jwt = format!("{signed}~");

        let result = SDJWTHolder::new(
            Box::new(
                crate::SDJWTSignatureVerifierBuiltin::new(crate::ALLOWED_SIGNING_ALGS, None)
                    .with_issuer_verifying_key_for_kid(
                        "issuer-key-1",
                        crate::SDJWTKeyWithAlg::new(
                            es256_verifying_key(),
                            crate::DEFAULT_SIGNING_ALG,
                        ),
                    )
                    .unwrap(),
            ),
            None,
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[pollster::test]
    async fn signature_verifier_receives_decoded_x5c() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let user_claims = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "address": { "country": "DE" }
        });
        let issuer_key = es256_signing_key();
        let der = b"dummy-der-certificate".to_vec();
        let mut header = Header::new(Algorithm::ES256);
        header.x5c = Some(vec![STANDARD.encode(&der)]);
        let signed = jsonwebtoken::encode(&header, &user_claims, &issuer_key).unwrap();
        let sd_jwt = format!("{signed}~");

        let result = SDJWTHolder::new(
            key_request_asserting_verifier(move |req| {
                assert_eq!(req.x5c.as_deref(), Some(&[der.clone()][..]));
                Ok(())
            }),
            None,
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[pollster::test]
    async fn new_rejects_corrupted_x5c() {
        let user_claims = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "address": { "country": "DE" }
        });
        let issuer_key = es256_signing_key();
        let mut header = Header::new(Algorithm::ES256);
        header.x5c = Some(vec!["!!!not-base64!!!".to_string()]);
        let signed = jsonwebtoken::encode(&header, &user_claims, &issuer_key).unwrap();
        let sd_jwt = format!("{signed}~");

        let result = SDJWTHolder::new(
            Box::new(issuer_verifier()),
            None,
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        match result {
            Ok(_) => panic!("holder accepted an SD-JWT with corrupted `x5c`"),
            Err(err) => assert!(
                err.to_string().contains("x5c"),
                "expected an `x5c` failure, got: {err}"
            ),
        }
    }

    #[pollster::test]
    async fn new_rejects_alg_none() {
        let header = crate::utils::base64url_encode(b"{\"alg\":\"none\"}");
        let payload = crate::utils::base64url_encode(
            json!({"iss": "https://example.com/issuer"})
                .to_string()
                .as_bytes(),
        );
        let sd_jwt = format!("{header}.{payload}.~");

        let result = SDJWTHolder::new(
            Box::new(issuer_verifier()),
            None,
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await;
        match result {
            Ok(_) => panic!("holder accepted an SD-JWT signed with `alg: none`"),
            Err(err) => assert!(
                err.to_string().contains("not acceptable"),
                "expected an alg-none rejection, got: {err}"
            ),
        }
    }

    #[test]
    fn new_unverified_rejects_alg_none() {
        // The opt-out skips only the cryptographic signature check; the header
        // `alg` checks still run, so `alg: none` is rejected without a verifier.
        let header = crate::utils::base64url_encode(b"{\"alg\":\"none\"}");
        let payload = crate::utils::base64url_encode(
            json!({"iss": "https://example.com/issuer"})
                .to_string()
                .as_bytes(),
        );
        let sd_jwt = format!("{header}.{payload}.~");

        let result = SDJWTHolder::new_unverified(sd_jwt, SDJWTSerializationFormat::Compact);
        match result {
            Ok(_) => panic!("new_unverified accepted an SD-JWT signed with `alg: none`"),
            Err(err) => assert!(
                err.to_string().contains("not acceptable"),
                "expected an alg-none rejection, got: {err}"
            ),
        }
    }

    #[pollster::test]
    async fn new_rejects_sd_jwt_with_key_binding() {
        let user_claims = json!({
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1883000000,
            "address": { "country": "DE" }
        });
        let sd_jwt = SDJWTIssuer::new(issuer_signer())
            .issue_sd_jwt(
                user_claims,
                ClaimsForSelectiveDisclosureStrategy::AllLevels,
                None,
                false,
                SDJWTSerializationFormat::Compact,
            )
            .await
            .unwrap();

        // An issued SD-JWT ends with a trailing `~` and carries no Key Binding
        // JWT. Append a (dummy) Key Binding JWT segment to make it an SD-JWT+KB.
        assert!(sd_jwt.ends_with(COMBINED_SERIALIZATION_FORMAT_SEPARATOR));
        let sd_jwt_kb = format!("{sd_jwt}fakekbjwt");

        let result = SDJWTHolder::new_unverified(sd_jwt_kb, SDJWTSerializationFormat::Compact);
        assert!(
            result.is_err(),
            "Holder accepted an SD-JWT that already carried a Key Binding JWT",
        );
    }

    #[pollster::test]
    async fn create_presentation_propagates_kb_sign_error() {
        let user_claims = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1883000000,
            "address": { "country": "DE" }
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

        let err = SDJWTHolder::new(
            Box::new(issuer_verifier()),
            Some(kb_sign_failing_signer()),
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
        .create_presentation(
            user_claims.as_object().unwrap().clone(),
            Some("nonce".to_string()),
            Some("aud".to_string()),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("keystore unavailable"),
            "got: {err}"
        );
    }

    #[pollster::test]
    async fn create_presentation_requires_key_binding_signer() {
        let user_claims = json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1883000000,
            "address": { "country": "DE" }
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

        let err = SDJWTHolder::new_unverified(sd_jwt, SDJWTSerializationFormat::Compact)
            .unwrap()
            .create_presentation(
                user_claims.as_object().unwrap().clone(),
                Some("nonce".to_string()),
                Some("aud".to_string()),
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("requires a Key Binding signer"),
            "expected a missing-signer error, got: {err}"
        );
    }

    #[pollster::test]
    async fn create_full_presentation() {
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
            Box::new(issuer_verifier()),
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
    }
    #[pollster::test]
    async fn create_presentation_empty_object_as_disclosure_value() {
        let mut user_claims = json!({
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
        let issued = sd_jwt.clone();
        user_claims["address"] = Value::Object(Map::new());
        let presentation = SDJWTHolder::new(
            Box::new(issuer_verifier()),
            None,
            sd_jwt,
            SDJWTSerializationFormat::Compact,
        )
        .await
        .unwrap()
        .create_presentation(user_claims.as_object().unwrap().clone(), None, None)
        .await
        .unwrap();

        let mut parts: Vec<&str> = issued
            .split(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
            .collect();
        parts.remove(5);
        parts.remove(4);
        parts.remove(3);
        parts.remove(2);
        let expected = parts.join(COMBINED_SERIALIZATION_FORMAT_SEPARATOR);
        assert_eq!(expected, presentation);
    }

    #[pollster::test]
    async fn create_presentation_for_arrayed_disclosures() {
        let mut user_claims = json!(
            {
              "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
              "name": "Bois",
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
        // Choose what to reveal
        user_claims["addresses"] = Value::Array(vec![Value::Bool(true), Value::Bool(false)]);
        user_claims["nationalities"] = Value::Array(vec![Value::Bool(true), Value::Bool(true)]);

        let issued = sd_jwt.clone();
        println!("{}", issued);
        let presentation = SDJWTHolder::new_unverified(sd_jwt, SDJWTSerializationFormat::Compact)
            .unwrap()
            .create_presentation(user_claims.as_object().unwrap().clone(), None, None)
            .await
            .unwrap();
        println!("{}", presentation);
        let mut issued_parts: HashSet<&str> = issued
            .split(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
            .collect();
        issued_parts.remove("");

        let mut revealed_parts: HashSet<&str> = presentation
            .split(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
            .collect();
        revealed_parts.remove("");

        let union: HashSet<_> = issued_parts.intersection(&revealed_parts).collect();
        assert_eq!(union.len(), 3);
    }

    #[pollster::test]
    async fn create_presentation_for_recursive_disclosures() {
        // Input data used to create the SD-JWT and presentation fixtures,
        // can be used to debug in case the test fails:

        // let mut user_claims = json!(
        //     {
        //         "foo": ["one", "two"],
        //         "bar": {
        //           "red": 1,
        //           "green": 2
        //         },
        //         "qux": [
        //           ["blue", "yellow"]
        //         ],
        //         "baz": [
        //           ["orange", "purple"],
        //           ["black", "white"]
        //         ],
        //         "animals": {
        //           "snake": {
        //             "name": "python",
        //             "age": 10
        //           },
        //           "bird": {
        //             "name": "eagle",
        //             "age": 20
        //           }
        //         }
        //       }
        // );
        // let strategy = ClaimsForSelectiveDisclosureStrategy::Custom(vec![
        //     "$.foo[0]",
        //     "$.foo[1]",
        //     "$.bar.red",
        //     "$.bar.green",
        //     "$.qux[0]",
        //     "$.qux[0][0]",
        //     "$.qux[0][1]",
        //     "$.baz[0]",
        //     "$.baz[0][0]",
        //     "$.baz[0][1]",
        //     "$.baz[1]",
        //     "$.baz[1][0]",
        //     "$.baz[1][1]",
        //     "$.animals.snake",
        //     "$.animals.snake.name",
        //     "$.animals.snake.age",
        //     "$.animals.bird",
        //     "$.animals.bird.name",
        //     "$.animals.bird.age",
        // ]);

        // let sd_jwt = SDJWTIssuer::new(issuer_signer()).issue_sd_jwt(
        //     user_claims.clone(),
        //     strategy,
        //     None,
        //     false,
        //     SDJWTSerializationFormat::Compact,
        // )
        //     .unwrap();

        let sd_jwt = String::from("eyJhbGciOiJFUzI1NiJ9.eyJmb28iOlt7Ii4uLiI6Ii1XMWROTk0tNUI3WlpxR3R4MkF6RTA3X0hpRUpOZVJtNGtEQ1VORTVDNFUifSx7Ii4uLiI6ImpuUURqUEFoclY1bjMtRW5PVEZHWTcwMkd0T3FhN3hua3pVM0E4aElSX3cifV0sImJhciI6eyJfc2QiOlsiX25yZUxad2xVYlp1SmtqS1RVdHR5YkhqUTNrY2J4cnZab1dxUmVBbG4tcyIsImhGcjdBRElQbjZvQ3lSckNBN0VtNldLaGk1UjdXMWJjYWFZUFFrelpGMXciXX0sInF1eCI6W3siLi4uIjoieHl6MkRSSDRTSkpjdFFtMDEtSzROVVllMTMzMWh6U3VkTXd3MENDODEyUSJ9XSwiYmF6IjpbeyIuLi4iOiJRMGcyVmYzNnl6TnNvUkdNb0dsODZnZ2QyWGFVTmg5bGN6STFfbmFZYUhnIn0seyIuLi4iOiJZcGpMNTJKd1BfYmFFS21OaHFLazE3TWFrMl9fSWJCNmctY0haSHd6dmwwIn1dLCJhbmltYWxzIjp7Il9zZCI6WyJyQ19LNzlObG95SkFPWXRCOW9ITFlsTVJSS1V4UTNnaTZ0Wld0Zm90TWRjIiwidjUyd3d6bzB5Ymw2U2V1MjZWYklUODh5bHk1LXVMZkdlYTdkWnMxSHBwMCJdfSwiX3NkX2FsZyI6InNoYS0yNTYifQ.piidRp0pHJYmtExCJnLExaaWMTBX50mLwM6gFVYnD72DszyjpKbAoZhyAXT-I4CqqSpiHZg-2w8s26XBraqX6w~WyJCQ2k5UXlsWVVqVEpXWWVfbzRzOWxnIiwgIm9uZSJd~WyJSLXZ0bDBmbWF6N01zR1ZWRFh3T3BnIiwgInR3byJd~WyJXNWlOQ1Z1Qlo4OW9aV2dIUkxzRWJBIiwgInJlZCIsIDFd~WyJTQW5hNUJnaHJxUXJ0amR5SGxiejJBIiwgImdyZWVuIiwgMl0~WyJENVJrNVlIUkdJVXM5enp6OFUtOTVnIiwgImJsdWUiXQ~WyI0Y2tnSjJuWVhhV21jM3pVQ253d3N3IiwgInllbGxvdyJd~WyJ2Ml8tRG5JN0lEZ1loYVMzTG9Kb013IiwgW3siLi4uIjogIkhqMUQtZE1SNXR0YmpLcl9DUENETzRuVGlkTWR1YVNpMnlnYlhtcmR4MGcifSwgeyIuLi4iOiAiUl9Sb253SFY3bzR6Y0o3TV9jcTlobVpLZ2o2RkMtdmNXTko4bzNkeTg2MCJ9XV0~WyJwRHQtcEtfaklUYXhCVENJRFNvUnhBIiwgIm9yYW5nZSJd~WyJ1b3FDS0lpZGJzQmxhczhUaU5Kakh3IiwgInB1cnBsZSJd~WyJJWWFXMzVPNzBoUWg4OGlqWVBUVXZRIiwgW3siLi4uIjogIjlWdnFSbjk1ZUN6QnVkNkhYOG1faVRNMERZSVVxN0ZheFFtanowV1llbUkifSwgeyIuLi4iOiAiTmFOeXozWEJRZVc4Z1JRd28ySlN5NmhtbnJZT1JxRjMxeUhfWkhqbkRxNCJ9XV0~WyI4cFNkNHl0TWlPdnVGaFhQSXBPbW5BIiwgImJsYWNrIl0~WyJxLWR0QXhtZzY5cWZLMFpvS1BSbWFnIiwgIndoaXRlIl0~WyIzTzY0WmVYSjF6XzJWMXdrMGhJdUdBIiwgW3siLi4uIjogImRmVnVjbkwwMC1FVFh0RGpHaDlpRHYtSE5PZmRyZ1VuTlNYRk01VUlIRVkifSwgeyIuLi4iOiAiUlRnVmxQb25RTVZJNkEzNUJic21KTThDeDVTVTN1ZXJBMENyYmpvRW02USJ9XV0~WyJNQTlSbGMwUlAxNnVJWER6blRqOWJ3IiwgIm5hbWUiLCAicHl0aG9uIl0~WyJrblRLb0lKVzZuQ1VzeW1sN3lKWTNBIiwgImFnZSIsIDEwXQ~WyJlUEdwazZjdEhOSS1HS2JKbjZrR3lBIiwgInNuYWtlIiwgeyJfc2QiOiBbIjREU0s5REpJVEhROElITFFESld6SV9yM0lheXBIek5Ma19tc3BUa2xDVzQiLCAiYy11UFhEQkZJX2FDV1BUUHlYNFV0OWdDWW1DQ1FqUEw5TnRFZGotdWZtMCJdfV0~WyJOMzgyX2xTU1dpSzZsbGdPNFFhbUdnIiwgIm5hbWUiLCAiZWFnbGUiXQ~WyJjVWZVRVBrX0pDZm1KQzhWQUp1V1pBIiwgImFnZSIsIDIwXQ~WyJSVDh5My1Odmh6QXo4Q2ctS1NDRGh3IiwgImJpcmQiLCB7Il9zZCI6IFsiUVhINU9mSF8tMGtFYkEwWDBnd0RLenphc05ZYWRWekNWRGFrYlZfWnNxNCIsICJoUmtPNjRIVXZuaEFPbDBRS1NlZDFUWUhtb0VpRW9zb0R0WmsyRVl4ejdNIl19XQ~");
        let expected_presentation = String::from("eyJhbGciOiJFUzI1NiJ9.eyJmb28iOlt7Ii4uLiI6Ii1XMWROTk0tNUI3WlpxR3R4MkF6RTA3X0hpRUpOZVJtNGtEQ1VORTVDNFUifSx7Ii4uLiI6ImpuUURqUEFoclY1bjMtRW5PVEZHWTcwMkd0T3FhN3hua3pVM0E4aElSX3cifV0sImJhciI6eyJfc2QiOlsiX25yZUxad2xVYlp1SmtqS1RVdHR5YkhqUTNrY2J4cnZab1dxUmVBbG4tcyIsImhGcjdBRElQbjZvQ3lSckNBN0VtNldLaGk1UjdXMWJjYWFZUFFrelpGMXciXX0sInF1eCI6W3siLi4uIjoieHl6MkRSSDRTSkpjdFFtMDEtSzROVVllMTMzMWh6U3VkTXd3MENDODEyUSJ9XSwiYmF6IjpbeyIuLi4iOiJRMGcyVmYzNnl6TnNvUkdNb0dsODZnZ2QyWGFVTmg5bGN6STFfbmFZYUhnIn0seyIuLi4iOiJZcGpMNTJKd1BfYmFFS21OaHFLazE3TWFrMl9fSWJCNmctY0haSHd6dmwwIn1dLCJhbmltYWxzIjp7Il9zZCI6WyJyQ19LNzlObG95SkFPWXRCOW9ITFlsTVJSS1V4UTNnaTZ0Wld0Zm90TWRjIiwidjUyd3d6bzB5Ymw2U2V1MjZWYklUODh5bHk1LXVMZkdlYTdkWnMxSHBwMCJdfSwiX3NkX2FsZyI6InNoYS0yNTYifQ.piidRp0pHJYmtExCJnLExaaWMTBX50mLwM6gFVYnD72DszyjpKbAoZhyAXT-I4CqqSpiHZg-2w8s26XBraqX6w~WyJSLXZ0bDBmbWF6N01zR1ZWRFh3T3BnIiwgInR3byJd~WyJTQW5hNUJnaHJxUXJ0amR5SGxiejJBIiwgImdyZWVuIiwgMl0~WyI0Y2tnSjJuWVhhV21jM3pVQ253d3N3IiwgInllbGxvdyJd~WyJ2Ml8tRG5JN0lEZ1loYVMzTG9Kb013IiwgW3siLi4uIjogIkhqMUQtZE1SNXR0YmpLcl9DUENETzRuVGlkTWR1YVNpMnlnYlhtcmR4MGcifSwgeyIuLi4iOiAiUl9Sb253SFY3bzR6Y0o3TV9jcTlobVpLZ2o2RkMtdmNXTko4bzNkeTg2MCJ9XV0~WyJ1b3FDS0lpZGJzQmxhczhUaU5Kakh3IiwgInB1cnBsZSJd~WyJJWWFXMzVPNzBoUWg4OGlqWVBUVXZRIiwgW3siLi4uIjogIjlWdnFSbjk1ZUN6QnVkNkhYOG1faVRNMERZSVVxN0ZheFFtanowV1llbUkifSwgeyIuLi4iOiAiTmFOeXozWEJRZVc4Z1JRd28ySlN5NmhtbnJZT1JxRjMxeUhfWkhqbkRxNCJ9XV0~WyI4cFNkNHl0TWlPdnVGaFhQSXBPbW5BIiwgImJsYWNrIl0~WyJxLWR0QXhtZzY5cWZLMFpvS1BSbWFnIiwgIndoaXRlIl0~WyIzTzY0WmVYSjF6XzJWMXdrMGhJdUdBIiwgW3siLi4uIjogImRmVnVjbkwwMC1FVFh0RGpHaDlpRHYtSE5PZmRyZ1VuTlNYRk01VUlIRVkifSwgeyIuLi4iOiAiUlRnVmxQb25RTVZJNkEzNUJic21KTThDeDVTVTN1ZXJBMENyYmpvRW02USJ9XV0~WyJrblRLb0lKVzZuQ1VzeW1sN3lKWTNBIiwgImFnZSIsIDEwXQ~WyJlUEdwazZjdEhOSS1HS2JKbjZrR3lBIiwgInNuYWtlIiwgeyJfc2QiOiBbIjREU0s5REpJVEhROElITFFESld6SV9yM0lheXBIek5Ma19tc3BUa2xDVzQiLCAiYy11UFhEQkZJX2FDV1BUUHlYNFV0OWdDWW1DQ1FqUEw5TnRFZGotdWZtMCJdfV0~WyJjVWZVRVBrX0pDZm1KQzhWQUp1V1pBIiwgImFnZSIsIDIwXQ~WyJSVDh5My1Odmh6QXo4Q2ctS1NDRGh3IiwgImJpcmQiLCB7Il9zZCI6IFsiUVhINU9mSF8tMGtFYkEwWDBnd0RLenphc05ZYWRWekNWRGFrYlZfWnNxNCIsICJoUmtPNjRIVXZuaEFPbDBRS1NlZDFUWUhtb0VpRW9zb0R0WmsyRVl4ejdNIl19XQ~");

        // Choose what to reveal
        let revealed = json!(
            {
                "foo": [false, true],
                "bar": {
                  "red": false,
                  "green": true
                },
                "qux": [
                  [false, true]
                ],
                "baz": [
                  [false, true],
                  [true, true]
                ],
                "animals": {
                  "snake": {
                    "name": false,
                    "age": true
                  },
                  "bird": {
                    "name": false,
                    "age": true
                  }
                }
              }
        );

        let presentation = SDJWTHolder::new_unverified(sd_jwt, SDJWTSerializationFormat::Compact)
            .unwrap()
            .create_presentation(revealed.as_object().unwrap().clone(), None, None)
            .await
            .unwrap();

        let presentation: HashSet<_> = presentation
            .split(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
            .map(String::from)
            .collect();

        let expected: HashSet<_> = expected_presentation
            .split(COMBINED_SERIALIZATION_FORMAT_SEPARATOR)
            .map(String::from)
            .collect();

        assert_eq!(presentation, expected);
    }
}
