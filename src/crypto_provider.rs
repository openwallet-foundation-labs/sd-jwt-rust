// Copyright (c) 2024 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

use crate::error::{Error, Result};
use crate::utils::{base64url_decode, base64url_encode, MaybeSend, MaybeSync};
use crate::{CNF_KEY, JWK_KEY};
use async_trait::async_trait;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;

/// Which signature an [SDJWTSignatureVerifier] call concerns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SDJWTSignatureRole {
    /// The signature over the Issuer-signed JWT, made with the Issuer's key.
    IssuerJwt,
    /// The signature over the Key Binding JWT, made with the Holder's key.
    KeyBindingJwt,
}

/// Material the library extracts from a JWT for an [SDJWTSignatureVerifier]
/// to select the verification key. Every field is unverified, attacker-controlled
/// input: a successful `verify` asserts that the signature was checked against
/// a key trusted for the signer these fields claim. A verifier that requires a
/// known issuer should scope its key lookup by `iss` and reject `iss == None`;
/// use `x5c` only after validating the chain to a trust anchor; return an
/// error (e.g. [Error::KeyNotFound]) for an unknown issuer or key.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct SDJWTKeyRequest {
    /// Which signature this request is for.
    pub role: SDJWTSignatureRole,
    /// Unverified `iss` claim from the payload, if present.
    pub iss: Option<String>,
    /// `kid` from the protected header or, failing that, from the JWS JSON
    /// unprotected header — the latter is not integrity protected.
    pub kid: Option<String>,
    /// JWS `alg` wire name from the protected header (e.g. "ES256"), passed
    /// through raw so verifiers may support algorithms the library does not.
    pub alg: String,
    /// X.509 certificate chain from the protected header (`x5c`),
    /// base64-decoded to DER.
    pub x5c: Option<Vec<Vec<u8>>>,
    /// The signer's public key as a JWK JSON string: for
    /// [SDJWTSignatureRole::IssuerJwt] the protected header `jwk` — trust it
    /// only after matching it to a trusted key; for
    /// [SDJWTSignatureRole::KeyBindingJwt] the Holder's key from the verified
    /// Issuer payload's `cnf`.
    pub jwk: Option<String>,
    /// `jku` (JWK Set URL) from the protected header.
    pub jku: Option<String>,
    /// `x5u` (X.509 URL) from the protected header.
    pub x5u: Option<String>,
    /// `x5t` (X.509 certificate SHA-1 thumbprint, base64url) from the
    /// protected header.
    pub x5t: Option<String>,
    /// `x5t#S256` (X.509 certificate SHA-256 thumbprint, base64url) from the
    /// protected header.
    pub x5t_s256: Option<String>,
}

/// Signs JWSs with one key, so key storage and crypto can live outside the
/// library (e.g. platform keystores reached over FFI, where keys are
/// non-extractable and only operations cross the boundary). `message` is the
/// raw JWS signing input (`BASE64URL(header).BASE64URL(payload)` as bytes);
/// the signature is raw bytes — the library owns all JWS encoding.
///
/// An Issuer signs with one signer per signature (see [crate::SDJWTIssuer::add_signature]);
/// a Holder signs Key Binding JWTs with its own signer.
#[cfg_attr(not(all(target_arch = "wasm32", target_os = "unknown")), async_trait)]
#[cfg_attr(all(target_arch = "wasm32", target_os = "unknown"), async_trait(?Send))]
pub trait SDJWTSigner: MaybeSend + MaybeSync {
    /// Header parameters the library writes to the protected header of every
    /// JWS this signer signs: the `alg` of [Self::sign] and the parameters
    /// identifying its key.
    fn header(&self) -> Result<SDJWTSignerHeader>;
    /// Sign `message` with this signer's key.
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>>;
}

/// An [SDJWTSigner]'s protected header parameters
/// that may be used for verification key and algorithm detection.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct SDJWTSignerHeader {
    /// JWS `alg` name of the signatures the signer produces.
    pub alg: String,
    /// `kid` of the signing key.
    pub kid: Option<String>,
    /// X.509 certificate chain of the signing key, DER-encoded, leaf first.
    pub x5c: Option<Vec<Vec<u8>>>,
    /// Public key of the signing key.
    pub jwk: Option<Jwk>,
    /// `jku`: URL of a JWK Set containing the signing key.
    pub jku: Option<String>,
    /// `x5u`: URL of the signing key's X.509 certificate or chain.
    pub x5u: Option<String>,
    /// `x5t`: base64url SHA-1 thumbprint of the signing key's certificate.
    pub x5t: Option<String>,
    /// `x5t#S256`: base64url SHA-256 thumbprint of the signing key's certificate.
    pub x5t_s256: Option<String>,
}

impl SDJWTSignerHeader {
    /// A header with `alg` and no key-identifying parameters.
    pub fn new(alg: &str) -> Self {
        Self {
            alg: alg.to_owned(),
            kid: None,
            x5c: None,
            jwk: None,
            jku: None,
            x5u: None,
            x5t: None,
            x5t_s256: None,
        }
    }

    /// Identify the key by `kid`.
    pub fn with_kid(mut self, kid: &str) -> Self {
        self.kid = Some(kid.to_owned());
        self
    }

    /// Identify the key by its DER-encoded certificate chain, leaf first.
    pub fn with_x5c(mut self, x5c: Vec<Vec<u8>>) -> Self {
        self.x5c = Some(x5c);
        self
    }

    /// Identify the key by its public JWK.
    pub fn with_jwk(mut self, jwk: Jwk) -> Self {
        self.jwk = Some(jwk);
        self
    }

    /// Point to a JWK Set containing the key (`jku`).
    pub fn with_jku(mut self, jku: &str) -> Self {
        self.jku = Some(jku.to_owned());
        self
    }

    /// Point to the key's X.509 certificate or chain (`x5u`).
    pub fn with_x5u(mut self, x5u: &str) -> Self {
        self.x5u = Some(x5u.to_owned());
        self
    }

    /// Identify the key by its certificate's base64url SHA-1 thumbprint (`x5t`).
    /// Signing fails if it does not decode to 20 bytes.
    pub fn with_x5t(mut self, x5t: &str) -> Self {
        self.x5t = Some(x5t.to_owned());
        self
    }

    /// Identify the key by its certificate's base64url SHA-256 thumbprint
    /// (`x5t#S256`). Signing fails if it does not decode to 32 bytes.
    pub fn with_x5t_s256(mut self, x5t_s256: &str) -> Self {
        self.x5t_s256 = Some(x5t_s256.to_owned());
        self
    }
}

/// Verifies JWS signatures, one per call: the Issuer's over the
/// Issuer-signed JWT and the Holder's over the Key Binding JWT.
/// `message` is the raw JWS signing input; `signature` is raw bytes.
/// Key selection and trust are the implementation's responsibility, see [SDJWTKeyRequest].
#[cfg_attr(not(all(target_arch = "wasm32", target_os = "unknown")), async_trait)]
#[cfg_attr(all(target_arch = "wasm32", target_os = "unknown"), async_trait(?Send))]
pub trait SDJWTSignatureVerifier: MaybeSend + MaybeSync {
    /// JWS `alg` values accepted when verifying a `role` signature — the
    /// RFC 8725 §3.1 algorithm allowlist.
    /// JWT whose header `alg` is not in this list is rejected.
    fn allowed_algs(&self, role: SDJWTSignatureRole) -> Result<Vec<String>>;
    /// Verify `signature` over `message` for the signer `request` describes.
    /// Return [Error::SignatureVerificationFailed] with `request.role.into()` when the signature does not verify.
    async fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        request: &SDJWTKeyRequest,
    ) -> Result<()>;
}

/// A key bundled with the JWS `alg` wire name (e.g. `"ES256"`) it is used
/// with — each key is used with exactly one algorithm (RFC 8725 §3.1).
/// Whether the `alg` is acceptable is checked where the pair is bound to a
/// signer or verifier — not here.
pub struct SDJWTKeyWithAlg<K> {
    key: K,
    alg: String,
}

impl<K> SDJWTKeyWithAlg<K> {
    /// Bundle `key` with the JWS `alg` wire name it is used with (`key` must
    /// be of the matching family).
    pub fn new(key: K, alg: &str) -> Self {
        Self {
            key,
            alg: alg.to_owned(),
        }
    }
}

/// Software signer over jsonwebtoken: one in-memory key under its one
/// algorithm, plus the header parameters identifying it.
pub struct SDJWTSignerBuiltin {
    key: SDJWTKeyWithAlg<EncodingKey>,
    header: SDJWTSignerHeader,
}

impl SDJWTSignerBuiltin {
    /// Sign with `key` under the algorithm bundled with it. Fails at
    /// configuration time if that algorithm is one SD-JWT never accepts
    /// (`none`, symmetric `HS*`) or jsonwebtoken does not know.
    pub fn new(key: SDJWTKeyWithAlg<EncodingKey>) -> Result<Self> {
        reject_unacceptable_alg(&key.alg)?;
        Algorithm::from_str(&key.alg).map_err(|e| Error::InvalidInput(e.to_string()))?;
        Ok(Self {
            header: SDJWTSignerHeader::new(&key.alg),
            key,
        })
    }

    /// Write `kid` to the protected header of every JWS this signer signs.
    pub fn with_kid(mut self, kid: &str) -> Self {
        self.header = self.header.with_kid(kid);
        self
    }

    /// Write `x5c` (DER-encoded, leaf first) to the protected header of
    /// every JWS this signer signs.
    pub fn with_x5c(mut self, x5c: Vec<Vec<u8>>) -> Self {
        self.header = self.header.with_x5c(x5c);
        self
    }

    /// Write `jwk` to the protected header of every JWS this signer signs.
    pub fn with_jwk(mut self, jwk: Jwk) -> Self {
        self.header = self.header.with_jwk(jwk);
        self
    }

    /// Write `jku` to the protected header of every JWS this signer signs.
    pub fn with_jku(mut self, jku: &str) -> Self {
        self.header = self.header.with_jku(jku);
        self
    }

    /// Write `x5u` to the protected header of every JWS this signer signs.
    pub fn with_x5u(mut self, x5u: &str) -> Self {
        self.header = self.header.with_x5u(x5u);
        self
    }

    /// Write `x5t` to the protected header of every JWS this signer signs.
    pub fn with_x5t(mut self, x5t: &str) -> Self {
        self.header = self.header.with_x5t(x5t);
        self
    }

    /// Write `x5t#S256` to the protected header of every JWS this signer signs.
    pub fn with_x5t_s256(mut self, x5t_s256: &str) -> Self {
        self.header = self.header.with_x5t_s256(x5t_s256);
        self
    }
}

impl SDJWTSignerBuiltin {
    pub(crate) fn signer_header(&self) -> SDJWTSignerHeader {
        self.header.clone()
    }

    pub(crate) fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>> {
        let algorithm = Algorithm::from_str(&self.key.alg)
            .map_err(|e| Error::DeserializationError(e.to_string()))?;
        let signature = jsonwebtoken::crypto::sign(message, &self.key.key, algorithm)
            .map_err(|e| Error::DeserializationError(e.to_string()))?;
        base64url_decode(&signature)
    }
}

#[cfg_attr(not(all(target_arch = "wasm32", target_os = "unknown")), async_trait)]
#[cfg_attr(all(target_arch = "wasm32", target_os = "unknown"), async_trait(?Send))]
impl SDJWTSigner for SDJWTSignerBuiltin {
    fn header(&self) -> Result<SDJWTSignerHeader> {
        Ok(self.signer_header())
    }

    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.sign_message(message)
    }
}

/// Software signature verifier over jsonwebtoken. The algorithm policy is
/// declared once, at construction ([Self::new]), and every key bound
/// afterwards carries exactly one JWS algorithm inside that policy. The
/// Issuer JWT is verified with a pinned Issuer key — a `kid`-keyed set for
/// rotation or co-signers, a default key, or both — under that key's bound
/// algorithm; the Key Binding JWT is verified with the in-band `cnf` key from
/// the request. A symmetric (`HS*`) `alg` is rejected outright in both cases.
pub struct SDJWTSignatureVerifierBuiltin {
    issuer_verifying: Option<SDJWTKeyWithAlg<DecodingKey>>,
    issuer_verifying_by_kid: HashMap<String, SDJWTKeyWithAlg<DecodingKey>>,
    allowed_issuer_signing_algs: Vec<String>,
    allowed_holder_signing_algs: Option<Vec<String>>,
}

impl SDJWTSignatureVerifierBuiltin {
    /// A verifier holding the declared algorithm policy and no keys yet.
    /// `allowed_issuer_signing_algs` is the allowlist for the Issuer's
    /// signature; `allowed_holder_signing_algs` is the Key Binding
    /// counterpart — `None` for a verifier that does not verify Key Binding
    /// JWTs (KB verification then fails closed).
    pub fn new(
        allowed_issuer_signing_algs: &[&str],
        allowed_holder_signing_algs: Option<&[&str]>,
    ) -> Self {
        Self {
            issuer_verifying: None,
            issuer_verifying_by_kid: HashMap::new(),
            allowed_issuer_signing_algs: allowed_issuer_signing_algs
                .iter()
                .map(|s| s.to_string())
                .collect(),
            allowed_holder_signing_algs: allowed_holder_signing_algs
                .map(|algs| algs.iter().map(|s| s.to_string()).collect()),
        }
    }

    /// Verify Issuer JWTs with the Issuer's public `key`, under exactly the
    /// algorithm bundled with it — a JWT whose header `alg` differs is
    /// rejected before the cryptographic operation. This is the default key:
    /// a token whose `kid` matches no [Self::with_issuer_verifying_key_for_kid]
    /// entry (or that carries no `kid`) verifies against it. Binding fails at
    /// configuration time if the key's algorithm is one SD-JWT never accepts
    /// (`none`, symmetric `HS*`) or is outside the issuer allowlist declared
    /// at [Self::new].
    pub fn with_issuer_verifying_key(mut self, key: SDJWTKeyWithAlg<DecodingKey>) -> Result<Self> {
        self.issuer_verifying = Some(self.issuer_verifying_entry(key)?);
        Ok(self)
    }

    /// Set the pinned Issuer verifying key for tokens whose header `kid`
    /// equals `kid`; setting the same `kid` again replaces that entry. The
    /// (attacker-controlled) header `kid` only ever selects among these
    /// pre-trusted keys — a token whose `kid` matches no entry falls back to
    /// the [Self::with_issuer_verifying_key] default key when one is bound,
    /// and fails otherwise.
    pub fn with_issuer_verifying_key_for_kid(
        mut self,
        kid: &str,
        key: SDJWTKeyWithAlg<DecodingKey>,
    ) -> Result<Self> {
        let entry = self.issuer_verifying_entry(key)?;
        self.issuer_verifying_by_kid.insert(kid.to_owned(), entry);
        Ok(self)
    }

    /// An Issuer verifying-key entry validated against the declared policy:
    /// the key's algorithm must be acceptable to SD-JWT and inside the
    /// issuer allowlist.
    fn issuer_verifying_entry(
        &self,
        key: SDJWTKeyWithAlg<DecodingKey>,
    ) -> Result<SDJWTKeyWithAlg<DecodingKey>> {
        reject_unacceptable_alg(&key.alg)?;
        if !self
            .allowed_issuer_signing_algs
            .iter()
            .any(|allowed_alg| allowed_alg == &key.alg)
        {
            return Err(Error::InvalidInput(format!(
                "issuer verifying key algorithm \"{}\" is outside the allowed issuer signing algorithms",
                key.alg
            )));
        }
        Ok(key)
    }
}

impl SDJWTSignatureVerifierBuiltin {
    /// The policy declared at [Self::new] for `role`. The Key Binding list
    /// is optional there: undeclared, KB verification fails closed.
    pub(crate) fn allowed_algs_for(&self, role: SDJWTSignatureRole) -> Result<Vec<String>> {
        match role {
            SDJWTSignatureRole::IssuerJwt => Ok(self.allowed_issuer_signing_algs.clone()),
            SDJWTSignatureRole::KeyBindingJwt => {
                self.allowed_holder_signing_algs
                    .clone()
                    .ok_or(Error::KeyNotFound(
                        "no allowed holder signing algorithms configured".to_string(),
                    ))
            }
        }
    }

    pub(crate) fn verify_signature(
        &self,
        message: &[u8],
        signature: &[u8],
        request: &SDJWTKeyRequest,
    ) -> Result<()> {
        let not_allowed = |reason: String| Error::AlgorithmNotAllowed {
            component: request.role.into(),
            reason,
        };
        let in_band_key;
        // Issuer-JWT key selection among the pre-trusted pinned keys: an
        // exact `kid` match wins, else the default key.
        let issuer_verifying = match &request.kid {
            Some(kid) => self
                .issuer_verifying_by_kid
                .get(kid)
                .or(self.issuer_verifying.as_ref()),
            None => self.issuer_verifying.as_ref(),
        };
        let (key, alg_str) = match (&request.jwk, issuer_verifying) {
            // The in-band Holder key: its trust derives from the verified
            // Issuer payload, so it is honored without a pinned key.
            (Some(jwk_json), _) if request.role == SDJWTSignatureRole::KeyBindingJwt => {
                // Defense-in-depth: `parse_protected_header` already rejects
                // symmetric `alg`s; honoring one against the public `cnf` key
                // bytes would let anyone forge (see `is_symmetric_alg`).
                if is_symmetric_alg(&request.alg) {
                    return Err(not_allowed(format!(
                        "symmetric JWT `alg` {:?} is not acceptable",
                        request.alg
                    )));
                }
                let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_str(jwk_json).map_err(|_| {
                    Error::DeserializationError("Cannot parse JWK from json".to_string())
                })?;
                in_band_key = DecodingKey::from_jwk(&jwk).map_err(|_| {
                    Error::DeserializationError("Cannot parse DecodingKey from json".to_string())
                })?;
                (&in_band_key, request.alg.as_str())
            }
            // A Key Binding JWT must be verified with the in-band `cnf` key, never
            // the pinned Issuer key; without a `cnf` key there is nothing to verify against.
            (_, _) if request.role == SDJWTSignatureRole::KeyBindingJwt => {
                return Err(Error::KeyNotFound(
                    "Key Binding JWT verification requires an in-band `cnf` key".to_string(),
                ))
            }
            (_, Some(verifying)) => {
                // Defense-in-depth for direct callers: the library already
                // enforces this allowlist before `verify` is invoked.
                if !self
                    .allowed_issuer_signing_algs
                    .iter()
                    .any(|alg| alg == &request.alg)
                {
                    return Err(not_allowed(format!(
                        "unexpected signing algorithm: {:?}",
                        request.alg
                    )));
                }
                // The bound alg — never the header's — is what reaches
                // `crypto::verify` below, which does not itself check
                // key-family/alg consistency.
                if request.alg != verifying.alg {
                    return Err(not_allowed(format!(
                        "JWT `alg` {:?} does not match the issuer verifying key's algorithm {:?}",
                        request.alg, verifying.alg
                    )));
                }
                (&verifying.key, verifying.alg.as_str())
            }
            _ => {
                return Err(Error::KeyNotFound(match &request.kid {
                    Some(kid) if !self.issuer_verifying_by_kid.is_empty() => {
                        format!("no issuer verifying key registered for kid {kid:?}")
                    }
                    _ => "no issuer verifying key configured".to_string(),
                }))
            }
        };
        let algorithm =
            Algorithm::from_str(alg_str).map_err(|e| Error::DeserializationError(e.to_string()))?;
        let signature = base64url_encode(signature);
        match jsonwebtoken::crypto::verify(&signature, message, key, algorithm) {
            Ok(true) => Ok(()),
            Ok(false) => Err(Error::SignatureVerificationFailed(request.role.into())),
            Err(e) => Err(Error::DeserializationError(e.to_string())),
        }
    }
}

#[cfg_attr(not(all(target_arch = "wasm32", target_os = "unknown")), async_trait)]
#[cfg_attr(all(target_arch = "wasm32", target_os = "unknown"), async_trait(?Send))]
impl SDJWTSignatureVerifier for SDJWTSignatureVerifierBuiltin {
    fn allowed_algs(&self, role: SDJWTSignatureRole) -> Result<Vec<String>> {
        self.allowed_algs_for(role)
    }

    async fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        request: &SDJWTKeyRequest,
    ) -> Result<()> {
        self.verify_signature(message, signature, request)
    }
}

/// Forwards [SDJWTSigner] and [SDJWTSignatureVerifier] through a smart pointer.
macro_rules! forward_providers {
    ($pointer:ident) => {
        #[cfg_attr(not(all(target_arch = "wasm32", target_os = "unknown")), async_trait)]
        #[cfg_attr(all(target_arch = "wasm32", target_os = "unknown"), async_trait(?Send))]
        impl<T: SDJWTSigner + ?Sized> SDJWTSigner for $pointer<T> {
            fn header(&self) -> Result<SDJWTSignerHeader> {
                (**self).header()
            }

            async fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
                (**self).sign(message).await
            }
        }

        #[cfg_attr(not(all(target_arch = "wasm32", target_os = "unknown")), async_trait)]
        #[cfg_attr(all(target_arch = "wasm32", target_os = "unknown"), async_trait(?Send))]
        impl<T: SDJWTSignatureVerifier + ?Sized> SDJWTSignatureVerifier for $pointer<T> {
            fn allowed_algs(&self, role: SDJWTSignatureRole) -> Result<Vec<String>> {
                (**self).allowed_algs(role)
            }

            async fn verify(
                &self,
                message: &[u8],
                signature: &[u8],
                request: &SDJWTKeyRequest,
            ) -> Result<()> {
                (**self).verify(message, signature, request).await
            }
        }
    };
}

forward_providers!(Box);
forward_providers!(Arc);

/// Whether `alg` names an HMAC (symmetric) JWS algorithm. SD-JWT never uses
/// symmetric signatures — the Issuer JWT must be publicly verifiable and the
/// Key Binding JWT is an asymmetric holder proof-of-possession — so accepting
/// one would let anyone holding a public key forge a signature over it.
pub(crate) fn is_symmetric_alg(alg: &str) -> bool {
    alg.get(..2).map_or(false, |p| p.eq_ignore_ascii_case("hs"))
}

/// Rejects JWS `alg` values SD-JWT must never use: `none` and symmetric HMAC.
/// Applied in [crate::ProtectedHeader::new] — the one constructor both the
/// verify side (header parsing) and the issue side (`encode_jws`) pass
/// through — so the library never accepts or mints such a token.
pub(crate) fn reject_unacceptable_alg(alg: &str) -> Result<()> {
    unacceptable_alg(alg).map_or(Ok(()), |reason| Err(Error::InvalidInput(reason)))
}

/// Why SD-JWT must never use `alg`, or `None` if it may.
pub(crate) fn unacceptable_alg(alg: &str) -> Option<String> {
    if alg.eq_ignore_ascii_case("none") {
        return Some("JWT `alg` \"none\" is not acceptable".to_string());
    }
    is_symmetric_alg(alg).then(|| format!("symmetric JWT `alg` {alg:?} is not acceptable"))
}

/// The members with private key material in an RSA key, and in any key type that is not known here.
const PRIVATE_RSA_MEMBERS: [&str; 7] = ["d", "p", "q", "dp", "dq", "qi", "oth"];
const PRIVATE_MEMBERS: [&str; 9] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];

/// Fails, with the reason, unless `jwk` is a public key: a JWT is signed, but not encrypted.
pub(crate) fn check_public_jwk(jwk: &Value) -> std::result::Result<(), String> {
    let private: &[&str] = match jwk.get("kty").and_then(Value::as_str) {
        None => return Err("is not a JSON Web Key with a `kty`".to_string()),
        Some("oct") => return Err("is a symmetric key, which must not be published".to_string()),
        // RFC 7517 §4: a member that the key type does not define is ignored.
        Some("EC" | "OKP") => &["d"],
        Some("RSA") => &PRIVATE_RSA_MEMBERS,
        Some(_) => &PRIVATE_MEMBERS,
    };
    let has = |member: &&&str| jwk.get(**member).is_some_and(|value| !value.is_null());
    match private.iter().find(has) {
        Some(member) => Err(format!("has the private member `{member}`")),
        None => Ok(()),
    }
}

/// Fails if `claims` have a `cnf` that is empty, or that has a private key in `jwk`.
pub(crate) fn check_confirmation(claims: &Map<String, Value>) -> Result<()> {
    let Some(cnf) = claims.get(CNF_KEY) else {
        return Ok(());
    };
    let members = cnf
        .as_object()
        .filter(|members| !members.is_empty())
        .ok_or_else(|| {
            Error::InvalidInput("`cnf` must be an object that names a key".to_string())
        })?;
    if members.contains_key("kty") {
        return Err(Error::InvalidInput(
            "`cnf` has a key itself; it belongs in `cnf.jwk`".to_string(),
        ));
    }
    members.get(JWK_KEY).map_or(Ok(()), |jwk| {
        check_public_jwk(jwk).map_err(|e| Error::InvalidInput(format!("`cnf.jwk` {e}")))
    })
}

/// The protected header of a JWS `signer` signs: its `alg` (rejected if
/// unacceptable, see [crate::ProtectedHeader::new]) and key-identifying
/// parameters, plus `typ`.
pub(crate) fn signer_protected_header(
    signer: &dyn SDJWTSigner,
    typ: Option<String>,
) -> Result<crate::ProtectedHeader> {
    crate::ProtectedHeader::from_signer(signer.header()?, typ)
}

/// Serialize `header` and `payload` and sign them with `signer` into a
/// compact JWS.
pub(crate) async fn encode_jws(
    header: &crate::ProtectedHeader,
    payload: &(impl Serialize + Sync),
    signer: &dyn SDJWTSigner,
) -> Result<String> {
    let payload =
        serde_json::to_string(payload).map_err(|e| Error::DeserializationError(e.to_string()))?;
    sign_encoded_payload(header, &base64url_encode(payload.as_bytes()), signer).await
}

/// Sign an already base64url-encoded `payload` under `header` with `signer`
/// into a compact JWS.
pub(crate) async fn sign_encoded_payload(
    header: &crate::ProtectedHeader,
    payload: &str,
    signer: &dyn SDJWTSigner,
) -> Result<String> {
    let header =
        serde_json::to_string(header).map_err(|e| Error::DeserializationError(e.to_string()))?;
    let message = format!("{}.{payload}", base64url_encode(header.as_bytes()));
    let signature = signer.sign(message.as_bytes()).await?;
    Ok(format!("{message}.{}", base64url_encode(&signature)))
}

#[cfg(all(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
mod tests {
    use super::*;
    use crate::error::SDJWTComponent;
    use serde_json::json;

    const PRIVATE_ISSUER_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgUr2bNKuBPOrAaxsR\nnbSH6hIhmNTxSGXshDSUD1a1y7ihRANCAARvbx3gzBkyPDz7TQIbjF+ef1IsxUwz\nX1KWpmlVv+421F7+c1sLqGk4HUuoVeN8iOoAcE547pJhUEJyf5Asc6pP\n-----END PRIVATE KEY-----\n";
    const PUBLIC_ISSUER_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEb28d4MwZMjw8+00CG4xfnn9SLMVM\nM19SlqZpVb/uNtRe/nNbC6hpOB1LqFXjfIjqAHBOeO6SYVBCcn+QLHOqTw==\n-----END PUBLIC KEY-----\n";

    /// These stay `Send + Sync` on native targets.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    #[test]
    fn crypto_traits_are_send_and_sync_on_native() {
        fn assert_send_sync<T: ?Sized + Send + Sync>() {}
        assert_send_sync::<dyn SDJWTSigner>();
        assert_send_sync::<dyn SDJWTSignatureVerifier>();
        assert_send_sync::<Box<dyn SDJWTSigner>>();
        assert_send_sync::<Box<dyn SDJWTSignatureVerifier>>();
        assert_send_sync::<crate::SDJWTIssuer>();
        assert_send_sync::<crate::SDJWTHolder>();
        assert_send_sync::<crate::SDJWTVerifier>();
    }

    fn request(alg: &str) -> SDJWTKeyRequest {
        SDJWTKeyRequest {
            role: SDJWTSignatureRole::IssuerJwt,
            iss: None,
            kid: None,
            alg: alg.to_owned(),
            x5c: None,
            jwk: None,
            jku: None,
            x5u: None,
            x5t: None,
            x5t_s256: None,
        }
    }

    fn es256_signing_key() -> EncodingKey {
        EncodingKey::from_ec_pem(PRIVATE_ISSUER_PEM.as_bytes()).unwrap()
    }

    fn es256_verifying_key() -> DecodingKey {
        DecodingKey::from_ec_pem(PUBLIC_ISSUER_PEM.as_bytes()).unwrap()
    }

    fn es256_signer() -> SDJWTSignerBuiltin {
        SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(es256_signing_key(), "ES256")).unwrap()
    }

    #[pollster::test]
    async fn builtin_sign_verify_round_trip() {
        let signer = es256_signer();
        let verifier = SDJWTSignatureVerifierBuiltin::new(&["ES256"], None)
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(es256_verifying_key(), "ES256"))
            .unwrap();
        let message = b"header.payload";
        let signature = signer.sign(message).await.unwrap();
        assert!(verifier
            .verify(message, &signature, &request("ES256"))
            .await
            .is_ok());
        let mut tampered = signature.clone();
        tampered[0] ^= 0x01;
        assert!(verifier
            .verify(message, &tampered, &request("ES256"))
            .await
            .is_err());
    }

    #[pollster::test]
    async fn builtin_rejects_algorithm_outside_issuer_allowlist() {
        let verifier = SDJWTSignatureVerifierBuiltin::new(&["ES256"], None)
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(es256_verifying_key(), "ES256"))
            .unwrap();
        let err = verifier
            .verify(b"m", b"s", &request("HS256"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unexpected signing algorithm"));
    }

    #[pollster::test]
    async fn builtin_rejects_alg_allowed_but_not_bound_to_key() {
        // RFC 8725 §3.1: the key is used with exactly one algorithm even when
        // an explicit allowlist admits several. Asserting on the message
        // proves the rejection happens before the cryptographic operation —
        // jsonwebtoken would otherwise report a signature/key mismatch
        // instead. The matching alg is the positive control: an explicit
        // list narrows, but never blocks, the bound algorithm.
        let signer = es256_signer();
        let verifier = SDJWTSignatureVerifierBuiltin::new(&["ES256", "ES384"], None)
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(es256_verifying_key(), "ES256"))
            .unwrap();
        let message = b"header.payload";
        let signature = signer.sign(message).await.unwrap();
        assert!(verifier
            .verify(message, &signature, &request("ES256"))
            .await
            .is_ok());
        let err = verifier
            .verify(message, &signature, &request("ES384"))
            .await
            .unwrap_err();
        assert!(
            matches!(
                &err,
                Error::AlgorithmNotAllowed { component: SDJWTComponent::IssuerJwt, reason }
                    if reason.contains("does not match the issuer verifying key's algorithm")
            ),
            "got: {err:?}"
        );
    }

    #[test]
    fn builtin_rejects_contradictory_issuer_key_and_allowlist() {
        // A bound algorithm outside the policy declared at construction
        // could never verify anything — binding it fails at configuration
        // time instead of failing every verification later.
        let err = SDJWTSignatureVerifierBuiltin::new(&["ES384"], None)
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(es256_verifying_key(), "ES256"))
            .err()
            .unwrap();
        assert!(
            err.to_string()
                .contains("outside the allowed issuer signing algorithms"),
            "got: {err}"
        );
    }

    #[pollster::test]
    async fn builtin_selects_issuer_verifying_key_by_kid() {
        // The header `kid` selects among the pre-trusted pinned keys; an
        // unknown `kid` falls back to the default key when one is bound and
        // fails otherwise — trust never leaves the registered set.
        let signer = es256_signer();
        let message = b"header.payload";
        let signature = signer.sign(message).await.unwrap();

        let kid_only = SDJWTSignatureVerifierBuiltin::new(&["ES256"], None)
            .with_issuer_verifying_key_for_kid(
                "issuer-key-1",
                SDJWTKeyWithAlg::new(es256_verifying_key(), "ES256"),
            )
            .unwrap();
        let mut req = request("ES256");
        req.kid = Some("issuer-key-1".to_string());
        assert!(kid_only.verify(message, &signature, &req).await.is_ok());
        req.kid = Some("unknown".to_string());
        let err = kid_only
            .verify(message, &signature, &req)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("no issuer verifying key registered for kid"),
            "got: {err}"
        );
        req.kid = None;
        assert!(kid_only.verify(message, &signature, &req).await.is_err());

        let with_default = SDJWTSignatureVerifierBuiltin::new(&["ES256"], None)
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(es256_verifying_key(), "ES256"))
            .unwrap()
            .with_issuer_verifying_key_for_kid(
                "issuer-key-1",
                SDJWTKeyWithAlg::new(es256_verifying_key(), "ES256"),
            )
            .unwrap();
        req.kid = Some("unknown".to_string());
        assert!(with_default.verify(message, &signature, &req).await.is_ok());
    }

    #[pollster::test]
    async fn builtin_kid_keys_carry_their_own_alg_binding() {
        // Each key-set entry keeps one-key-one-alg: selecting a key by `kid`
        // also selects its bound algorithm, and the declared policy gates
        // every entry at registration.
        let verifier = SDJWTSignatureVerifierBuiltin::new(&["ES256", "ES384"], None)
            .with_issuer_verifying_key_for_kid(
                "es384-key",
                SDJWTKeyWithAlg::new(es256_verifying_key(), "ES384"),
            )
            .unwrap();
        let mut req = request("ES256");
        req.kid = Some("es384-key".to_string());
        let err = verifier.verify(b"m", b"s", &req).await.unwrap_err();
        assert!(
            matches!(
                &err,
                Error::AlgorithmNotAllowed { component: SDJWTComponent::IssuerJwt, reason }
                    if reason.contains("does not match the issuer verifying key's algorithm")
            ),
            "got: {err:?}"
        );
        let err = SDJWTSignatureVerifierBuiltin::new(&["ES256"], None)
            .with_issuer_verifying_key_for_kid(
                "k",
                SDJWTKeyWithAlg::new(es256_verifying_key(), "ES384"),
            )
            .err()
            .unwrap();
        assert!(
            err.to_string()
                .contains("outside the allowed issuer signing algorithms"),
            "got: {err}"
        );
    }

    #[test]
    fn builtin_signer_rejects_unusable_alg() {
        // A signer must not mint tokens SD-JWT never accepts (`none`, symmetric `HS*`)
        // or under an algorithm jsonwebtoken does not know.
        let err = SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(
            EncodingKey::from_secret(b"secret").unwrap(),
            "HS256",
        ))
        .err()
        .unwrap();
        assert!(err.to_string().contains("not acceptable"), "got: {err}");
        assert!(
            SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(es256_signing_key(), "XS256")).is_err()
        );
    }

    #[test]
    fn builtin_unusable_allowlists_fail_closed() {
        // Declaring an unusable list is the caller's own mistake, not an
        // error — the guards elsewhere keep it harmless: no key binds within
        // an empty list, and `none`/HS* entries are dead because headers and
        // key bindings reject those algorithms regardless of any list.
        let err = SDJWTSignatureVerifierBuiltin::new(&[], None)
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(es256_verifying_key(), "ES256"))
            .err()
            .unwrap();
        assert!(
            err.to_string()
                .contains("outside the allowed issuer signing algorithms"),
            "got: {err}"
        );
        let err = SDJWTSignatureVerifierBuiltin::new(&["HS256"], None)
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(es256_verifying_key(), "HS256"))
            .err()
            .unwrap();
        assert!(err.to_string().contains("not acceptable"), "got: {err}");
    }

    #[test]
    fn builtin_requires_declared_holder_allowlist() {
        // The issuer allowlist is a construction parameter and so can never be missing;
        // the Key Binding list is optional — undeclared, KB verification fails closed.
        assert!(SDJWTSignatureVerifierBuiltin::new(&["ES256"], None)
            .allowed_algs(SDJWTSignatureRole::KeyBindingJwt)
            .unwrap_err()
            .to_string()
            .contains("no allowed holder signing algorithms"));
    }

    #[test]
    fn builtin_allowed_verifying_algs_issuer_is_configured_list() {
        // The allowlist round-trips as configured — it is the policy gate the
        // library checks before invoking `verify`. The key's bound algorithm
        // further narrows what actually verifies, so extra entries never let
        // the token's `alg` select an algorithm.
        let verifier = SDJWTSignatureVerifierBuiltin::new(&["ES256", "ES384"], None)
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(es256_verifying_key(), "ES256"))
            .unwrap();
        assert_eq!(
            verifier
                .allowed_algs(SDJWTSignatureRole::IssuerJwt)
                .unwrap(),
            vec!["ES256".to_string(), "ES384".to_string()]
        );
    }

    #[test]
    fn builtin_holder_allowlist_is_independent_of_issuer_allowlist() {
        // A Verifier can restrict the Holder's KB-JWT allowlist without
        // touching the Issuer-JWT policy, and vice versa.
        let provider = SDJWTSignatureVerifierBuiltin::new(&["ES256"], Some(&["EdDSA"]))
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(es256_verifying_key(), "ES256"))
            .unwrap();
        assert_eq!(
            provider
                .allowed_algs(SDJWTSignatureRole::IssuerJwt)
                .unwrap(),
            vec!["ES256".to_string()]
        );
        assert_eq!(
            provider
                .allowed_algs(SDJWTSignatureRole::KeyBindingJwt)
                .unwrap(),
            vec!["EdDSA".to_string()]
        );
    }

    #[pollster::test]
    async fn builtin_rejects_key_binding_without_cnf_key() {
        // A KB request with no in-band `cnf` key must not fall back to the pinned
        // Issuer key.
        let verifier = SDJWTSignatureVerifierBuiltin::new(&["ES256"], None)
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(es256_verifying_key(), "ES256"))
            .unwrap();
        let mut req = request("ES256");
        req.role = SDJWTSignatureRole::KeyBindingJwt;
        let err = verifier.verify(b"m", b"s", &req).await.unwrap_err();
        assert!(
            err.to_string().contains("in-band `cnf` key"),
            "expected a missing-cnf-key error, got: {err}"
        );
    }

    #[pollster::test]
    async fn builtin_verifier_without_key_fails() {
        assert!(SDJWTSignatureVerifierBuiltin::new(&["ES256"], None)
            .verify(b"m", b"s", &request("ES256"))
            .await
            .unwrap_err()
            .to_string()
            .contains("no issuer verifying key"));
    }

    #[test]
    fn protected_header_rejects_unacceptable_alg() {
        // `ProtectedHeader::new` is the single chokepoint every protected
        // header passes through, so a header carrying an `alg` the library
        // must never use (`none`, symmetric `HS*`) is unrepresentable —
        // minting such a token cannot even be attempted.
        assert!(crate::ProtectedHeader::new("HS256".to_string(), None)
            .unwrap_err()
            .to_string()
            .contains("symmetric"));
        assert!(crate::ProtectedHeader::new("none".to_string(), None)
            .unwrap_err()
            .to_string()
            .contains("not acceptable"));
        assert!(crate::ProtectedHeader::new("ES256".to_string(), None).is_ok());
    }

    #[pollster::test]
    async fn encode_jws_produces_three_parts() {
        let signer = es256_signer();
        let header = crate::ProtectedHeader::new("ES256".to_string(), None).unwrap();
        let jws = encode_jws(&header, &json!({"a": 1}), &signer)
            .await
            .unwrap();
        assert_eq!(jws.split('.').count(), 3);
    }

    #[pollster::test]
    async fn encode_jws_emits_only_set_header_fields() {
        // Absent optional fields must not appear as JSON nulls in the minted
        // header — only `alg` (and `typ` when set) go on the wire.
        let signer = es256_signer();
        let decoded_header = async |typ: Option<&str>| -> Value {
            let header =
                crate::ProtectedHeader::new("ES256".to_string(), typ.map(str::to_owned)).unwrap();
            let jws = encode_jws(&header, &json!({"a": 1}), &signer)
                .await
                .unwrap();
            let header_b64 = jws.split('.').next().unwrap();
            serde_json::from_slice(&base64url_decode(header_b64).unwrap()).unwrap()
        };
        assert_eq!(decoded_header(None).await, json!({"alg": "ES256"}));
        assert_eq!(
            decoded_header(Some("example+sd-jwt")).await,
            json!({"alg": "ES256", "typ": "example+sd-jwt"})
        );
    }
}
