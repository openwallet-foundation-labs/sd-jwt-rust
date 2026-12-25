// Copyright (c) 2024 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

use crate::crypto_provider::SDJWTSignatureRole;

pub type Result<T> = ::core::result::Result<T, Error>;

/// The JWT an [Error] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::Display)]
#[non_exhaustive]
pub enum SDJWTComponent {
    #[strum(to_string = "Issuer-signed JWT")]
    IssuerJwt,

    #[strum(to_string = "KB-JWT")]
    KeyBindingJwt,

    /// A link of a delegation chain, counted from 0.
    #[cfg(feature = "delegate")]
    #[strum(to_string = "chain link {0}")]
    ChainLink(usize),
}

/// The component whose signature an [SDJWTSignatureVerifier](crate::SDJWTSignatureVerifier) checks.
impl From<SDJWTSignatureRole> for SDJWTComponent {
    fn from(role: SDJWTSignatureRole) -> Self {
        match role {
            SDJWTSignatureRole::IssuerJwt => Self::IssuerJwt,
            SDJWTSignatureRole::KeyBindingJwt => Self::KeyBindingJwt,
        }
    }
}

#[derive(Debug, thiserror::Error, strum::IntoStaticStr)]
#[non_exhaustive]
pub enum Error {
    #[error("conversion error: Cannot convert to {0}")]
    ConversionError(String),

    #[error("invalid input: {0}")]
    DeserializationError(String),

    #[error("data field is not expected: {0}")]
    DataFieldMismatch(String),

    #[error("Digest {0:?} appears multiple times")]
    DuplicateDigestError(String),

    #[error("Key {0:?} appears multiple times")]
    DuplicateKeyError(String),

    #[error("invalid disclosure: {0}")]
    InvalidDisclosure(String),

    #[error("invalid array disclosure: {0}")]
    InvalidArrayDisclosureObject(String),

    #[error("invalid path: {0}")]
    InvalidPath(String),

    #[error("index {idx} is out of bounds for the provided array with length {length}: {msg}")]
    IndexOutOfBounds {
        idx: usize,
        length: usize,
        msg: String,
    },

    #[error("invalid state: {0}")]
    InvalidState(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("key not found: {0}")]
    KeyNotFound(String),

    /// `exp` of the Issuer-signed JWT or the KB-JWT is in the past.
    #[error("{0} is expired (`exp` is in the past)")]
    Expired(SDJWTComponent),

    /// `nbf` of the Issuer-signed JWT or the KB-JWT is in the future.
    #[error("{0} is not yet valid (`nbf` is in the future)")]
    NotYetValid(SDJWTComponent),

    /// `aud` of the KB-JWT, or of the last link of a received chain, is not the expected one.
    #[error("Invalid audience in {0}")]
    InvalidAudience(SDJWTComponent),

    /// `nonce` of the KB-JWT, or of the last link of a received chain, is not the expected one.
    #[error("Invalid nonce in {0}")]
    InvalidNonce(SDJWTComponent),

    #[error("Required claim `{0}` is missing")]
    MissingRequiredClaim(String),

    #[error("Key Binding is expected, but there is no KB-JWT")]
    MissingKeyBinding,

    /// The KB-JWT's `iat` is outside the accepted window; holds the reason.
    #[error("{0}")]
    KeyBindingNotFresh(String),

    /// `sd_hash` of the KB-JWT is missing, or is not the hash of the presented SD-JWT.
    #[error("Invalid `sd_hash` in KB-JWT")]
    InvalidSdHash,

    /// The JWT's `alg` is not accepted; holds the reason.
    #[error("{component}: {reason}")]
    AlgorithmNotAllowed {
        component: SDJWTComponent,
        reason: String,
    },

    /// The Issuer-signed JWT has none of the `typ` values the Verifier expects.
    #[error("typ mismatch on the Issuer-signed JWT: found {found:?}")]
    IssuerTypMismatch { found: Option<String> },

    /// The signature of the Issuer-signed JWT or the KB-JWT does not verify.
    #[error("signature verification failed for {0}")]
    SignatureVerificationFailed(SDJWTComponent),

    #[cfg(feature = "delegate")]
    #[error("malformed delegation chain: {0}")]
    ChainParseError(String),

    #[cfg(feature = "delegate")]
    #[error("signature verification failed for chain link {link}: {reason}")]
    ChainSignatureFailed { link: usize, reason: String },

    #[cfg(feature = "delegate")]
    #[error("typ mismatch on chain link {link}: found {found:?}, expected {expected}")]
    ChainTypMismatch {
        link: usize,
        found: Option<String>,
        expected: &'static str,
    },

    #[cfg(feature = "delegate")]
    #[error("chain link {link} is missing both sd_hash and issuer_jwt_hash")]
    MissingChainBinding { link: usize },

    #[cfg(feature = "delegate")]
    #[error("chain link {link} binding hash mismatch")]
    InvalidChainBinding { link: usize },

    #[cfg(feature = "delegate")]
    #[error("invalid delegate payload: {0}")]
    InvalidDelegatePayload(String),

    #[cfg(feature = "delegate")]
    #[error("token lifetime invalid: {component} has expired")]
    ChainExpired { component: SDJWTComponent, exp: f64 },

    #[cfg(feature = "delegate")]
    #[error("token lifetime invalid: {component} is not yet valid")]
    ChainNotYetValid { component: SDJWTComponent, nbf: f64 },

    #[cfg(feature = "delegate")]
    #[error("delegation chain depth {0} exceeds configured limit")]
    ChainDepthLimitExceeded(usize),

    /// A valid delegation chain does not answer the requested transactions; holds the reason.
    #[cfg(feature = "delegate-transaction-data")]
    #[error("delegation does not match the requested transactions: {0}")]
    TransactionMismatch(String),

    #[error("{0}")]
    Unspecified(String),
}

#[cfg(all(test, not(all(target_arch = "wasm32", target_os = "unknown"))))]
mod tests {
    use super::{Error, SDJWTComponent};

    #[test]
    fn messages_name_the_component() {
        for (error, message) in [
            (
                Error::Expired(SDJWTComponent::IssuerJwt),
                "Issuer-signed JWT is expired (`exp` is in the past)",
            ),
            (
                Error::NotYetValid(SDJWTComponent::KeyBindingJwt),
                "KB-JWT is not yet valid (`nbf` is in the future)",
            ),
            (
                Error::InvalidNonce(SDJWTComponent::KeyBindingJwt),
                "Invalid nonce in KB-JWT",
            ),
        ] {
            assert_eq!(error.to_string(), message);
        }
    }

    #[cfg(feature = "delegate")]
    #[test]
    fn messages_name_the_chain_link() {
        let component = SDJWTComponent::ChainLink(3);
        for (error, message) in [
            (
                Error::InvalidAudience(component),
                "Invalid audience in chain link 3",
            ),
            (
                Error::ChainExpired {
                    component,
                    exp: 1.5,
                },
                "token lifetime invalid: chain link 3 has expired",
            ),
            (
                Error::ChainNotYetValid {
                    component,
                    nbf: 2.0,
                },
                "token lifetime invalid: chain link 3 is not yet valid",
            ),
        ] {
            assert_eq!(error.to_string(), message);
        }
    }
}
