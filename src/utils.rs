// Copyright (c) 2024 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

use crate::error;
use crate::error::Error;
use crate::error::Error::DeserializationError;

use base64::engine::general_purpose;
use base64::Engine;
use error::Result;
#[cfg(feature = "mock_salts")]
use lazy_static::lazy_static;
use rand::prelude::ThreadRng;
use rand::Rng;
use serde_json::Value;
#[cfg(feature = "mock_salts")]
use std::{collections::VecDeque, sync::Mutex};

#[cfg(feature = "mock_salts")]
lazy_static! {
    pub static ref SALTS: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
    // Whether disclosure JSON is re-spaced to match sd-jwt-python's `json.dumps` separators
    // (", " / ": ") before hashing. Needed so digests match a Python-generated reference;
    // must be turned off for references (e.g. sd-jwt-js) that serialize compactly.
    pub static ref MOCK_DISCLOSURE_PYTHON_SPACING: Mutex<bool> = Mutex::new(true);
}

#[cfg(feature = "mock_salts")]
pub fn set_mock_disclosure_python_spacing(enabled: bool) {
    *MOCK_DISCLOSURE_PYTHON_SPACING.lock().unwrap() = enabled;
}

#[doc(hidden)]
pub fn base64_hash(data: &[u8]) -> String {
    crate::digest::SDJWTDigestAlgorithm::default().base64_hash(data)
}

pub(crate) fn base64url_encode(data: &[u8]) -> String {
    general_purpose::URL_SAFE_NO_PAD.encode(data)
}

#[doc(hidden)]
pub fn base64url_decode(b64data: &str) -> Result<Vec<u8>> {
    general_purpose::URL_SAFE_NO_PAD
        .decode(b64data)
        .map_err(|e| Error::DeserializationError(e.to_string()))
}

pub(crate) fn base64_standard_encode(data: &[u8]) -> String {
    general_purpose::STANDARD.encode(data)
}

pub(crate) fn base64_standard_decode(b64data: &str) -> Result<Vec<u8>> {
    general_purpose::STANDARD
        .decode(b64data)
        .map_err(|e| Error::DeserializationError(e.to_string()))
}

/// Whether two `typ` values name the same media type (RFC 7515 §4.1.9). Parameters must be equal.
pub(crate) fn is_same_media_type(a: &str, b: &str) -> bool {
    fn split(typ: &str) -> (String, &str) {
        let (name, parameters) = typ.split_at(typ.find(';').unwrap_or(typ.len()));
        let prefix = if typ.contains('/') {
            ""
        } else {
            "application/"
        };
        (format!("{prefix}{name}").to_ascii_lowercase(), parameters)
    }
    split(a) == split(b)
}

/// Seconds since the Unix epoch.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(crate) fn now_seconds() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| Error::ConversionError(format!("timestamp: {}", e)))
}

/// Seconds since the Unix epoch, read from the JavaScript host.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub(crate) fn now_seconds() -> Result<u64> {
    Ok((js_sys::Date::now() / 1000.0) as u64)
}

pub(crate) fn generate_salt() -> String {
    let mut buf = [0u8; 16];
    ThreadRng::default().fill_bytes(&mut buf);
    base64url_encode(&buf)
}

#[cfg(feature = "mock_salts")]
pub(crate) fn generate_salt_mock() -> String {
    let mut salts = SALTS.lock().unwrap();
    return salts.pop_front().expect("SALTS is empty");
}

pub(crate) fn jwt_payload_decode(b64data: &str) -> Result<serde_json::Map<String, Value>> {
    let json = String::from_utf8(
        base64url_decode(b64data).map_err(|e| DeserializationError(e.to_string()))?,
    )
    .map_err(|e| DeserializationError(e.to_string()))?;
    json_object(&json, "JWT payload")
}

/// Parses `name` as a JSON object. For another type, serde_json's own error would repeat the value.
pub(crate) fn json_object(json: &str, name: &str) -> Result<serde_json::Map<String, Value>> {
    // Not as a `Value`: some features of serde_json give certain member names a meaning there.
    serde_json::from_str::<serde_json::Map<String, Value>>(json).map_err(|e| {
        DeserializationError(if e.is_data() {
            format!("{name} must be a JSON object")
        } else {
            e.to_string()
        })
    })
}

/// A JWT NumericDate claim as `f64` (values may be fractional). `Ok(None)`
/// if absent; `Err` if present but not a JSON number.
pub(crate) fn numeric_date(
    payload: &serde_json::Map<String, Value>,
    claim: &str,
) -> Result<Option<f64>> {
    match payload.get(claim) {
        None => Ok(None),
        Some(value) => value
            .as_f64()
            .map(Some)
            .ok_or_else(|| Error::InvalidInput(format!("`{}` is not a valid NumericDate", claim))),
    }
}

/// Fails if a date in `payload` is not a number, as RFC 7519 §4.1 requires.
pub(crate) fn check_numeric_dates(payload: &serde_json::Map<String, Value>) -> Result<()> {
    for claim in ["exp", "nbf", "iat"] {
        numeric_date(payload, claim)?;
    }
    Ok(())
}

/// `Send`, except on wasm32-unknown-unknown, where every type qualifies.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub trait MaybeSend: Send {}
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl<T: ?Sized + Send> MaybeSend for T {}

/// `Send`, except on wasm32-unknown-unknown, where every type qualifies.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub trait MaybeSend {}
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
impl<T: ?Sized> MaybeSend for T {}

/// `Sync`, except on wasm32-unknown-unknown, where every type qualifies.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub trait MaybeSync: Sync {}
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl<T: ?Sized + Sync> MaybeSync for T {}

/// `Sync`, except on wasm32-unknown-unknown, where every type qualifies.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub trait MaybeSync {}
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
impl<T: ?Sized> MaybeSync for T {}
