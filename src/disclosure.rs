// Copyright (c) 2024 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

use crate::digest::SDJWTDigestAlgorithm;
use crate::utils::base64url_encode;
#[cfg(not(feature = "mock_salts"))]
use crate::utils::generate_salt;
#[cfg(feature = "mock_salts")]
use crate::utils::generate_salt_mock;
use serde_json::Value;

#[derive(Debug)]
pub(crate) struct SDJWTDisclosure {
    pub raw_b64: String,
    pub hash: String,
}

impl SDJWTDisclosure {
    pub(crate) fn new<V>(
        key: Option<String>,
        value: V,
        digest_algorithm: SDJWTDigestAlgorithm,
    ) -> Self
    where
        V: ToString,
    {
        #[cfg(not(feature = "mock_salts"))]
        let salt = generate_salt();
        let mut value_str = value.to_string();

        #[cfg(feature = "mock_salts")]
        let python_spacing = *crate::utils::MOCK_DISCLOSURE_PYTHON_SPACING.lock().unwrap();
        #[cfg(not(feature = "mock_salts"))]
        let python_spacing = true;

        #[cfg(feature = "mock_salts")]
        let salt = {
            if python_spacing {
                value_str = value_str
                    .replace(":[", ": [")
                    .replace(',', ", ")
                    .replace("\":", "\": ")
                    .replace("\":  ", "\": ");
            }
            generate_salt_mock()
        };

        if !value_str.is_ascii() {
            value_str = escape_unicode_chars(&value_str);
        }

        // The outer [salt, key, value] separators are independent of
        // value_str's own (possibly re-spaced above) formatting: production
        // use and the Python-reference interop always match sd-jwt-python's
        // `json.dumps` separators (", " / ": "); the JS-reference interop
        // needs `JSON.stringify`'s fully compact separators instead.
        let data = match (&key, python_spacing) {
            (Some(key), true) => format!(r#"["{}", {}, {}]"#, salt, escape_json(key), value_str),
            (Some(key), false) => format!(r#"["{}",{},{}]"#, salt, escape_json(key), value_str),
            (None, true) => format!(r#"["{}", {}]"#, salt, value_str),
            (None, false) => format!(r#"["{}",{}]"#, salt, value_str),
        };

        let raw_b64 = base64url_encode(data.as_bytes());
        let hash = digest_algorithm.base64_hash(raw_b64.as_bytes());

        Self { raw_b64, hash }
    }
}

fn escape_unicode_chars(s: &str) -> String {
    let mut result = String::new();

    for c in s.chars() {
        if c.is_ascii() {
            result.push(c);
        } else {
            // JSON escapes a character above U+FFFF as a surrogate pair.
            for unit in c.encode_utf16(&mut [0; 2]) {
                result.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }

    result
}

fn escape_json(s: &str) -> String {
    Value::String(String::from(s)).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::base64url_decode;
    use regex::Regex;

    #[test]
    fn test_sdjwt_disclosure_when_key_is_none() {
        let sdjwt_disclosure = SDJWTDisclosure::new(None, "test", SDJWTDigestAlgorithm::default());
        let decoded_disclosure: String =
            String::from_utf8(base64url_decode(&sdjwt_disclosure.raw_b64).unwrap()).unwrap();

        let re = Regex::new(r#"\[".*", test]"#).unwrap();
        assert!(re.is_match(&decoded_disclosure));
    }

    #[test]
    fn test_sdjwt_disclosure_when_key_is_present() {
        let sdjwt_disclosure = SDJWTDisclosure::new(
            Some("key".to_string()),
            "test",
            SDJWTDigestAlgorithm::default(),
        );
        let decoded =
            String::from_utf8(base64url_decode(&sdjwt_disclosure.raw_b64).unwrap()).unwrap();

        let re = Regex::new(r#"\[".*", "key", test]"#).unwrap();
        assert!(re.is_match(&decoded));
    }

    #[test]
    fn non_ascii_characters_are_escaped_as_json() {
        let value = serde_json::json!("\u{80}é\u{980}中\u{ffff}😀\u{10ffff}");
        let escaped = escape_unicode_chars(&value.to_string());
        assert_eq!(
            escaped,
            r#""\u0080\u00e9\u0980\u4e2d\uffff\ud83d\ude00\udbff\udfff""#
        );
        assert_eq!(serde_json::from_str::<Value>(&escaped).unwrap(), value);
    }
}
