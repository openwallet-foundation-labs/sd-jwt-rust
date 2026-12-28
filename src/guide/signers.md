Signers and signature verifiers: keys in memory, in a keystore, in an HSM or KMS.

An Issuer takes a signer; a Verifier takes a signature verifier; a Holder takes
a signature verifier for the Issuer signature and, to present with Key
Binding, a signer for the Key Binding JWT.

# Keys in memory

[`SDJWTSignerBuiltin`] and [`SDJWTSignatureVerifierBuiltin`] cover the common case
where raw key material is held in memory. They bind each key to exactly one JWS
algorithm (RFC 8725 §3.1): [`SDJWTKeyWithAlg`] pairs a key with its algorithm.

```rust
# mod support { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/guide/support.rs")); }
# use support::*;
# fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
# let (private_pem, public_pem, old_public_pem) = (ISSUER_KEY, ISSUER_PUBLIC_KEY, ISSUER_PUBLIC_KEY_2);
let private_key = EncodingKey::from_ec_pem(private_pem.as_bytes())?;
let signer = SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(private_key, "ES256"))?
    .with_kid("2026-12");

let public_key = DecodingKey::from_ec_pem(public_pem.as_bytes())?;
let old_public_key = DecodingKey::from_ec_pem(old_public_pem.as_bytes())?;
// The algorithms accepted from the Issuer, and from the Holder in a Key Binding JWT.
let signature_verifier = SDJWTSignatureVerifierBuiltin::new(&["ES256"], Some(&["ES256"]))
    .with_issuer_verifying_key(SDJWTKeyWithAlg::new(public_key, "ES256"))?
    .with_issuer_verifying_key_for_kid("2025-12", SDJWTKeyWithAlg::new(old_public_key, "ES256"))?;
# Ok(()) }
```

- `.with_kid(kid)`, `.with_x5c(chain)` and `.with_jwk(jwk)` write those parameters
  to every JWS that the signer signs. There are methods for `jku`, `x5u`, `x5t` and
  `x5t#S256` too.
- The second argument of `SDJWTSignatureVerifierBuiltin::new` is `None` when Key
  Binding is not verified.
- For key rotation, `with_issuer_verifying_key_for_kid(kid, key)` registers
  additional pinned keys selected by the token's header `kid`, falling back to the
  `with_issuer_verifying_key` default key when one is bound.
- The builtin does not look at `iss`, see
  [The Issuer](crate::guide::verifying#the-issuer) if you trust several Issuers.

# Your own signer or signature verifier

To keep keys in a platform keystore, HSM, or remote KMS, where keys are
non-extractable and only the signing or verification *operation* may cross the
boundary, implement [`SDJWTSigner`] and [`SDJWTSignatureVerifier`]:

```rust
# mod support { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/guide/support.rs")); }
# use support::{issuer_signer, COMPACT, claims};
# use sd_jwt_rs::{ClaimsForSelectiveDisclosureStrategy, SDJWTIssuer, SDJWTVerifier};
use sd_jwt_rs::error::{Error, Result};
use sd_jwt_rs::{
    async_trait, SDJWTKeyRequest, SDJWTSignatureRole, SDJWTSignatureVerifier, SDJWTSigner,
    SDJWTSignerHeader,
};

struct KeystoreSigner { /* handle to one keystore key */ }

#[async_trait]
impl SDJWTSigner for KeystoreSigner {
    fn header(&self) -> Result<SDJWTSignerHeader> {
        // JWS `alg` of the keystore-held key and, optionally, parameters
        // identifying it: `kid`, `x5c` or `jwk`.
        Ok(SDJWTSignerHeader::new("ES256").with_kid("issuer-key-1"))
    }
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        // Sign the raw JWS signing input with the keystore-held key.
        keystore_sign("issuer-key-1", message).await
    }
}

struct KeystoreVerifier { /* trusted keys */ }

#[async_trait]
impl SDJWTSignatureVerifier for KeystoreVerifier {
    fn allowed_algs(&self, _role: SDJWTSignatureRole) -> Result<Vec<String>> {
        // Algorithm allowlist (RFC 8725 §3.1): the library rejects any JWT
        // whose header `alg` is not listed here BEFORE calling `verify`.
        Ok(vec!["ES256".to_string()])
    }
    async fn verify(&self, message: &[u8], signature: &[u8], request: &SDJWTKeyRequest) -> Result<()> {
        // Select and trust a key for the signer `request` describes.
        // `request.iss` / `kid` / `x5c` / `jwk` are UNVERIFIED input.
        let trusted = request.role == SDJWTSignatureRole::IssuerJwt
            && request.iss.as_deref() == Some("https://issuer.example.com");
        if trusted && keystore_verify("issuer-key-1", message, signature).await {
            return Ok(());
        }
        Err(Error::SignatureVerificationFailed(request.role.into()))
    }
}
# async fn keystore_sign(_key: &str, message: &[u8]) -> Result<Vec<u8>> {
#     issuer_signer().sign(message).await
# }
# async fn keystore_verify(_key: &str, _message: &[u8], signature: &[u8]) -> bool {
#     signature.len() == 64
# }
# #[pollster::main] async fn main() -> Result<()> {
# let sd_jwt = SDJWTIssuer::new(Box::new(KeystoreSigner {}))
#     .issue_sd_jwt(claims(), ClaimsForSelectiveDisclosureStrategy::TopLevel, None, false, COMPACT).await?;
# SDJWTVerifier::new(Box::new(KeystoreVerifier {}), sd_jwt, None, None, COMPACT).await?;
# Ok(()) }
```

`async_trait` is re-exported as `sd_jwt_rs::async_trait`. Both traits are also
implemented for `Box<T>` and `Arc<T>`, so one signer can serve several Issuers.
The API needs no particular runtime.

# Who checks what

The library keeps ownership of all JWS encoding/decoding, header parsing
(rejecting `alg` `none` and symmetric `HS*`), `exp`/`nbf` validation, and
enforcing the verifier's algorithm allowlist; the verifier owns key
selection and trust. A signer supplies its protected header parameters:
`alg` and, to identify its key, `kid`, `x5c` or `jwk`. `typ` is set by the
library: the Issuer's ([`SDJWTIssuer::with_typ`], e.g. `dc+sd-jwt`) or
`kb+jwt` for a Key Binding JWT.

[`SDJWTSignerBuiltin`]: crate::SDJWTSignerBuiltin
[`SDJWTSignatureVerifierBuiltin`]: crate::SDJWTSignatureVerifierBuiltin
[`SDJWTKeyWithAlg`]: crate::SDJWTKeyWithAlg
[`SDJWTSigner`]: crate::SDJWTSigner
[`SDJWTSignatureVerifier`]: crate::SDJWTSignatureVerifier
[`SDJWTIssuer::with_typ`]: crate::SDJWTIssuer::with_typ
