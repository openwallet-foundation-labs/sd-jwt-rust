The API without `async`, with the `sync` feature.

[`sd_jwt_rs::sync`](crate::sync) has non-async versions of
`SDJWTIssuer`, `SDJWTHolder` and `SDJWTVerifier`, and of the `SDJWTSigner` and
`SDJWTSignatureVerifier` traits, for signers and signature verifiers that
never wait, such as a platform keystore called over FFI:

```rust
# mod support { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/guide/support.rs")); }
# use support::{claims, holder_jwk, issuer_signer};
use sd_jwt_rs::error::Result;
use sd_jwt_rs::sync::{SDJWTIssuer, SDJWTSigner};
use sd_jwt_rs::{ClaimsForSelectiveDisclosureStrategy, SDJWTSerializationFormat, SDJWTSignerHeader};

struct KeystoreSigner { /* handle to one keystore key */ }

impl SDJWTSigner for KeystoreSigner {
    fn header(&self) -> Result<SDJWTSignerHeader> {
        Ok(SDJWTSignerHeader::new("ES256"))
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        keystore_sign(message)
    }
}
# fn keystore_sign(message: &[u8]) -> Result<Vec<u8>> { SDJWTSigner::sign(&*issuer_signer(), message) }

# fn main() -> Result<()> {
let sd_jwt = SDJWTIssuer::new(Box::new(KeystoreSigner {})).issue_sd_jwt(
    claims(),
    ClaimsForSelectiveDisclosureStrategy::TopLevel,
    Some(holder_jwk()),
    false,
    SDJWTSerializationFormat::Compact,
)?;
# Ok(()) }
```

It shares all its code with the asynchronous API and needs no runtime: a
provider that never waits lets every call finish at once.
`SDJWTSignerBuiltin` and `SDJWTSignatureVerifierBuiltin` work with both APIs,
and [`sync::AsAsync(provider)`](crate::sync::AsAsync) lets a synchronous signer or
signature verifier be used with the asynchronous one. The traits have the same
names in both APIs, so import only the family you use; with both in scope, call a
builtin's method as `sync::SDJWTSigner::sign(&signer, message)`.
