Issuing SD-JWTs: what is disclosable, `typ`, digest algorithms and co-signing.

# Which claims are selectively disclosable

[`ClaimsForSelectiveDisclosureStrategy`] decides it:

| Strategy | Selectively disclosable |
|---|---|
| `NoSDClaims` | Nothing |
| `TopLevel` | Each root claim, as a whole |
| `AllLevels` | Every claim and array element, at every level |
| `Custom(paths)` | The claims at these JSONPaths, such as `$.address.country` or `$.nationalities[0]` |

```rust
# mod support { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/guide/support.rs")); }
# use support::*;
# #[pollster::main] async fn main() -> Result<()> {
let mut issuer = SDJWTIssuer::new(issuer_signer());
let sd_jwt = issuer
    .issue_sd_jwt(
        json!({
            "iss": "https://issuer.example.com",
            "given_name": "John",
            "address": {"country": "DE", "locality": "Berlin"}
        }),
        ClaimsForSelectiveDisclosureStrategy::Custom(vec!["$.given_name", "$.address.locality"]),
        Some(holder_jwk()), // bound to this key, in `cnf`
        false,              // no decoy digests
        SDJWTSerializationFormat::Compact,
    )
    .await?;
# assert_eq!(sd_jwt.matches('~').count(), 3);
# Ok(()) }
```

# Claims that are always disclosed

RFC 9901 §9.7 requires that content critical to an SD-JWT's validity is not
selectively disclosable. The root claims `iss`, `aud`, `exp`, `nbf` and `cnf`
stay in plaintext: `TopLevel` and `AllLevels` leave them out, and a `Custom`
path into one of them (such as `$.exp`, `$.aud[0]` or `$.cnf.jwk`) is an
`Error::InvalidInput`. `iat` is treated the same way by default; call
[`SDJWTIssuer::with_selectively_disclosable_iat`] to let the strategy make it
selectively disclosable.

`aud` is kept whole: making individual entries of an `aud` array selectively
disclosable, which §9.7 permits, is not supported.

`exp`, `nbf` and `iat` must be numbers (RFC 7519 §4.1). The Issuer does not sign
anything else, nor does the Holder in extra claims of a Key Binding JWT or in a
Delegate Payload.

# The Holder's key

Pass the Holder's public key as `holder_key`, or put a `cnf` in the claims:

- If the claims carry a `cnf` with a `jwk` and `holder_key` is passed too, the two
  must be the same key. Only the key parameters are compared, not members such as
  `kid` or `alg`.
- A `cnf` without a `jwk` is kept as it is, and `holder_key` is then ignored.

An SD-JWT is signed, not encrypted, so the key in `cnf.jwk` must be public. The
Issuer does not sign or co-sign a private or symmetric one, nor a `cnf` that is
empty. The same goes for `cnf.jwk` in a Delegate Payload and in extra claims of a
Key Binding JWT, and for the `jwk` in the header of any signer. As `holder_key`,
pass the public key as well: `Jwk` drops the private members of the key types it
knows, and the Issuer refuses the others.

# Explicit typing

An SD-JWT can be mistaken for another kind of JWT that the same Issuer signs.
RFC 9901 §9.11 recommends that the Issuer sets the `typ` header parameter and
that the Verifier [checks it](crate::guide::verifying#explicit-typing):

```rust
# mod support { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/guide/support.rs")); }
# use support::*;
let issuer = SDJWTIssuer::new(issuer_signer()).with_typ("dc+sd-jwt");
```

# Digest algorithms

Issuers use SHA-256 for disclosure and decoy digests by default. To use another
supported algorithm, configure the Issuer before calling `issue_sd_jwt`:

```rust
# mod support { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/guide/support.rs")); }
# use support::*;
let issuer = SDJWTIssuer::new(issuer_signer())
    .with_digest_algorithm(SDJWTDigestAlgorithm::Sha384);
```

[`SDJWTDigestAlgorithm`] supports `Sha256`, `Sha384`, and `Sha512`, corresponding to
the case-sensitive top-level `_sd_alg` values `sha-256`, `sha-384`, and
`sha-512`. Holders and Verifiers read the algorithm from the Issuer-signed
payload and use it for disclosure digests and the Key Binding JWT's `sd_hash`.
When `_sd_alg` is absent, they use SHA-256 as required by
[RFC 9901 §4.1.1](https://www.rfc-editor.org/rfc/rfc9901.html#section-4.1.1).
The digest algorithm is independent of the JWS signature algorithm (`alg`,
such as `ES256`), which is selected by the signer.

# Multiple Issuer signatures

In the General JSON Serialization (RFC 9901 §8.3) an SD-JWT can be co-signed
by several Issuers. Each signature is made like the first one: its signer's
header (`alg`, `kid`, `x5c`, `jwk`) and the Issuer's `typ` are in its own
protected header. A `kid` is optional, but the Verifier's signature verifier must
tell the signers apart; the builtin one selects keys by `kid`:

```rust
# mod support { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/guide/support.rs")); }
# use support::*;
# #[pollster::main] async fn main() -> Result<()> {
# let strategy = ClaimsForSelectiveDisclosureStrategy::TopLevel;
let mut issuer_1 = SDJWTIssuer::new(Box::new(builtin_signer(ISSUER_KEY).with_kid("issuer-key-1")));
let issuer_2 = SDJWTIssuer::new(Box::new(builtin_signer(ISSUER_KEY_2).with_kid("issuer-key-2")));

let sd_jwt = issuer_1
    .issue_sd_jwt(claims(), strategy, None, false, SDJWTSerializationFormat::GeneralJson)
    .await?;
let sd_jwt = issuer_2.add_signature(&sd_jwt).await?;

// Holders and Verifiers pin both keys.
let signature_verifier = SDJWTSignatureVerifierBuiltin::new(&["ES256"], None)
    .with_issuer_verifying_key_for_kid("issuer-key-1", public_key(ISSUER_PUBLIC_KEY))?
    .with_issuer_verifying_key_for_kid("issuer-key-2", public_key(ISSUER_PUBLIC_KEY_2))?;
# SDJWTVerifier::new(Box::new(signature_verifier), sd_jwt, None, None, SDJWTSerializationFormat::GeneralJson).await?;
# Ok(()) }
```

How a Verifier treats several signatures is in
[Several Issuer signatures](crate::guide::verifying#several-issuer-signatures).

[`ClaimsForSelectiveDisclosureStrategy`]: crate::ClaimsForSelectiveDisclosureStrategy
[`SDJWTIssuer::with_selectively_disclosable_iat`]: crate::SDJWTIssuer::with_selectively_disclosable_iat
[`SDJWTDigestAlgorithm`]: crate::SDJWTDigestAlgorithm
