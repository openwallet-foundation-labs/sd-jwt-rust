Presenting an SD-JWT: choosing claims, holding verified SD-JWTs, extra Key Binding claims.

# Choosing the claims to disclose

[`SDJWTHolder::create_presentation`] takes the claims to disclose by name:

```rust
# mod support { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/guide/support.rs")); }
# use support::*;
# #[pollster::main] async fn main() -> Result<()> {
# let mut holder = holder().await;
let claims_to_disclose = json!({
    "given_name": true,
    "nickname": "optional",
    "address": {"country": true},
    "nationalities": [false, true]
});
let presentation = holder
    .create_presentation(claims_to_disclose.as_object().unwrap().clone(), Some(nonce()), Some(aud()))
    .await?;
# let verified = SDJWTVerifier::new(signature_verifier(), presentation, Some(aud()), Some(nonce()), COMPACT).await?.verified_claims;
# assert_eq!(verified["address"], json!({"country": "DE"}));
# assert_eq!(verified["nationalities"], json!(["US"]));
# assert!(verified.get("vct").is_none());
# Ok(()) }
```

| Value | Meaning |
|---|---|
| `true` | Disclose the claim. It is an error if the SD-JWT does not carry it. Selectively disclosable claims inside it stay undisclosed |
| `"optional"` | Disclose the claim if the SD-JWT carries it |
| An object or array | Disclose the claim and what is asked for inside it. It must be of the same type as the claim |
| `false` | Withhold the claim. It is an error if the Issuer always discloses it |
| `null` | The same as leaving the claim out |

Any other value, such as a number or another text, is an `Error::InvalidInput`.

An array has one entry per element, so the example discloses only the second
nationality. Positions refer to the array as a Verifier sees it, so decoy
digests are not counted. `null` stands for an element there is nothing to say
about.

If all that is asked for inside an object or array is `"optional"`, nothing
needs to be there. If none of it is, the object or array is not disclosed either.

A Key Binding JWT needs the Holder's key in the presentation. If the Issuer made
`cnf` or a part of it selectively disclosable, disclose all of it; otherwise the
Holder signs nothing and returns an `Error::InvalidInput`.

# Holding what is already verified

[`SDJWTHolder::from_verified`] takes the result of an [`SDJWTVerifier`] instead of
verifying the Issuer signature again, as often as needed:

```rust
# mod support { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/guide/support.rs")); }
# use support::*;
# #[pollster::main] async fn main() -> Result<()> {
# let sd_jwt = issued_sd_jwt().await;
let verified = SDJWTVerifier::new(signature_verifier(), sd_jwt, None, None, COMPACT).await?;
let mut holder = SDJWTHolder::from_verified(&verified, Some(holder_signer()))?;
# holder.create_presentation(Map::new(), Some(nonce()), Some(aud())).await?;
# Ok(()) }
```

# Extra claims in the Key Binding JWT

[`SDJWTHolder::create_presentation_with_kb_claims`] adds claims to the Key
Binding JWT, for example the hashes of OpenID4VP `transaction_data`:

```rust
# mod support { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/guide/support.rs")); }
# use support::*;
# #[pollster::main] async fn main() -> Result<()> {
# let mut holder = holder().await;
# let hash = "fOBUSQvo46yQO-wRwXBcGqvnbKIueISEL961_Sjd4do";
# let claims_to_disclose = Map::new();
let kb_claims = json!({"transaction_data_hashes": [hash], "transaction_data_hashes_alg": "sha-256"});
let presentation = holder
    .create_presentation_with_kb_claims(
        claims_to_disclose, nonce(), aud(), kb_claims.as_object().unwrap().clone(),
    )
    .await?;
# let verifier = SDJWTVerifier::new(signature_verifier(), presentation, Some(aud()), Some(nonce()), COMPACT).await?;
# assert_eq!(verifier.key_binding_claims.unwrap()["transaction_data_hashes"][0], hash);
# Ok(()) }
```

The library sets `iat`, `aud`, `nonce` and `sd_hash` itself, so an extra claim
with one of these names is an `Error::InvalidInput`. RFC 9901 §4.3 advises
against extra claims without a compelling reason, as they may harm
interoperability.

After verifying a Key Binding JWT, the Verifier has all its claims in
`key_binding_claims`, which is `None` if none was verified. The library does not
interpret the extra ones: compare their values, such as
`transaction_data_hashes`, with your own request.

[`SDJWTHolder::create_presentation`]: crate::SDJWTHolder::create_presentation
[`SDJWTHolder::create_presentation_with_kb_claims`]: crate::SDJWTHolder::create_presentation_with_kb_claims
[`SDJWTHolder::from_verified`]: crate::SDJWTHolder::from_verified
[`SDJWTVerifier`]: crate::SDJWTVerifier
