Verifying a presentation: Key Binding, freshness, required claims, `typ` and errors.

Settings go into [`SDJWTVerifierOptions`], for [`SDJWTVerifier::new_with_options`]:

```rust
# mod support { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/guide/support.rs")); }
# use support::*;
use std::time::Duration;

# #[pollster::main] async fn main() -> Result<()> {
# let presentation = presentation().await;
let options = SDJWTVerifierOptions::default()
    .with_kb_iat_window(KbJwtIatWindow::new(Duration::from_secs(30), Duration::from_secs(5)))
    .with_required_claims(&["exp", "vct"])
    .with_expected_typ(&["dc+sd-jwt"]);

let verifier = SDJWTVerifier::new_with_options(
    signature_verifier(), presentation, Some(aud()), Some(nonce()),
    SDJWTSerializationFormat::Compact, options,
).await?;
assert_eq!(verifier.verified_claims["given_name"], "John");
# Ok(()) }
```

# Key Binding JWT freshness

When `expected_aud` and `expected_nonce` are given, the Verifier requires a Key
Binding JWT and verifies it; without them, one that is present must be
well-formed but is not verified. Verifying it includes checking that its `iat`
is within an acceptable window of its own clock (RFC 9901 §7.3 step 5e).
By default the Key Binding JWT may be at most 5 minutes old and at most 60
seconds in the future. `with_kb_iat_window` sets a different window.

# Validity and required claims

The Verifier checks `exp` and `nbf` on the payload after the Disclosures are
applied (RFC 9901 §7.1 step 6), so a selectively disclosed `exp` is checked
too. Both are given 60 seconds of leeway for clock skew. Neither has to be there.

Which other claims a presentation must carry depends on the application
(§9.7); name them with `with_required_claims`, and a presentation that lacks one,
or withholds its Disclosure, is rejected.

The Verifier does not check an `aud` in the Issuer-signed JWT, because
`expected_aud` applies only to the Key Binding JWT. If your Issuers set `aud`,
compare `verified_claims["aud"]` with your own identifier.

# The Issuer

The builtin signature verifier picks the Issuer's key by `kid` and does not look at
`iss`. That is enough if it holds the keys of one Issuer. With the keys of several
Issuers, any of them can sign for any `iss`: compare `verified_claims["iss"]` with
the owner of the key, or do it in your own
[signature verifier](crate::guide::signers#your-own-signer-or-signature-verifier), which
gets the `iss` in its request.

# Explicit typing

The Verifier checks the `typ` that an Issuer
[sets](crate::guide::issuing#explicit-typing) only if you name the expected
type, or several, any of which is accepted: `with_expected_typ(&["dc+sd-jwt", "vc+sd-jwt"])`.
An SD-JWT without a `typ` is then rejected.

Case and a leading `application/` do not matter (RFC 7515 §4.1.9). With several
Issuer signatures, one with another `typ` counts as a failed signature. In a
delegation chain, the option is about the Issuer-signed JWT; the `typ` of a link
and of the KB-JWT is always checked. A Holder can use the option with
`SDJWTVerifier::new_with_options` and `SDJWTHolder::from_verified`.

# Several Issuer signatures

An SD-JWT in the General JSON Serialization can carry
[several Issuer signatures](crate::guide::issuing#multiple-issuer-signatures).
`SDJWTVerifier::new` and `SDJWTHolder::new` require every signature present
to verify. `SDJWTHolder::new_with_policy(.., SDJWTSignaturePolicy::Any)`, and
`SDJWTVerifier::new_with_options` with
`SDJWTVerifierOptions::default().with_signature_policy(SDJWTSignaturePolicy::Any)`,
accept the SD-JWT when at least one does, for a party that trusts only some of the
Issuers; it stops at the first signature that verifies. A signature whose
`alg` is outside the verifier's allowlist counts as a failed signature, so
`Any` skips a co-signer using an unsupported algorithm. When several
signatures fail under `Any`, their errors are combined into one
`Error::InvalidInput`.

Either way the policy covers the signatures *present*: the `signatures`
array is not integrity protected, so a co-signature can be removed or
duplicated in transit. To require specific signers, let your
`SDJWTSignatureVerifier`, the component that selects and trusts keys by
`kid`, `x5c` or otherwise, record the keys it accepts, under
`SDJWTSignaturePolicy::All`. Malformed input, such as a header parameter in
both the protected and the unprotected header, `crit`, or `disclosures`
outside the first signature, is rejected under every policy.

# Errors

A Verifier reports these failures with their own [`Error`] variants. The
`component` is an [`SDJWTComponent`]: `IssuerJwt`, `KeyBindingJwt` (the KB-JWT)
or, for a delegation chain, `ChainLink(n)`, counted from 0:

| Variant | Returned when |
|---|---|
| `Expired(component)` | `exp` of the Issuer-signed JWT or the KB-JWT is more than 60 seconds in the past |
| `NotYetValid(component)` | `nbf` of the Issuer-signed JWT or the KB-JWT is more than 60 seconds in the future |
| `InvalidAudience(component)` | `aud` of the KB-JWT, or of the last link of a received chain, is not the expected one |
| `InvalidNonce(component)` | `nonce` of the KB-JWT, or of the last link of a received chain, is not the expected one |
| `MissingRequiredClaim(claim)` | A claim named in `with_required_claims` is absent, or its Disclosure was withheld |
| `MissingKeyBinding` | Key Binding is expected, but the presentation has no KB-JWT |
| `KeyBindingNotFresh(reason)` | `iat` of the KB-JWT is outside the accepted window |
| `InvalidSdHash` | `sd_hash` of the KB-JWT is missing or does not match: the KB-JWT was made for another SD-JWT, or for other Disclosures |
| `AlgorithmNotAllowed { component, reason }` | `alg` is `none` or an HMAC, is not one of the signature verifier's `allowed_algs`, or does not fit the pinned Issuer key |
| `IssuerTypMismatch { found }` | `typ` of the Issuer-signed JWT is missing or is none of those named in `with_expected_typ` |
| `SignatureVerificationFailed(component)` | The signature of the Issuer-signed JWT or the KB-JWT does not verify; a custom signature verifier should return it too, with `request.role.into()` as the component |
| `TransactionMismatch(reason)` | A valid delegation chain does not answer the transactions passed to `verify_delegation_from_transaction_data` |

Other failures are `InvalidInput` or a more specific variant. The links of a
delegation chain have variants of their own: those named `Chain...`, such as
`ChainExpired`, and `MissingChainBinding`, `InvalidChainBinding` and
`InvalidDelegatePayload`. Several failing Issuer signatures under
`SDJWTSignaturePolicy::Any` give one `InvalidInput`. If the builtin signature
verifier has no algorithms for the Holder's signatures, a KB-JWT or a delegation
link gives `KeyNotFound`.

The messages do not repeat claim values, Disclosures or JWTs, so that these do
not end up in logs. They may repeat claim names, digests, `alg`, `typ`, `kid` and an
unsupported `_sd_alg`, which the sender chooses: they are escaped, but can be of any
length.

[`SDJWTVerifierOptions`]: crate::SDJWTVerifierOptions
[`SDJWTVerifier::new_with_options`]: crate::SDJWTVerifier::new_with_options
[`Error`]: crate::error::Error
[`SDJWTComponent`]: crate::error::SDJWTComponent
