# SD-JWT Rust Reference Implementation

This is the reference implementation of the [IETF SD-JWT specification (RFC 9901)](https://www.rfc-editor.org/rfc/rfc9901.html) written in Rust.

Note: while the project is started as a reference implementation, it is intended to evolve into a production-ready, high-performance implementation in the long run.

## API
Note: the crate is still at version 0.x, so the API should be considered experimental.
Proposals about API improvements are highly appreciated.

```rust
async fn demo() {
    let issuer_signer = Box::new(SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(issuer_private_key, "ES256")).unwrap());
    let mut issuer = SDJWTIssuer::new(issuer_signer);
    let sd_jwt = issuer.issue_sd_jwt(claims, ClaimsForSelectiveDisclosureStrategy::AllLevels, holder_jwk, add_decoy, SDJWTSerializationFormat::Compact).await.unwrap();

    let issuer_signature_verifier = Box::new(SDJWTSignatureVerifierBuiltin::new(&["ES256"], None)
        .with_issuer_verifying_key(SDJWTKeyWithAlg::new(issuer_public_key.clone(), "ES256")).unwrap());
    // `None`: no Key Binding signer, as this presentation has no Key Binding JWT.
    let mut holder = SDJWTHolder::new(issuer_signature_verifier, None, sd_jwt, SDJWTSerializationFormat::Compact).await.unwrap();
    let presentation = holder.create_presentation(claims_to_disclosure, None, None).await.unwrap();

    let verifier = Box::new(SDJWTSignatureVerifierBuiltin::new(&["ES256"], None)
        .with_issuer_verifying_key(SDJWTKeyWithAlg::new(issuer_public_key, "ES256")).unwrap());
    let verified_claims = SDJWTVerifier::new(verifier, presentation, None, None, SDJWTSerializationFormat::Compact).await.unwrap()
                            .verified_claims;
}
```

The API is asynchronous, so a signer or signature verifier may wait on a
remote key service or a JavaScript promise. It needs no particular runtime.
For a blocking API see [Synchronous API](#synchronous-api).

See `tests/async_api.rs` and `tests/demos.rs` for more details.

### Custom signers and signature verifiers

`SDJWTSignerBuiltin` and `SDJWTSignatureVerifierBuiltin` cover the common case
where raw key material is held in memory. To keep keys in a platform keystore,
HSM, or remote KMS — where keys are non-extractable and only the
signing/verification *operation* may cross the boundary — implement
`SDJWTSigner` and/or `SDJWTSignatureVerifier` and inject those instead:

```rust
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
    }
}

struct KeystoreVerifier { /* trusted keys */ }

#[async_trait]
impl SDJWTSignatureVerifier for KeystoreVerifier {
    fn allowed_algs(&self, role: SDJWTSignatureRole) -> Result<Vec<String>> {
        // Algorithm allowlist (RFC 8725 §3.1): the library rejects any JWT
        // whose header `alg` is not listed here BEFORE calling `verify`.
    }
    async fn verify(&self, message: &[u8], signature: &[u8], request: &SDJWTKeyRequest) -> Result<()> {
        // Select and trust a key for the signer `request` describes.
        // `request.iss` / `kid` / `x5c` / `jwk` are UNVERIFIED input.
    }
}
```

`async_trait` is re-exported as `sd_jwt_rs::async_trait`. Both traits are also
implemented for `Box<T>` and `Arc<T>`, so one signer can serve several Issuers.

An Issuer takes a signer; a Verifier takes a signature verifier; a Holder takes
a signature verifier for the Issuer signature and, to present with Key
Binding, a signer for the Key Binding JWT.

The library keeps ownership of all JWS encoding/decoding, header parsing
(rejecting `alg` `none` and symmetric `HS*`), `exp`/`nbf` validation, and
enforcing the verifier's algorithm allowlist; the verifier owns key
selection and trust. A signer supplies its protected header parameters:
`alg` and, to identify its key, `kid`, `x5c` or `jwk`. `typ` is set by the
library — the Issuer's (`SDJWTIssuer::with_typ`, e.g. `dc+sd-jwt`) or
`kb+jwt` for a Key Binding JWT.

The builtins bind each key to exactly one JWS algorithm (RFC 8725 §3.1) —
`SDJWTKeyWithAlg` pairs a key with its algorithm. `SDJWTSignerBuiltin::new(key)`
signs with one key; `.with_kid(kid)`, `.with_x5c(chain)` and `.with_jwk(jwk)`
write those parameters to every JWS it signs.
`SDJWTSignatureVerifierBuiltin::new(issuer_algs, holder_algs)` declares the
Issuer allowlist and, optionally, the Key Binding one (`None` when Key Binding
is not verified). For key rotation, `with_issuer_verifying_key_for_kid(kid,
key)` registers additional pinned keys selected by the token's header `kid`,
falling back to the `with_issuer_verifying_key` default key when one is
bound.

### Multiple Issuer signatures

In the General JSON Serialization (RFC 9901 §8.3) an SD-JWT can be co-signed
by several Issuers. Each signature is made like the first one — its signer's
header (`alg`, `kid`, `x5c`, `jwk`) and the Issuer's `typ` in its own
protected header. A `kid` is
optional, but the Verifier's signature verifier must tell the signers apart;
the builtin one selects keys by `kid`:

```rust
async fn co_sign() {
    let sd_jwt = issuer_1.issue_sd_jwt(claims, strategy, holder_jwk, false, SDJWTSerializationFormat::GeneralJson).await.unwrap();
    // `issuer_2`'s signer is bound with `.with_kid("issuer-key-2")`.
    let sd_jwt = issuer_2.add_signature(&sd_jwt).await.unwrap();

    // A signature verifier with both keys pinned via `with_issuer_verifying_key_for_kid`.
    let verifier = SDJWTVerifier::new(signature_verifier, presentation, aud, nonce, SDJWTSerializationFormat::GeneralJson).await.unwrap();
}
```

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
`SDJWTSignatureVerifier` — the component that selects and trusts keys, by
`kid`, `x5c` or otherwise — record the keys it accepts, under
`SDJWTSignaturePolicy::All`. Malformed input — e.g. a header parameter in
both the protected and the unprotected header, `crit`, or `disclosures`
outside the first signature — is rejected under every policy.

### Digest algorithms

Issuers use SHA-256 for disclosure and decoy digests by default. To issue an
SD-JWT with another supported algorithm, configure the issuer before calling
`issue_sd_jwt`:

```rust
let mut issuer = SDJWTIssuer::new(issuer_signer)
    .with_digest_algorithm(SDJWTDigestAlgorithm::Sha384);
let sd_jwt = issuer.issue_sd_jwt(claims, ClaimsForSelectiveDisclosureStrategy::AllLevels, holder_jwk, add_decoy, SDJWTSerializationFormat::Compact).await.unwrap();
```

`SDJWTDigestAlgorithm` supports `Sha256`, `Sha384`, and `Sha512`, corresponding to
the case-sensitive top-level `_sd_alg` values `sha-256`, `sha-384`, and
`sha-512`. Holders and verifiers read the algorithm from the Issuer-signed
payload and use it for disclosure digests and the Key Binding JWT's `sd_hash`.
When `_sd_alg` is absent, they use SHA-256 as required by
[RFC 9901 §4.1.1](https://www.rfc-editor.org/rfc/rfc9901.html#section-4.1.1).
The digest algorithm is independent of the JWS signature algorithm (`alg`,
such as `ES256`), which is selected by the signer.

### Key Binding JWT freshness

When `expected_aud` and `expected_nonce` are given, the Verifier requires a Key
Binding JWT and verifies it; without them, one that is present must be
well-formed but is not verified. Verifying it includes checking that its `iat`
is within an acceptable window of its own clock (RFC 9901 §7.3 step 5e).
By default the Key Binding JWT may be at most 5 minutes old and at most 60
seconds in the future. Use `SDJWTVerifier::new_with_options` to set a
different window:

```rust
use std::time::Duration;

let options = SDJWTVerifierOptions::default()
    .with_kb_iat_window(KbJwtIatWindow::new(Duration::from_secs(30), Duration::from_secs(5)));
let verifier = SDJWTVerifier::new_with_options(
    signature_verifier, presentation, Some(aud), Some(nonce),
    SDJWTSerializationFormat::Compact, options,
).await?;
```

### Validity and required claims

The Verifier checks `exp` and `nbf` on the payload after the Disclosures are
applied (RFC 9901 §7.1 step 6), so a selectively disclosed `exp` is checked
too. Which other claims a presentation must carry depends on the application
(§9.7); name them with `SDJWTVerifierOptions::with_required_claims`, and a
presentation that lacks one, or withholds its Disclosure, is rejected:

```rust
let options = SDJWTVerifierOptions::default().with_required_claims(&["exp", "vct"]);
```

The Verifier does not check an `aud` in the Issuer-signed JWT, because
`expected_aud` applies only to the Key Binding JWT. If your Issuers set `aud`,
compare `verified_claims["aud"]` with your own identifier.

### Explicit typing

An SD-JWT can be mistaken for another kind of JWT that the same Issuer signs.
RFC 9901 §9.11 recommends that the Issuer sets the `typ` header parameter and
that the Verifier checks it. The Verifier does so only if you name the expected
type, or several, any of which is accepted:

```rust
let issuer = SDJWTIssuer::new(issuer_signer).with_typ("dc+sd-jwt");

let options = SDJWTVerifierOptions::default().with_expected_typ(&["dc+sd-jwt", "vc+sd-jwt"]);
```

Case and a leading `application/` do not matter (RFC 7515 §4.1.9). With several
Issuer signatures, one with another `typ` counts as a failed signature. In a
delegation chain, the option is about the Issuer-signed JWT; the `typ` of a link
and of the KB-JWT is always checked. A Holder can use the option with
`SDJWTVerifier::new_with_options` and `SDJWTHolder::from_verified`.

### Verification errors

A Verifier reports these failures with their own `Error` variants. The
`component` is an `SDJWTComponent`: `IssuerJwt`, `KeyBindingJwt` (the KB-JWT)
or, for a delegation chain, `ChainLink(n)`, counted from 0:

| Variant | Returned when |
|---|---|
| `Expired(component)` | `exp` of the Issuer-signed JWT or the KB-JWT is in the past |
| `NotYetValid(component)` | `nbf` of the Issuer-signed JWT or the KB-JWT is in the future |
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

Other failures are `InvalidInput` or a more specific variant, and the links of a
delegation chain have their own `Chain...` variants, such as `ChainExpired`.
Several failing Issuer signatures under `SDJWTSignaturePolicy::Any` give one
`InvalidInput`, see [Multiple Issuer signatures](#multiple-issuer-signatures).
If the builtin signature verifier has no algorithms for the Holder's
signatures, a KB-JWT or a delegation link gives `KeyNotFound`.

The messages do not repeat claim values, Disclosures or JWTs, so that these do
not end up in logs. They may repeat claim names, digests, `alg`, `typ` and
`kid`, which the sender chooses: they are escaped, but can be of any length.

### Claims that are always disclosed

RFC 9901 §9.7 requires that content critical to an SD-JWT's validity is not
selectively disclosable. The root claims `iss`, `aud`, `exp`, `nbf` and `cnf`
stay in plaintext: `TopLevel` and `AllLevels` leave them out, and a `Custom`
path into one of them (such as `$.exp`, `$.aud[0]` or `$.cnf.jwk`) is an
`Error::InvalidInput`. `iat` is treated the same way by default; call
`SDJWTIssuer::with_selectively_disclosable_iat` to let the strategy make it
selectively disclosable.

`aud` is kept whole: making individual entries of an `aud` array selectively
disclosable, which §9.7 permits, is not supported. If the claims carry a `cnf`
with a `jwk` and `holder_key` is passed too, the two must be the same key;
only the key parameters are compared, not members such as `kid` or `alg`.

An SD-JWT is signed, not encrypted, so the key in `cnf.jwk` must be public. The
Issuer does not sign or co-sign a private or symmetric one, nor a `cnf` that is
empty. The same goes for `cnf.jwk` in a Delegate Payload and in extra claims of a
Key Binding JWT, and for the `jwk` in the header of any signer. As `holder_key`,
pass the public key as well: `Jwk` drops the private members of the key types it
knows, and the Issuer refuses the others.

`exp`, `nbf` and `iat` must be numbers (RFC 7519 §4.1). The Issuer does not sign
anything else, nor does the Holder in extra claims of a Key Binding JWT or in a
Delegate Payload.

### Choosing the claims to disclose

`SDJWTHolder::create_presentation` takes the claims to disclose by name:

```rust
let claims_to_disclose = json!({
    "given_name": true,
    "nickname": "optional",
    "address": {"country": true},
    "nationalities": [false, true]
});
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

### Holding what is already verified

`SDJWTHolder::from_verified` takes the result of an `SDJWTVerifier` instead of
verifying the Issuer signature again, as often as needed:

```rust
let verified = SDJWTVerifier::new(signature_verifier, sd_jwt, None, None, SDJWTSerializationFormat::Compact).await?;
let mut holder = SDJWTHolder::from_verified(&verified, Some(holder_signer))?;
```

### Extra claims in the Key Binding JWT

`SDJWTHolder::create_presentation_with_kb_claims` adds claims to the Key
Binding JWT, for example the hashes of OpenID4VP `transaction_data`:

```rust
let kb_claims = json!({"transaction_data_hashes": [hash], "transaction_data_hashes_alg": "sha-256"});
let presentation = holder.create_presentation_with_kb_claims(
    claims_to_disclose, nonce, aud, kb_claims.as_object().unwrap().clone(),
).await?;
```

The library sets `iat`, `aud`, `nonce` and `sd_hash` itself, so an extra claim
with one of these names is an `Error::InvalidInput`. RFC 9901 §4.3 advises
against extra claims without a compelling reason, as they may harm
interoperability.

After verifying a Key Binding JWT, the Verifier has all its claims in
`key_binding_claims`, which is `None` if none was verified. The library does not
interpret the extra ones: compare their values, such as
`transaction_data_hashes`, with your own request.

### Synchronous API

With the `sync` feature, `sd_jwt_rs::sync` has non-async versions of
`SDJWTIssuer`, `SDJWTHolder` and `SDJWTVerifier`, and of the `SDJWTSigner` and
`SDJWTSignatureVerifier` traits, for signers and signature verifiers that
never wait, such as a platform keystore called over FFI:

```rust
use sd_jwt_rs::sync::{SDJWTIssuer, SDJWTSigner};

struct KeystoreSigner { /* handle to one keystore key */ }

impl SDJWTSigner for KeystoreSigner {
    fn header(&self) -> Result<SDJWTSignerHeader> { /* ... */ }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> { /* ... */ }
}

let sd_jwt = SDJWTIssuer::new(Box::new(KeystoreSigner { /* ... */ }))
    .issue_sd_jwt(claims, strategy, holder_jwk, false, SDJWTSerializationFormat::Compact)?;
```

It shares all its code with the asynchronous API and needs no runtime: a
provider that never waits lets every call finish at once.
`SDJWTSignerBuiltin` and `SDJWTSignatureVerifierBuiltin` work with both APIs,
and `sync::AsAsync(provider)` lets a synchronous signer or signature verifier
be used with the asynchronous one. The traits have the same names in both
APIs, so import only the family you use; with both in scope, call a builtin's
method as `sync::SDJWTSigner::sign(&signer, message)`.

### WebAssembly

The crate builds for `wasm32-unknown-unknown` with no extra features or
`RUSTFLAGS`, for use in a JavaScript host through
[wasm-bindgen](https://rustwasm.github.io/wasm-bindgen/). It is tested under
Node.js. Hosts without JavaScript (for example a standalone WebAssembly
runtime) are not supported on that target. On `wasm32-unknown-unknown`:

- Randomness for salts and the current time come from the JavaScript host.
- Only the default `rust_crypto` backend is supported; `aws_lc_rs` is not.
- `SDJWTSigner` and `SDJWTSignatureVerifier` do not require `Send + Sync`, and
  their futures need not be `Send`, so an implementation may hold handles to
  JavaScript objects and await promises. Implement them with
  `#[async_trait(?Send)]` there. As a result `SDJWTIssuer`, `SDJWTHolder` and
  `SDJWTVerifier` are not `Send` or `Sync` on that target. On every other
  target all of them are, and so are the futures their methods return.

The wasm tests run under Node.js with
[wasm-pack](https://rustwasm.github.io/wasm-pack/):

```shell
wasm-pack test --node -- --test wasm
```

### Delegate SD-JWT

A Holder can delegate an SD-JWT to a Delegate Holder by appending a link,
a JWT signed with the Holder's key that carries one or more Delegate
Payloads. A Delegate Holder whose payload binds a key (`cnf`) can delegate
again, so a chain can have several links; the last Delegate Holder presents
the chain to a Verifier. This is behind the `delegate` feature and follows
[draft-ietf-oauth-delegate-sd-jwt-00](https://datatracker.ietf.org/doc/draft-ietf-oauth-delegate-sd-jwt/);
it will change with the draft.

```rust
async fn delegate_present_verify() -> Result<()> {
    // `signature_verifier()` returns a signature verifier that trusts the Issuer's key.

    // Holder: delegate to the key in `cnf`, and forward the Issuer Disclosure of `given_name`.
    let mut holder = SDJWTHolder::new(signature_verifier(), Some(holder_signer), sd_jwt, SDJWTSerializationFormat::Compact).await?;
    let payload = json!({"scope": "read", "cnf": {"jwk": delegate_jwk}});
    let claims = ClaimsToForward::Selected(json!({"given_name": true}).as_object().unwrap().clone());
    let chain = holder.delegate(vec![payload], link_aud.clone(), link_nonce.clone(), claims, None, ChainBindingMode::SdHash).await?;

    // Delegate Holder: verify the received chain and that it binds its own key.
    let received = SDJWTVerifier::verify_delegation(signature_verifier(), chain, Some(link_aud), Some(link_nonce), SDJWTSerializationFormat::Compact, SDJWTVerifierOptions::default()).await?;
    assert_eq!(received.delegation.as_ref().unwrap().cnfs.last(), Some(&vec![delegate_jwk]));

    // Delegate Holder: present the verified chain, signing with that key.
    let mut delegate_holder = SDJWTHolder::from_verified(&received, Some(delegate_signer))?;
    let presentation = delegate_holder.create_presentation(Map::new(), Some(nonce.clone()), Some(aud.clone())).await?;

    // Verifier: opt in to delegation, then verify.
    let options = SDJWTVerifierOptions::default().with_delegation(true);
    let verifier = SDJWTVerifier::new_with_options(signature_verifier(), presentation, Some(aud), Some(nonce), SDJWTSerializationFormat::Compact, options).await?;
    let issuer_claims = verifier.verified_claims;
    // One entry per link, each with its disclosed alternatives.
    let delegate_payloads = verifier.delegation.unwrap().delegate_payloads;
    assert_eq!(delegate_payloads[0][0]["scope"], "read");
    Ok(())
}
```

A link may offer several Delegate Payloads as alternatives; the Delegate
Holder picks one with `select_delegate_alternative(index)` before presenting
or delegating again. The index counts the alternatives the link discloses, in
order, and is the same index as in a Verifier's `delegation.delegate_payloads`.
`SDJWTVerifier::verify_delegation` lets a Delegate Holder validate a chain it
received while the last link's alternatives are still open. When presenting a
chain, `create_presentation` takes an empty `claims_to_disclose` and discloses
everything the chosen alternative refers to. To leave Disclosures out, pass
their encoded form to `withhold_disclosures(set)` first. The last link's can
always be left out, an earlier component's only if the link after it binds
with `ChainBindingMode::IssuerJwtHash`.

**What a Verifier gets.** `SDJWTVerifier::new` and `new_with_options` reject
a chain unless the options say `with_delegation(true)`. `verified_claims` always
holds the Issuer's claims.
What each Delegate Holder was delegated is in `delegation.delegate_payloads`,
one entry per link, and is never merged into `verified_claims`, because a
Delegate Payload is written by a Holder, not by the Issuer.
`delegation.cnfs` has one entry per link, aligned with `delegate_payloads`:
the key(s) that link binds, empty for a last link of type `kb+sd-jwt`.
`delegation.link_claims`, aligned in the same way, has the link's own claims,
such as `aud`, `nonce` and `iat`. The `delegate_payload` in it holds digests, not
payloads, unless the link carries its single payload inline.
The library compares only the last link's `aud` and `nonce`, and only in
`verify_delegation`, when the expected values are given, and in
`verify_delegation_from_transaction_data`. `new` and `new_with_options` compare
no link's; do that yourself.
The final KB-JWT is verified only when `expected_aud` and `expected_nonce` are
given; without them it must only be well-formed. Its claims are in
`key_binding_claims`, not in `link_claims`.

**Security notes.**

- A Delegate Holder that receives a chain must call
  `SDJWTVerifier::verify_delegation` with its expected `aud` and `nonce`, and
  compare the last entry of `delegation.cnfs` with its own key, before using
  the chain. Pass the result to `SDJWTHolder::from_verified`:
  `SDJWTHolder::new` verifies only the Issuer signature.
- `verified_claims["cnf"]` is the original Holder's key, bound by the Issuer,
  not the key of whoever presents the chain.
- A Verifier accepts chains only with `with_delegation(true)`, and should
  then apply the restrictions it finds in `delegation.delegate_payloads`.
- A link carries every claim a Key Binding JWT verifier checks, so a verifier
  must tell the two apart by `typ`. This library does.
- By default a first delegation forwards no Issuer Disclosure. Pass
  `ClaimsToForward::Selected(claims)` to choose claims as in
  `create_presentation`, or `ClaimsToForward::All` for every Disclosure the
  Holder has. A later delegation forwards all that is in the chain, except
  `drop_disclosures`.

### Prepared Delegate Disclosures

Use `DelegateDisclosure::from_encoded(outer, nested)` for an existing encoded
Array Disclosure and its nested Disclosures. Pass one entry per alternative
to `holder.delegate_with_disclosures(entries, aud, nonce, options)`. The
Holder preserves the original encodings and checks each alternative's
references before signing. To withhold an optional nested Disclosure, leave it
out of the entry. No object in them may repeat a member (RFC 7519 §4), as it
would be ambiguous what is signed. Top-level `iss`, `aud`, `exp`, `nbf` and `cnf`
must be in plaintext in the payload: the Holder refuses to sign an alternative
that makes one of them selectively disclosable (RFC 9901 §9.7). Other
implementations may not, so Verifiers should require every claim their policy depends on.
`SDJWTVerifierOptions::with_required_claims` covers only the Issuer's claims; check
`delegation.delegate_payloads` for the others.

By default a new link uses the digest algorithm of the component before it.
Set `digest_algorithm` in `DelegationOptions` to choose another. The binding
hash still uses the preceding component's algorithm.

Choices where the draft is unclear, and limits:

| Topic | Behaviour |
|---|---|
| Delegate Payload alternatives | Every alternative is a Disclosure, including a single one; a single inline element is still accepted |
| Claims on a link | `iat`, `aud` and `nonce`; `iat` must not be in the future, with no maximum age |
| Binding hashes | Computed with the preceding component's `_sd_alg` |
| Disclosures | Each component's digests and Disclosures are checked on their own, so two links may carry the same Disclosure |
| Size | At most 32 links, and 32 alternatives per link |
| `cnf` | The Holder signs a link only if all its alternatives have `cnf` or none has. In a received link of type `kb+sd-jwt`, `cnf` is reported in the payload but binds no key |

Not implemented yet:

- Chains in the JSON serialization (they are rejected).
- Delegation-policy claims.

### OpenID4VP delegation transactions

The `delegate-transaction-data` feature, which also enables `delegate`, creates
a delegation from OpenID4VP `transaction_data`, as described in
[Delegate SD-JWT §7.1](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-delegate-sd-jwt-00#section-7.1).
The library signs and checks the delegation; exchanging the OpenID4VP request
and response is up to the application.

The Delegate Holder asks for the delegation. It builds a
`DelegateTransactionData` from the credential query IDs, the format and a
`DelegateDisclosure`, sends `encode()?.as_str()` in `transaction_data`, and
keeps the encoded transaction to check the response:

```rust
// Both sides: the transactions for one credential query.
let request = DelegateTransactionRequest {
    credential_id: "vehicle_registration".into(),
    transactions: vec![EncodedDelegateTransaction::parse(encoded)?],
    transaction_hashing: TransactionHashing::OpenId4Vp,
};
// The Holder shows the user what it is asked to sign, with nested Disclosures resolved.
let payloads = request.delegate_payloads()?;
// The Holder signs the delegation.
let chain = holder.delegate_from_transaction_data(
    &request, client_id.clone(), nonce.clone(), options,
).await?;
// The Delegate Holder checks it against the request it sent.
let verified = SDJWTVerifier::verify_delegation_from_transaction_data(
    verifier, chain, client_id, nonce, &request, Default::default(),
).await?;
```

The Holder chooses which Issuer Disclosures to forward in `options`; by default
none are. The Delegate Holder must also check that the last entry of
`delegation.cnfs` is its own key.

- `encode` and `EncodedDelegateTransaction::parse` refuse a transaction that
  this library's Holder would not sign, so that a user is not asked about it.
  Every nested digest in the payload must have its Disclosure in the
  transaction, so decoy digests are refused there. The response may contain
  extra decoy digests in `delegate_payload`.
- `DsdJwtKb` requires a `cnf` with a public JWK; `DsdJwt` allows a link with or
  without one. All alternatives of a link use the same digest algorithm, and
  either all have `cnf` or none has.
- The Holder uses a digest algorithm that every transaction allows. A
  transaction that lists none allows only SHA-256.
- With `TransactionHashing::OpenId4Vp`, the Holder also hashes the encoded
  transactions as in
  [OpenID4VP B.3.3.1](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-b.3.3.1),
  and the Delegate Holder checks the hashes in any order. With `Disabled`, only
  the requested Disclosures are compared with the signed link.

## Repository structure

### SD-JWT Rust crate
SD-JWT crate is the root of the repository.

To build the project simply perform:
```shell
cargo build
```

To run tests:
```shell
cargo test
```

### Interoperability testing tool
See [Generate tool README](./generate/README.md) document.

## External Dependencies

Dual license (MIT/Apache 2.0) dependencies: [async-trait](https://crates.io/crates/async-trait), [base64](https://crates.io/crates/base64), [lazy_static](https://crates.io/crates/lazy_static), [log](https://crates.io/crates/log), [serde](https://crates.io/crates/serde), [serde_json](https://crates.io/crates/serde_json), [sha2](https://crates.io/crates/sha2), [rand](https://crates.io/crates/rand), [hmac](https://crates.io/crates/hmac), [thiserror](https://crates.io/crates/thiserror).
MIT license dependencies: [jsonwebtoken](https://crates.io/crates/jsonwebtoken), [strum](https://crates.io/crates/strum)

Note: the list of dependencies may be changed in the future.

## Initial Maintainers

- Sergey Minaev ([Github](https://github.com/jovfer))
- DSR Corporation Decentralized Systems Team ([Github](https://github.com/orgs/DSRCorporation/teams/decentralized-systems))
