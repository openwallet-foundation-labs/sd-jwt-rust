# Changelog

All notable changes to this project are documented in this file.

## [0.8.0] - 2026-12-28

This release implements RFC 9901 for the Issuer, Holder and Verifier, and makes the API async-first, with signing and verification done by injectable signers and signature verifiers. It adds the General JSON Serialization with several Issuer signatures, more digest algorithms, wasm32 support, and Delegate SD-JWT behind a feature flag.

### Breaking changes

- The API is async. `SDJWTSigner::sign`, `SDJWTSignatureVerifier::verify`, `SDJWTIssuer::{issue_sd_jwt, add_signature}`, `SDJWTHolder::{new, create_presentation}` and `SDJWTVerifier::{new, new_with_options}` are `async fn`. The blocking API is behind the `sync` feature, in `sd_jwt_rs::sync` (#81)
- Signing and verification go through the `SDJWTSigner` and `SDJWTSignatureVerifier` traits. Raw keys no longer go into the constructors (#63, #72):
  - `SDJWTIssuer::new(issuer_key, sign_alg)` is now `SDJWTIssuer::new(signer)`
  - `SDJWTVerifier::new(presentation, cb_get_issuer_key, aud, nonce, format)` is now `SDJWTVerifier::new(signature_verifier, presentation, aud, nonce, format)`
  - `SDJWTHolder::create_presentation(claims, nonce, aud, holder_key, sign_alg)` is now `create_presentation(claims, nonce, aud)`. The KB-JWT is signed by the Holder's signer
  - The Verifier checks the `alg` of the Issuer-signed JWT and of the KB-JWT against `SDJWTSignatureVerifier::allowed_algs` before it verifies them. `alg` `none` and symmetric `HS*` are always refused, also by `SDJWTSignerBuiltin::new`
  - There is no default algorithm. `sign_alg: None` used to mean ES256; now `SDJWTKeyWithAlg` names the algorithm of each key
- The Holder verifies the Issuer's signature. The constructor is `SDJWTHolder::new(signature_verifier, key_binding_signer, sd_jwt, format)`, and `SDJWTHolder::new_unverified(sd_jwt, format)` skips only the signature check. Both reject an SD-JWT+KB and process the SD-JWT as a Verifier does, `exp` and `nbf` included (#60, #62, #63, #85)
- JWS JSON Serialization follows RFC 9901 §8. `SDJWTSerializationFormat::JSON` is now `FlattenedJson`, and `SDJWTJson` is now `SDJWTFlattenedJson`. `disclosures` and `kb_jwt` move from top-level members into the unprotected `header` (`SDJWTUnprotectedHeader`), so 0.7.1 cannot parse JSON from this release. JSON from 0.7.1 still parses, but its Disclosures and KB-JWT are ignored: without Key Binding it verifies, with every selectively disclosable claim missing. Move both members into `header` first. The Compact Serialization is unchanged (#56, #57)
- The Verifier checks the KB-JWT `iat` against `KbJwtIatWindow`. By default `iat` may be at most 5 minutes old and at most 60 seconds in the future, and `iat` is required. Older presentations fail with `Error::KeyBindingNotFresh` (#49, #63, #76)
- The root claims `iss`, `aud`, `exp`, `nbf` and `cnf` always stay in plaintext, and so does `iat` unless `SDJWTIssuer::with_selectively_disclosable_iat` is set. `TopLevel` and `AllLevels` skip them. A `Custom` path into one of them (`$.exp`, `$.cnf.jwk`) and a `cnf` in the claims whose `jwk` differs from `holder_key` return `Error::InvalidInput`. A `cnf` without a `jwk` is kept as it is, and `holder_key` is then ignored (#77)
- `claims_to_disclose` in `create_presentation` is strict. The accepted values are `true`, `"optional"`, an object or array, `false` and `null`. Any other number or string is an `Error::InvalidInput`; in 0.7.1 such a value disclosed a member of an object and was ignored in an array. An array entry counts the element at that position as a Verifier sees it, with decoys not counted. `false` on a claim that is always disclosed is an error (#78, #89)
- `exp` is no longer required in the Issuer-signed JWT. If `exp` is present it is still checked. `nbf`, which 0.7.1 ignored, is now checked too, and one in the future gives `Error::NotYetValid`. A present `exp` or `nbf` that is not a number is rejected (#53, #61, #63)
- Many failures that used to be `InvalidInput` or `DeserializationError` now have their own variants: `Expired`, `InvalidAudience`, `InvalidNonce`, `MissingKeyBinding`, `InvalidSdHash`, `AlgorithmNotAllowed` and `SignatureVerificationFailed`, with an `SDJWTComponent` where it applies. Checks that are new have `NotYetValid`, `KeyBindingNotFresh`, `MissingRequiredClaim` and `IssuerTypMismatch`. Error messages no longer contain SD-JWTs, payloads or Disclosures (#86, #88, #91)
- More input is refused before signing (#85, #89, #90):
  - `exp`, `nbf` or `iat` values that are not numbers
  - a claim named `_sd_alg`
  - a private or symmetric key in `cnf.jwk`, a symmetric key in `holder_key` or in a signer's `jwk` header, and a `cnf` that is empty or holds a key outside `jwk`. Of a private EC, RSA or OKP key passed as `holder_key` or with `with_jwk`, only the public part is used, because `Jwk` drops the rest
  - an `x5t` or `x5t#S256` that is not a base64url digest of the right length
  - a KB-JWT whose presentation does not include the Holder's whole `cnf`
- A JWT with a `crit` header parameter is rejected, and so is a JWS JSON SD-JWT that has a header parameter in both the protected and unprotected header (#72)
- The minimum supported Rust version is 1.88 (#67), and `jsonwebtoken` is 12 (#92). Its `EncodingKey`, `DecodingKey` and `Jwk` are part of this API, so depend on the same major version
- The default crypto backend is RustCrypto; 0.7.1 used `ring`. Without default features, enable either `rust_crypto` or `aws_lc_rs` (#67)
- The Verifier and the Holder reject more malformed input, as RFC 9901 requires; see [Changed](#changed) and [Fixed](#fixed)

### Migrating from 0.7

- Issuer: wrap the private key in `SDJWTSignerBuiltin` and add `.await`:
  ```rust
  let signer = SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(issuer_private_key, "ES256"))?;
  let mut issuer = SDJWTIssuer::new(Box::new(signer));
  let sd_jwt = issuer.issue_sd_jwt(claims, strategy, Some(holder_jwk), false, SDJWTSerializationFormat::Compact).await?;
  ```
- Verifier and Holder: replace the key callback with `SDJWTSignatureVerifierBuiltin`. To verify KB-JWTs, pass the Holder's algorithms as the second argument; with `None`, KB-JWT verification fails. An `Arc` lets the Holder and the Verifier share one verifier:
  ```rust
  let verifier = Arc::new(SDJWTSignatureVerifierBuiltin::new(&["ES256"], Some(&["ES256"]))
      .with_issuer_verifying_key(SDJWTKeyWithAlg::new(issuer_public_key, "ES256"))?);
  let holder_signer = SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(holder_private_key, "ES256"))?;
  let mut holder = SDJWTHolder::new(Box::new(verifier.clone()), Some(Box::new(holder_signer)), sd_jwt, SDJWTSerializationFormat::Compact).await?;
  let presentation = holder.create_presentation(claims_to_disclose, Some(nonce.clone()), Some(aud.clone())).await?;
  let claims = SDJWTVerifier::new(Box::new(verifier), presentation, Some(aud), Some(nonce), SDJWTSerializationFormat::Compact).await?.verified_claims;
  ```
- If your key callback chose the key by `iss`, implement `SDJWTSignatureVerifier` and compare `request.iss` yourself. The builtin selects a key by `kid` only, so with the keys of several Issuers in one builtin, each of them can sign for any `iss`
- For a Holder that does not verify the Issuer's signature and does not create KB-JWTs, use `SDJWTHolder::new_unverified(sd_jwt, format)`, which is not async
- For code without async: enable `features = ["sync"]` and import `SDJWTIssuer`, `SDJWTHolder` and `SDJWTVerifier` from `sd_jwt_rs::sync`. These take the same arguments without `.await`, and the builtins work with them. To implement a blocking signer, implement `sd_jwt_rs::sync::SDJWTSigner`, and wrap it in `sync::AsAsync` to use it with the async API
- Custom signers and signature verifiers: implement `header` and `sign`, or `allowed_algs` and `verify`, with `#[sd_jwt_rs::async_trait]`. Return `Error::SignatureVerificationFailed(request.role.into())` when a signature does not verify
- Replace `SDJWTSerializationFormat::JSON` with `FlattenedJson`, and `SDJWTJson` with `SDJWTFlattenedJson`. Its Disclosures are in `header.disclosures`
- In `claims_to_disclose`, use `true` instead of a number or a string that meant "disclose", and `"optional"` for claims that may be missing
- Pass verifier settings through `SDJWTVerifier::new_with_options`:
  ```rust
  let options = SDJWTVerifierOptions::default()
      .with_kb_iat_window(KbJwtIatWindow::new(Duration::from_secs(600), Duration::from_secs(60)))
      .with_required_claims(&["exp"]);
  let v = SDJWTVerifier::new_with_options(Box::new(verifier), presentation, Some(aud), Some(nonce), SDJWTSerializationFormat::Compact, options).await?;
  ```
- Use `SDJWTVerifierOptions::with_expected_typ` only once your Issuers set `typ` with `SDJWTIssuer::with_typ`. 0.7.1 never set it, so the option rejects every SD-JWT from 0.7.1
- Match on the new `Error` variants in place of `InvalidInput` message text

### Added

- General JWS JSON Serialization (RFC 9901 §8.3) as `SDJWTSerializationFormat::GeneralJson`, with the types `SDJWTGeneralJson` and `SDJWTGeneralJsonSignature` (#57, #72):
  - `SDJWTIssuer::add_signature` adds a co-signature from another Issuer
  - `SDJWTSignaturePolicy::{All, Any}` controls which Issuer signatures must verify. Set it with `SDJWTHolder::new_with_policy` or `SDJWTVerifierOptions::with_signature_policy`. The default is `All`
  - `SDJWTSignatureVerifierBuiltin::with_issuer_verifying_key_for_kid` picks the Issuer key by `kid`, for key rotation or co-signers, and `SDJWTUnprotectedHeader::kid` is read when a peer puts `kid` in the unprotected header
- Signers and signature verifiers (#63, #72, #79, #80, #81):
  - the traits `SDJWTSigner` and `SDJWTSignatureVerifier`, implemented for `Box<T>` and `Arc<T>`
  - the builtins `SDJWTSignerBuiltin` and `SDJWTSignatureVerifierBuiltin`, and `SDJWTKeyWithAlg`, which binds a key to a single algorithm
  - `SDJWTKeyRequest` carries the role, `iss`, `kid`, `alg`, `x5c`, `jwk`, `jku`, `x5u`, `x5t` and `x5t_s256` to the verifier, and `SDJWTSignatureRole` names which signature is being verified
  - `SDJWTSignerHeader` and `SDJWTSignerBuiltin` have `with_kid`, `with_x5c`, `with_jwk`, `with_jku`, `with_x5u`, `with_x5t` and `with_x5t_s256`
  - `async_trait` is re-exported as `sd_jwt_rs::async_trait`
- Synchronous API in `sd_jwt_rs::sync`, behind the `sync` feature: `SDJWTIssuer`, `SDJWTHolder`, `SDJWTVerifier`, the traits `SDJWTSigner` and `SDJWTSignatureVerifier`, and `AsAsync` (#81)
- Verifier options in `SDJWTVerifierOptions`, used with `SDJWTVerifier::new_with_options` (#76, #85, #91):
  - `with_kb_iat_window` sets the accepted KB-JWT age (`KbJwtIatWindow`)
  - `with_required_claims` rejects a presentation that lacks a named root claim or withholds its Disclosure
  - `with_expected_typ` checks the `typ` of the Issuer-signed JWT. Case and a leading `application/` are ignored (RFC 9901 §9.11, RFC 7515 §4.1.9)
- `SDJWTIssuer::with_typ` sets the `typ` header, for example `dc+sd-jwt` (#72)
- `SDJWTIssuer::with_digest_algorithm` with `SDJWTDigestAlgorithm::{Sha256, Sha384, Sha512}`. The Holder and Verifier read `_sd_alg` and use it for `sd_hash` too (#73)
- Holder (#86, #90):
  - `SDJWTHolder::create_presentation_with_kb_claims` adds claims to the KB-JWT, such as OpenID4VP `transaction_data_hashes`
  - `SDJWTHolder::from_verified` builds a Holder from an `SDJWTVerifier` result without verifying again
- Verifier: `SDJWTVerifier::key_binding_claims` holds the claims of the verified KB-JWT (#86)
- Building for `wasm32-unknown-unknown` with a JavaScript host. Randomness and the clock come from the host, and the traits there are `?Send` and bound by `MaybeSend` and `MaybeSync`. Only `rust_crypto` is supported on this target (#80)
- The crypto backend is chosen by feature: `rust_crypto` (the default) or `aws_lc_rs` (#67)
- Delegate SD-JWT behind the `delegate` feature, following draft-ietf-oauth-delegate-sd-jwt-00. It will change as the draft changes (#82, #83, #85, #86, #89, #90):
  - Holder: `delegate`, `delegate_with_disclosures`, `select_delegate_alternative`, `withhold_disclosures`, `is_delegated` and `delegation_depth`, with the types `ChainBindingMode`, `ClaimsToForward` (`None` by default), `DelegateDisclosure` and `DelegationOptions`
  - Verifier: a chain is accepted only with `SDJWTVerifierOptions::with_delegation(true)`. `SDJWTVerifier::verify_delegation` lets a Delegate Holder check a chain it received, and `SDJWTVerifier::delegation` reports `SDJWTVerifiedDelegation { delegate_payloads, cnfs, link_claims }`. Delegate Payloads are never merged into `verified_claims`
  - Error variants for chains (`Chain*`, `MissingChainBinding`, `InvalidChainBinding`, `InvalidDelegatePayload`) and `SDJWTComponent::ChainLink`. A chain is limited by `MAX_DELEGATION_DEPTH` and `MAX_DELEGATE_ALTERNATIVES` (32 each). Chains in the JSON serializations and delegation-policy claims are not supported
- OpenID4VP `transaction_data` for delegation (draft §7.1) behind the `delegate-transaction-data` feature, which enables `delegate`. It adds `DelegateTransactionData`, `EncodedDelegateTransaction`, `DelegateTransactionRequest`, `DelegateFormat`, `TransactionHashing`, `SDJWTHolder::delegate_from_transaction_data`, `SDJWTVerifier::verify_delegation_from_transaction_data` and `Error::TransactionMismatch` (#84, #88, #89)
- Guides in the API documentation, as `sd_jwt_rs::guide`, and a runnable example in `examples/`. They replace the detailed sections of the README (#92)
- The interop tool in `generate/` tests against sd-jwt-python and sd-jwt-js, and its build is checked in CI (#64, #66, #68)

### Changed

- The crate is licensed under Apache-2.0 only; 0.7.1 declared "Apache-2.0 OR MIT"
- An `aud` claim in the Issuer-signed JWT is accepted and not checked; compare `verified_claims["aud"]` yourself. `iss` is no longer required (#63, #85)
- The KB-JWT `aud` must be a single string (#85)
- The Verifier checks `exp` and `nbf` after the Disclosures are applied, so selectively disclosed values are checked too. It also reads the Holder's key from the processed payload, so a selectively disclosed `cnf` works (#85)
- Compact parsing follows RFC 9901 §4. A trailing `~` means there is no KB-JWT, and a non-empty last component must be a well-formed KB-JWT even when Key Binding is not checked (#55, #85)
- The payload and its Disclosures together may nest at most 128 levels deep (#85)
- `mock_salts` adds `utils::set_mock_disclosure_python_spacing`, for test vectors made by sd-jwt-js (#68)
- The README and code comments now cite RFC 9901 and use its terms (#71, #74, #85)

### Fixed

- The KB-JWT `sd_hash` is checked for the JSON serializations too, not only Compact (#47)
- Presentations with Disclosures that no digest references are rejected (#51)
- Nested `_sd_alg`, an `_sd` that is not an array, and a salt that is not a string are rejected (#52, #85)
- The Issuer refuses `...` as a claim name, and the Verifier refuses a Disclosure that names `_sd` or `...` (#54, #59)
- A Disclosure with the wrong number of elements is rejected. It used to cause a panic or be unpacked as the wrong kind (#58)
- Empty arrays in the payload are accepted (#75)
- `create_presentation` no longer panics on a decoy digest in an array or on a request for children of a missing claim (#78)
- Characters above U+FFFF in claims no longer cause a panic (#85)
- Processing time grows linearly with the number of digests; it used to grow with their square (#87)

### Removed

- `SDJWTSerializationFormat::JSON` and `SDJWTJson`, renamed to `FlattenedJson` and `SDJWTFlattenedJson` (#57)
- The key-callback argument of `SDJWTVerifier::new`, the `issuer_key`/`sign_alg` arguments of `SDJWTIssuer::new`, and the `holder_key`/`sign_alg` arguments of `SDJWTHolder::create_presentation`. Keys now reach the library through signers and signature verifiers (#63)

## [0.7.1] - 2024-10-10

Earlier releases are listed on [GitHub Releases](https://github.com/openwallet-foundation-labs/sd-jwt-rust/releases).
