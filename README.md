# SD-JWT for Rust

[![crates.io](https://img.shields.io/crates/v/sd-jwt-rs)](https://crates.io/crates/sd-jwt-rs)
[![docs.rs](https://img.shields.io/docsrs/sd-jwt-rs)](https://docs.rs/sd-jwt-rs)
[![CI](https://github.com/openwallet-foundation-labs/sd-jwt-rust/actions/workflows/rust.yml/badge.svg?branch=main)](https://github.com/openwallet-foundation-labs/sd-jwt-rust/actions/workflows/rust.yml)
[![MSRV](https://img.shields.io/crates/msrv/sd-jwt-rs)](Cargo.toml)

The Rust reference implementation of Selective Disclosure for JSON Web Tokens
(SD-JWT, [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901.html)), for Issuers, Holders and Verifiers.

An Issuer signs all claims once. The Holder then decides, for each Verifier, which of
them to disclose, and the Verifier can still check that the Issuer signed them.

![The Issuer signs three claims, the Holder discloses one of them, and the Verifier sees only that one](assets/sd-jwt-flow.svg)

## Quick start

```shell
cargo add sd-jwt-rs@0.8 jsonwebtoken@11 serde_json
```

```rust
use jsonwebtoken::{jwk::Jwk, DecodingKey, EncodingKey};
use sd_jwt_rs::{error::Result, SDJWTSerializationFormat::Compact, *};
use serde_json::{json, Value};
use std::sync::Arc;

async fn issue_present_verify(
    issuer_key: EncodingKey,
    issuer_public_key: DecodingKey,
    holder_key: EncodingKey,
    holder_public_key: Jwk,
) -> Result<Value> {
    // Issuer: sign the claims, each of them selectively disclosable.
    let issuer_signer = SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(issuer_key, "ES256"))?;
    let claims = json!({
        "iss": "https://issuer.example.com",
        "given_name": "John",
        "birthdate": "1940-01-01",
        "address": {"country": "DE", "locality": "Berlin"}
    });
    let strategy = ClaimsForSelectiveDisclosureStrategy::TopLevel;
    let sd_jwt = SDJWTIssuer::new(Box::new(issuer_signer))
        .issue_sd_jwt(claims, strategy, Some(holder_public_key), false, Compact)
        .await?;

    // The Holder and the Verifier trust the Issuer's key.
    let trusted = Arc::new(
        SDJWTSignatureVerifierBuiltin::new(&["ES256"], Some(&["ES256"]))
            .with_issuer_verifying_key(SDJWTKeyWithAlg::new(issuer_public_key, "ES256"))?,
    );
    // The Verifier's identifier, and a value it chose for this request.
    let aud = Some("https://verifier.example.org".to_string());
    let nonce = Some("1234567890".to_string());

    // Holder: disclose only `given_name`, and sign a Key Binding JWT.
    let holder_signer = SDJWTSignerBuiltin::new(SDJWTKeyWithAlg::new(holder_key, "ES256"))?;
    let mut holder = SDJWTHolder::new(
        Box::new(trusted.clone()),
        Some(Box::new(holder_signer)),
        sd_jwt,
        Compact,
    )
    .await?;
    let disclose = json!({"given_name": true}).as_object().unwrap().clone();
    let presentation = holder
        .create_presentation(disclose, nonce.clone(), aud.clone())
        .await?;

    // Verifier: check the signatures, the Disclosures and the Key Binding.
    let verifier = SDJWTVerifier::new(Box::new(trusted), presentation, aud, nonce, Compact).await?;
    Ok(verifier.verified_claims) // `iss`, `cnf` and `given_name`
}
```

`cargo run --example issue_present_verify` runs this with demo keys. The API is
asynchronous but needs no particular runtime, and there is a
[synchronous one](https://docs.rs/sd-jwt-rs/latest/sd_jwt_rs/guide/synchronous/index.html) too.

## What is supported

- Issuing, holding, presenting and verifying, with checks as in RFC 9901 §7
- Key Binding, with a configurable freshness window
- Compact, Flattened JSON and General JSON Serialization, with several Issuer signatures
- SHA-256, SHA-384 and SHA-512 digests, and decoy digests
- Keys in memory, or your own keystore, HSM or KMS through a trait
- `wasm32-unknown-unknown` in a JavaScript host
- Delegate SD-JWT chains, following
  [draft-ietf-oauth-delegate-sd-jwt-00](https://datatracker.ietf.org/doc/draft-ietf-oauth-delegate-sd-jwt/)

The crate is still at version 0.x, so the API may change; delegation will change with
its draft. The [changelog](CHANGELOG.md) says how to migrate from 0.7.

## Cargo features

| Feature | Default | What it enables |
|---|---|---|
| `rust_crypto` | yes | The builtin signer and signature verifier on RustCrypto |
| `aws_lc_rs` | no | The same on AWS-LC; use with `default-features = false` |
| `sync` | no | The non-async API in `sd_jwt_rs::sync` |
| `delegate` | no | Delegate SD-JWT chains |
| `delegate-transaction-data` | no | Delegation from OpenID4VP `transaction_data`; includes `delegate` |

- Enable exactly one of `rust_crypto` and `aws_lc_rs`. With both, or neither, the
  builtins panic unless the application installs a `jsonwebtoken` `CryptoProvider` itself.
- Use `jsonwebtoken` 11, whose key types are part of this API.

## Before you use it in production

- **Key Binding is checked only if you ask for it.** Pass both `aud` and `nonce` to the
  Verifier; without them a Key Binding JWT is not verified.
- **Say what you require.** Withheld claims are simply absent. Name those you need, such
  as `exp`, with `SDJWTVerifierOptions::with_required_claims`.
- **Tie keys to Issuers.** The builtin signature verifier does not look at `iss`. If you
  trust several Issuers, [check it yourself](https://docs.rs/sd-jwt-rs/latest/sd_jwt_rs/guide/verifying/index.html#the-issuer).
- **For RSA signatures, sign with `aws_lc_rs`.** The `rsa` crate behind `rust_crypto` has a
  timing side channel, [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071).

## Documentation

| Guide | What it covers |
|---|---|
| [Issuing](https://docs.rs/sd-jwt-rs/latest/sd_jwt_rs/guide/issuing/index.html) | Which claims are disclosable, `typ`, digest algorithms, co-signing |
| [Presenting](https://docs.rs/sd-jwt-rs/latest/sd_jwt_rs/guide/presenting/index.html) | Choosing claims, extra claims in the Key Binding JWT |
| [Verifying](https://docs.rs/sd-jwt-rs/latest/sd_jwt_rs/guide/verifying/index.html) | Freshness, required claims, `typ`, errors |
| [Signers](https://docs.rs/sd-jwt-rs/latest/sd_jwt_rs/guide/signers/index.html) | Keys in memory, in a keystore, in an HSM or KMS |
| [Synchronous API](https://docs.rs/sd-jwt-rs/latest/sd_jwt_rs/guide/synchronous/index.html) | The API without `async` |
| [WebAssembly](https://docs.rs/sd-jwt-rs/latest/sd_jwt_rs/guide/webassembly/index.html) | What differs on `wasm32-unknown-unknown` |
| [Delegation](https://docs.rs/sd-jwt-rs/latest/sd_jwt_rs/guide/delegation/index.html) | Delegate SD-JWT chains, and what a Verifier must check |
| [Delegation transactions](https://docs.rs/sd-jwt-rs/latest/sd_jwt_rs/guide/transactions/index.html) | OpenID4VP `transaction_data` |

The [API reference](https://docs.rs/sd-jwt-rs) is on docs.rs. The sources of the guides are in
[src/guide](src/guide).

## Contributing

`cargo test` runs the tests and the examples in the guides. The
[interoperability tool](generate/README.md) compares this crate with other SD-JWT
implementations. See [CONTRIBUTING.md](CONTRIBUTING.md) and [MAINTAINERS.md](MAINTAINERS.md).

## License

See [LICENSE](LICENSE).
