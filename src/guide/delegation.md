Delegate SD-JWT chains, with the `delegate` feature.

A Holder can delegate an SD-JWT to a Delegate Holder by appending a link,
a JWT signed with the Holder's key that carries one or more Delegate
Payloads. A Delegate Holder whose payload binds a key (`cnf`) can delegate
again, so a chain can have several links; the last Delegate Holder presents
the chain to a Verifier. This follows
[draft-ietf-oauth-delegate-sd-jwt-00](https://datatracker.ietf.org/doc/draft-ietf-oauth-delegate-sd-jwt/);
it will change with the draft.

```rust
# mod support { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/guide/support.rs")); }
# use support::*;
# #[pollster::main] async fn main() -> Result<()> {
# let sd_jwt = issued_sd_jwt().await;
# let (link_aud, link_nonce) = ("https://delegate.example.org".to_string(), "link-nonce-1".to_string());
// Holder: delegate to the key in `cnf`, and forward the Issuer Disclosure of `given_name`.
let mut holder = SDJWTHolder::new(signature_verifier(), Some(holder_signer()), sd_jwt, SDJWTSerializationFormat::Compact).await?;
let payload = json!({"scope": "read", "cnf": {"jwk": delegate_jwk()}});
let claims = ClaimsToForward::Selected(json!({"given_name": true}).as_object().unwrap().clone());
let chain = holder.delegate(vec![payload], link_aud.clone(), link_nonce.clone(), claims, None, ChainBindingMode::SdHash).await?;

// Delegate Holder: verify the received chain and that it binds its own key.
let received = SDJWTVerifier::verify_delegation(signature_verifier(), chain, Some(link_aud), Some(link_nonce), SDJWTSerializationFormat::Compact, SDJWTVerifierOptions::default()).await?;
assert_eq!(received.delegation.as_ref().unwrap().cnfs.last(), Some(&vec![delegate_jwk()]));

// Delegate Holder: present the verified chain, signing with that key.
let mut delegate_holder = SDJWTHolder::from_verified(&received, Some(delegate_signer()))?;
let presentation = delegate_holder.create_presentation(Map::new(), Some(nonce()), Some(aud())).await?;

// Verifier: opt in to delegation, then verify.
let options = SDJWTVerifierOptions::default().with_delegation(true);
let verifier = SDJWTVerifier::new_with_options(signature_verifier(), presentation, Some(aud()), Some(nonce()), SDJWTSerializationFormat::Compact, options).await?;
assert_eq!(verifier.verified_claims["given_name"], "John");
// One entry per link, each with its disclosed alternatives.
let delegate_payloads = verifier.delegation.unwrap().delegate_payloads;
assert_eq!(delegate_payloads[0][0]["scope"], "read");
# Ok(()) }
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

# What a Verifier gets

`SDJWTVerifier::new` and `new_with_options` reject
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

# Security notes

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

# Prepared Delegate Disclosures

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

# Choices and limits

Choices where the draft is unclear, and limits:

| Topic | Behaviour |
|---|---|
| Delegate Payload alternatives | Every alternative is a Disclosure, including a single one; a single inline element is still accepted |
| Claims on a link | `iat`, `aud` and `nonce`; `iat` must not be more than 60 seconds in the future, with no maximum age |
| Binding hashes | Computed with the preceding component's `_sd_alg` |
| Disclosures | Each component's digests and Disclosures are checked on their own, so two links may carry the same Disclosure |
| Size | At most 32 links, and 32 alternatives per link |
| `cnf` | The Holder signs a link only if all its alternatives have `cnf` or none has. In a received link of type `kb+sd-jwt`, `cnf` is reported in the payload but binds no key |

Not implemented yet:

- Chains in the JSON serialization (they are rejected).
- Delegation-policy claims.
