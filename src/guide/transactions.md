Delegation asked for in OpenID4VP `transaction_data`, with the `delegate-transaction-data` feature.

The feature, which also enables `delegate`, creates
a [delegation](crate::guide::delegation) from OpenID4VP `transaction_data`, as described in
[Delegate SD-JWT §7.1](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-delegate-sd-jwt-00#section-7.1).
The library signs and checks the delegation; exchanging the OpenID4VP request
and response is up to the application.

The Delegate Holder asks for the delegation. It builds a
`DelegateTransactionData` from the credential query IDs, the format and a
`DelegateDisclosure`, sends `encode()?.as_str()` in `transaction_data`, and
keeps the encoded transaction to check the response:

```rust
# mod support { include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/guide/support.rs")); }
# use support::*;
# #[pollster::main] async fn main() -> Result<()> {
# let mut holder = holder().await;
# let (client_id, nonce) = ("https://delegate.example.org".to_string(), nonce());
// The Delegate Holder: ask for a delegation to its own key.
let payload = json!({"scope": "read", "cnf": {"jwk": delegate_jwk()}});
let transaction = DelegateTransactionData::new(
    vec!["vehicle_registration".to_string()],
    DelegateFormat::DsdJwtKb,
    DelegateDisclosure::new(payload)?,
)?;
let encoded = transaction.encode()?.as_str().to_string();

// Both sides: the transactions for one credential query.
let request = DelegateTransactionRequest {
    credential_id: "vehicle_registration".to_string(),
    transactions: vec![EncodedDelegateTransaction::parse(encoded)?],
    transaction_hashing: TransactionHashing::OpenId4Vp,
};

// The Holder shows the user what it is asked to sign, with nested Disclosures resolved.
let payloads = request.delegate_payloads()?;
assert_eq!(payloads[0]["scope"], "read");
// The Holder signs the delegation.
let options = DelegationOptions::default();
let chain = holder
    .delegate_from_transaction_data(&request, client_id.clone(), nonce.clone(), options)
    .await?;

// The Delegate Holder checks it against the request it sent.
let verified = SDJWTVerifier::verify_delegation_from_transaction_data(
    signature_verifier(), chain, client_id, nonce, &request, Default::default(),
).await?;
assert_eq!(verified.delegation.unwrap().cnfs.last(), Some(&vec![delegate_jwk()]));
# Ok(()) }
```

The Holder chooses which Issuer Disclosures to forward in `options`; by default
none are. The Delegate Holder must also check that the last entry of
`delegation.cnfs` is its own key, as above.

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
