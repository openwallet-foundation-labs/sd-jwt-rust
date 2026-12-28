// Copyright (c) 2026 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

//! Guides, one per topic, with examples.
//!
//! | Guide | For | What it covers |
//! |---|---|---|
//! | [`issuing`] | Issuers | Which claims are disclosable, `typ`, digest algorithms, co-signing |
//! | [`presenting`] | Holders | Choosing claims, extra claims in the Key Binding JWT |
//! | [`verifying`] | Verifiers | Key Binding, freshness, required claims, `typ`, errors |
//! | [`signers`] | everyone | Keys in memory, in a keystore, in an HSM or KMS |
#![cfg_attr(
    feature = "sync",
    doc = "| [`synchronous`] | everyone | The API without `async` |"
)]
//! | [`webassembly`] | everyone | `wasm32-unknown-unknown` in a JavaScript host |
#![cfg_attr(
    feature = "delegate",
    doc = "| [`delegation`] | all roles | Delegate SD-JWT chains |"
)]
#![cfg_attr(
    feature = "delegate-transaction-data",
    doc = "| [`transactions`] | Holders | Delegation asked for in OpenID4VP `transaction_data` |"
)]
//!
//! `cargo test` runs the examples. `issuer_signer()`, `signature_verifier()` and
//! similar functions in them stand for your own keys, see [`signers`].

#[doc = include_str!("issuing.md")]
pub mod issuing {}

#[doc = include_str!("presenting.md")]
pub mod presenting {}

#[doc = include_str!("verifying.md")]
pub mod verifying {}

#[doc = include_str!("signers.md")]
pub mod signers {}

#[cfg(feature = "sync")]
#[doc = include_str!("synchronous.md")]
pub mod synchronous {}

#[doc = include_str!("webassembly.md")]
pub mod webassembly {}

#[cfg(feature = "delegate")]
#[doc = include_str!("delegation.md")]
pub mod delegation {}

#[cfg(feature = "delegate-transaction-data")]
#[doc = include_str!("transactions.md")]
pub mod transactions {}
