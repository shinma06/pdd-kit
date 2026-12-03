//! Pure, Verus-verified kernels for the quota-guard example.
//!
//! Every non-test item lives inside a `verus! { ... }` block, so the standalone `verus` CLI
//! (`--no-cheating`) proves it and a stock `cargo build` erases the ghost code. The crate has
//! no IO, clock or OS code and depends only on `vstd`. `scripts/pdd-check.py` enforces these
//! rules and runs the verifier and the mutation non-vacuity gate.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![cfg_attr(verus_keep_ghost, allow(missing_docs))]

pub mod quota;
