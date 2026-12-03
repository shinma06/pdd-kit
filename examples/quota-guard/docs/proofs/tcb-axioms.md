# Assurance map and TCB registry — quota-guard example

This file is the example's instance of `templates/tcb-axioms-template.md`: which layer each part
of the code is in, which assurance level it reaches, which harness proves it, and what is trusted
without proof.

## 1. Layers, seams and assurance levels

| Layer | Code | Primary assurance | Level |
| --- | --- | --- | --- |
| A — pure decision kernel | `crates/quota-verified` (`vstd` only, `#![forbid(unsafe_code)]`, no IO / clock / float) | Verus, unbounded (all `u64`, any length), `--no-cheating`, anti-cheat 0, mutants 18/18, Z3 seeds 20/20 | AL-4 |
| B — production wrapper | `crates/quota-app` (`BlobStore`) | Delegation only; representative smoke tests | AL-2 |

| Seam | Between | Guard |
| --- | --- | --- |
| X1 — spec to code (S2C) | A ↔ B | `scripts/pdd-s2c-guard.py` with `docs/pdd/s2c-wrappers.json`: `put` must call `quota::decide`, `headroom` must call `quota::headroom`; no hand-rolled budget arithmetic, running totals, newest-first scans or eviction loops |

## 2. TCB registry

| ID | Trusted assumption | Why it is reasonable | What checks it anyway |
| --- | --- | --- | --- |
| TCB-01 | Verus `0.2026.11.29.f823b28` and Z3 `4.16.0` are sound for the features used (spec recursion, `decreases`, loop invariants, `saturating_sub`). | Pinned release, SHA-256-verified download. | Mutation gate: 18 deliberately wrong variants are all rejected. Seed gate: 20 Z3 seeds agree. |
| TCB-02 | `vstd`'s specification of `u64::saturating_sub` and slice indexing matches `core`. | Part of the pinned `vstd`. | `cargo test` exercises both at the `u64` extremes. |
| TCB-03 | `cargo build` compiles the same code Verus verified (ghost code erased). | `pdd-check.py` forbids every `cfg` divergence (`AC-CFG`), items outside `verus!` (`AC-OUTSIDE`), `include!`/`#[path]`/`build.rs` (`AC-PATH`). | Static anti-cheat gate on every run. |
| TCB-04 | The wrapper passes entry sizes oldest first and drains from the front. | Stated in INTENT-001 §4. | `quota-app` smoke tests; the S2C guard forbids newest-first scans in the wrapper. |

## 3. Harness hygiene

1. No exhaustive unit tests for what Verus proves for every input; keep one smoke test per
   behaviour and one regression per past bug.
2. A mutant that is only stopped by a resource limit (`rlimit`) is a failure, not a kill.
3. A proof that needs a lucky Z3 seed is a failure: run `--seeds 20` before merging proof changes.
4. A harness that times out is never parked as optional: strengthen the proof, narrow the domain
   explicitly, or record the assumption here.
