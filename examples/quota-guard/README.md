# quota-guard — the pdd-kit reference example

A blob store that keeps the newest entries within a byte quota and never lets the disk drop below
a reserved free-space floor. Small enough to read in ten minutes, real enough to have the classic
bugs: off-by-one eviction, over-eviction, `free - floor` underflow and `floor + incoming`
overflow.

```
crates/quota-verified/   Layer A: Verus kernel (vstd only, forbid(unsafe_code))
  src/quota.rs             plan_evictions, headroom, admits_write, decide
                           + caller-facing theorems lemma_eviction_result, lemma_decision_result
                           + worked example example_eviction_result
crates/quota-app/        Layer B: production wrapper (BlobStore) — data + side effects only
docs/pdd/
  pdd-kit.json             config for scripts/pdd-check.py
  s2c-wrappers.json        config for scripts/pdd-s2c-guard.py
  INTENT-001-quota-guard.md  human-approved intent (invariants I-1..I-6, edge cases, mutation map)
  mutants/quota.json       18 mutants: 9 exec, 6 contract-weakening, 3 over-claim
docs/proofs/tcb-axioms.md  layers, seams, assurance levels, TCB registry
```

Run from the repository root:

```bash
(cd examples/quota-guard && cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked)
python3 scripts/pdd-check.py --config examples/quota-guard/docs/pdd/pdd-kit.json            # static gates
python3 scripts/pdd-s2c-guard.py --config examples/quota-guard/docs/pdd/pdd-kit.json --check
export PDD_VERUS_BIN="$(scripts/pdd-install-verus.sh)"
python3 scripts/pdd-check.py --config examples/quota-guard/docs/pdd/pdd-kit.json --verify --mutations --seeds 20
```

Try breaking it:

- In `crates/quota-app/src/store.rs`, add `if bytes > self.quota_bytes { return Err(PutError::TooLarge); }`
  to `put`, or replace `quota::headroom(...)` with `free_disk.saturating_sub(self.floor_bytes)`:
  `pdd-s2c-guard.py --check` rejects both.
- In `crates/quota-verified/src/quota.rs`, put `#[verifier::external_body]` on a function or add a
  plain `fn` after the `verus!` block: `pdd-check.py` rejects both before Verus even runs.
- Delete the minimality clause from `valid_eviction`: the exec code still verifies, but
  `lemma_eviction_result` fails — that is what the contract-weakening mutants check.
