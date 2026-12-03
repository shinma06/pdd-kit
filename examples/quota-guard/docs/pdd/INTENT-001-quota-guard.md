# INTENT-001: Quota guard (eviction plan and free-space floor)

> Human-approved record of what the kernel must guarantee — not how it is proved.
> Reviewed in the PR together with the PDD receipt.

- Kernel: `crates/quota-verified/src/quota.rs`
- Production wrapper (S2C): `crates/quota-app/src/store.rs` (guarded by `docs/pdd/s2c-wrappers.json`)
- Mutants: `docs/pdd/mutants/quota.json`
- Status: approved

## 1. Purpose

A blob store keeps the newest entries within a byte quota and must never fill the disk. Before
each write it has to decide (a) whether the disk keeps a reserved free-space floor, (b) whether
the blob fits the quota at all, and (c) exactly how many of the oldest entries to delete. A
mistake deletes user data that should have been kept (over-eviction), breaks the quota
(under-eviction), or silently wraps around and fills the disk (`u64` underflow/overflow).

## 2. Invariants

| ID | Invariant (plain language) | Verus statement | Domain |
| --- | --- | --- | --- |
| I-1 | The planner refuses a write only when the blob alone exceeds the quota. | `lemma_eviction_result`: `plan is None <==> incoming > quota` | all `u64`, any length |
| I-2 | After deleting the planned prefix, the kept entries plus the write fit the quota. | `lemma_eviction_result`: `kept_bytes(sizes, k) + incoming <= quota` | all `u64`, any length |
| I-3 | The plan is minimal: deleting any fewer of the oldest entries would not fit. Only the *oldest* entries are deleted. | `lemma_eviction_result`: `forall j < k. kept_bytes(sizes, j) + incoming > quota` | all `u64`, any length |
| I-4 | A write is admitted iff the disk keeps at least `floor` bytes free after it; exact for every `u64` triple (no `floor + incoming` overflow). | `admits_write` ensures `ok == (free >= floor + incoming)` | all `u64` |
| I-5 | Headroom saturates at zero below the floor and never wraps. | `headroom` ensures `room == if free > floor { free - floor } else { 0 }` | all `u64` |
| I-6 | Each outcome of `decide` has exactly one cause; entries are deleted only for an admitted write. | `lemma_decision_result` | all `u64`, any length |

All arithmetic in specifications is over unbounded `int`, so the statements cannot themselves
overflow. The executable code never computes a sum larger than `quota` (it scans from the newest
entry), so no `u128` widening is needed.

## 3. Edge-case decisions

| Input / state | Decision | Reason |
| --- | --- | --- |
| `incoming == quota` | Admitted; everything else is evicted if needed. | The quota is inclusive (`<=`). Mutant `quota-plan-too-large-at-equality`. |
| Kept bytes + write exactly equal the quota | Stop evicting. | Minimality (I-3). Mutant `quota-plan-evicts-at-equality`, over-claim probe `quota-overclaim-strict-fit`. |
| Empty store | `Some(0)` when the write fits, else `None`. | Falls out of I-1..I-3. |
| `free < floor` and `incoming == 0` | `StopDiskFull`. | The floor is already violated; even an empty write is refused. Mutant `quota-admit-drops-floor-check`. |
| Disk floor violated *and* blob too large | `StopDiskFull`. | The disk check comes first; the order is part of the contract (I-6). |
| Deleting entries would free disk space | Not credited. | Free space is the caller's current measurement; nothing is deleted for a write that is refused. Conservative by design. |

## 4. Trusted boundary

- Outside the proof: reading free disk space, the actual deletion and append (`quota-app`), and
  the order of entries in the `VecDeque` (oldest first). The wrapper passes sizes oldest first and
  drains exactly `evict` entries from the front; `pdd-s2c-guard.py` keeps it from re-deriving any
  decision.
- `requires` imposed on callers: none — every function is total over its input types.
- Trusted tools: Verus `0.2026.11.29.f823b28`, Z3 `4.16.0`, rustc `1.100.0`, `vstd` axioms
  (see `docs/proofs/tcb-axioms.md`, TCB-01..TCB-03).
- New TCB entry needed: no.

## 5. Mutation map

| Mutant | Kind | Breaks | Must fail in (witness) |
| --- | --- | --- | --- |
| `quota-plan-returns-one-short` | exec | I-2 | `plan_evictions` |
| `quota-plan-evicts-at-equality` | exec | I-3 | `plan_evictions` |
| `quota-plan-too-large-at-equality` | exec | I-1 | `plan_evictions` |
| `quota-plan-evicts-everything` | exec | I-3 | `plan_evictions` |
| `quota-plan-forgets-entry-size` | exec | I-2 | `plan_evictions` |
| `quota-headroom-wraps` | exec | I-5 | `headroom` |
| `quota-admit-naive-sum` | exec | I-4 (overflow) | `admits_write` |
| `quota-admit-drops-floor-check` | exec | I-4 | `admits_write` |
| `quota-decide-ignores-floor` | exec | I-4, I-6 | `decide` |
| `quota-contract-headroom-upper-bound-only` | contract | I-5 | `admits_write` |
| `quota-contract-drop-minimality` | contract | I-3 | `lemma_eviction_result` |
| `quota-contract-drop-fit` | contract | I-2 | `lemma_eviction_result` |
| `quota-contract-none-unconstrained` | contract | I-1 | `lemma_eviction_result` |
| `quota-contract-disk-full-unconstrained` | contract | I-6 | `lemma_decision_result` |
| `quota-contract-kept-bytes-ignores-entries` | contract | meaning of `kept_bytes` | `example_eviction_result` |
| `quota-overclaim-strict-fit` | overclaim | must not prove `<` | `lemma_eviction_result` |
| `quota-overclaim-example` | overclaim | must not prove a wrong answer | `example_eviction_result` |
| `quota-overclaim-never-evicts-all` | overclaim | must not prove `evict < len` | `lemma_decision_result` |

## 6. Sign-off checklist

- [x] Each invariant reads the same in plain language and in its Verus statement.
- [x] `requires` are minimal (none here) and every caller can meet them.
- [x] Contract-weakening mutants name a caller-facing theorem as their `witness`.
- [x] At least one over-claim probe per theorem family.
- [x] All mutants killed, none by `rlimit` alone (`pdd-check.py --verify --mutations`).
- [x] Stable under Z3 seeds 1..20 (`pdd-check.py --seeds 20`).
- [x] No production code outside `verus!` (`pdd-check.py`), and the wrapper only delegates (`pdd-s2c-guard.py`).
