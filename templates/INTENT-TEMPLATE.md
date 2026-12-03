# INTENT-<NNN>: <kernel name>

> A human-approved record of **what** the kernel must guarantee, not how it is proved. Copy to
> `docs/pdd/INTENT-<NNN>-<kernel>.md`, fill it in *before* writing the proof, and review it in
> the PR next to the PDD receipt. Files whose name contains `TEMPLATE` are not listed in receipts.

- Kernel: `crates/<kernel-crate>/src/<kernel>.rs`
- Production wrapper(s) (S2C): `crates/<app>/src/<wrapper>.rs` (guarded by `docs/pdd/s2c-wrappers.json`)
- Mutants: `docs/pdd/mutants/<kernel>.json`
- Related requirements: <REQ / issue / ADR links>
- Author · Reviewer: <…> · <…>
- Status: draft | approved

## 1. Purpose

<What breaks without this kernel? Who loses what (data, money, time, trust)? One to three
sentences. Name the classic bug this kernel exists to rule out.>

## 2. Invariants

Write each invariant in plain language first, then the exact Verus statement that carries it.
Prefer caller-facing theorems (`lemma_<fn>_result`, `example_<scenario>`) that restate the
intent *without* going through the exec function's own contract predicate: then weakening the
contract is a verification error, not a silently weaker promise.

| ID | Invariant (plain language) | Verus statement (`ensures` / `invariant` / `lemma_*` / `example_*`) | Domain (all `u64`? any length? bounded?) |
| --- | --- | --- | --- |
| I-1 | | | |
| I-2 | | | |

## 3. Edge-case decisions

Every boundary is a decision someone made. Record it, and pin it with a mutant.

| Input / state | Decision | Reason (and the mutant that pins it) |
| --- | --- | --- |
| `x == limit` | | |
| empty input | | |
| maximum value (`u64::MAX`, `usize::MAX` length) | | |
| conflicting conditions (which check wins?) | | |

## 4. Trusted boundary (TCB)

- Outside the proof (IO, clock, floating point, OS, caller-side ordering, …):
- `requires` imposed on callers, and why each caller can meet them:
- Trusted tools: Verus `<version>`, Z3 `<version>`, rustc `<version>`, `vstd` axioms.
- New entry needed in `docs/proofs/tcb-axioms.md`: yes (TCB-<NN>) | no

## 5. Mutation map (exec + contract-weakening + over-claim)

Each invariant needs at least one **exec** mutant (break the code), each contract at least one
**contract** mutant (weaken the `ensures` / spec predicate; its `witness` is the caller-facing
theorem), and each theorem family at least one **overclaim** probe (claim more than is true; the
proof must fail). All mutants must be killed by a verification error — never by `rlimit` alone.

| Mutant ID | Kind | What it breaks | Invariant | Witness (must fail) |
| --- | --- | --- | --- | --- |
| `<kernel>-<bug>` | exec | | I-1 | `<exec fn>` |
| `<kernel>-contract-<clause>` | contract | | I-2 | `lemma_<fn>_result` |
| `<kernel>-overclaim-<claim>` | overclaim | | — | `lemma_<fn>_result` / `example_<scenario>` |

## 6. Sign-off checklist

- [ ] Each invariant means the same in plain language and in its Verus statement.
- [ ] `requires` are minimal; no caller is left with an obligation it cannot meet.
- [ ] Each contract has a caller-facing theorem, and the contract-weakening mutants name it as `witness`.
- [ ] At least one over-claim probe per theorem family.
- [ ] All mutants killed, 0 by `rlimit` alone (`pdd-check.py --verify --mutations`).
- [ ] Stable under Z3 seeds 1..20 (`pdd-check.py --seeds 20`).
- [ ] 0 anti-cheat violations; no production code outside `verus!` (`pdd-check.py`).
- [ ] Each production wrapper only delegates (`pdd-s2c-guard.py --check`), and its forbidden
      patterns cover the hand-rolled spellings of this kernel's decisions.
- [ ] `min_verified` in `pdd-kit.json` raised to the new verified count.
