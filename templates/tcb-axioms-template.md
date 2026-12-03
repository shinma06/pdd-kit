# Assurance map and TCB registry — <project>

> Copy to `docs/proofs/tcb-axioms.md`. This is the single place that says, for every part of
> the system, which layer it is in, which assurance level it reaches, which harness proves it,
> and what is **trusted without proof**. A proof is only as good as the boundary around it.

## 1. App layers × cross-layer seams × assurance levels

### 1.1 Layers

Split the application by responsibility, dependency direction, IO boundary and failure mode.
Stack harnesses whose failure modes are orthogonal; do not pay twice for the same failure mode
with a weaker tool (e.g. exhaustive unit tests of a function Verus proves for every input).

| Layer | Scope (crates / modules) | Primary assurance | Orthogonal harnesses stacked on top |
| --- | --- | --- | --- |
| A — pure decision kernels | `<kernel-crate>` (`vstd` only, `#![forbid(unsafe_code)]`, no IO / clock / float / OS) | Verus, unbounded (AL-4) | Intent artifacts, `pdd-check.py` anti-cheat, mutants 100 % killed, Z3 seed stability, optional cross-check by a second solver (e.g. Kani) |
| B — domain core / policies / contracts | | | S2C guard, property tests, structural guards |
| C — engines / OS / IO / device boundary | | | |
| D — services / integration / concurrency | | | |
| E — UX / AX (UI, CLI, API, agent tools) | | | |
| F — distribution / packaging / runtime environment | | | |

### 1.2 Seams

Every layer can be proved in isolation and still break at the joint. Each seam is its own
assurance target.

| Seam | Between | Prevents | Guard |
| --- | --- | --- | --- |
| X1 — spec to code (S2C) | A ↔ B/C/D | A proved kernel that production no longer calls, or a wrapper that re-implements it | `pdd-s2c-guard.py` (delegation + forbidden patterns + `--self-test`) |
| X2 — language / process boundary | | Protocol, state-classification, error-semantics drift | Shared contract tables, real-process integration tests |
| X3 — real device / real output | | Passes in mocks, fails on real hardware or real outputs | End-to-end on real targets |
| X4 — source to shipped artifacts | | Works on the dev machine, breaks in the published build | Release gate on the actual artifacts |

### 1.3 Assurance levels

| Level | Required guarantee | Typical means |
| --- | --- | --- |
| **AL-4** unbounded deduction | All inputs, any length, termination; S2C = 0; 0 anti-cheat bypasses; 100 % mutants killed (exec + contract + over-claim, 0 rlimit-only); stable across Z3 seeds; human-approved intent | Verus + `pdd-check.py` + `pdd-s2c-guard.py` |
| **AL-3** exhaustive finite / memory safety | Every interleaving or every value of a bounded domain; no UB | Model checking, bounded model checking, Miri |
| **AL-2** structural enforcement / fault sampling / contract equality | 0 structural violations, fault injection on real resources, cross-language contract equality | Architecture guards, property tests with fault injection, shared tables |
| **AL-1** real environment | Real binaries, OS, devices, artifacts, outside-in UX/AX | Integration and release gates |
| **AL-0** explicitly unverified | Listed honestly, never claimed as verified | Release notes / verification records |

## 2. TCB registry

Every assumption a harness cannot prove gets an ID here, a reason it is reasonable, and the
*other* harness that checks it anyway. An assumption without a row is a bug in this document.

| ID | Trusted assumption | Why it is reasonable | What checks it anyway |
| --- | --- | --- | --- |
| TCB-01 | Verus `<version>` and Z3 `<version>` are sound for the features used. | Pinned, SHA-256-verified release. | Mutation gate (deliberately wrong variants are rejected), Z3 seed stability. |
| TCB-02 | `vstd` specifications of the `core` APIs used match `core`. | Part of the pinned `vstd`. | Smoke tests at the extremes. |
| TCB-03 | `cargo build` compiles the code Verus verified (ghost code erased). | `pdd-check.py` forbids `cfg` divergence, items outside `verus!`, `include!` / `#[path]` / `build.rs`. | Static anti-cheat gate on every run. |
| TCB-<NN> | | | |

## 3. Harness hygiene rules

1. **No zombie harnesses.** A formal harness that times out is never parked as optional: promote
   the logic to a Verus kernel, narrow the domain explicitly and keep the harness required, or
   record the assumption as a TCB row with the harness that checks it.
2. **No vacuous proofs.** Every kernel keeps 100 % of its mutants killed by a verification error.
   A kill that is only a resource limit (`rlimit`), a compile error, or a witness that still
   verifies is a failure.
3. **No lucky seeds.** Proof changes pass `--seeds 20`; a proof that depends on one Z3 seed will
   break on an unrelated change.
4. **Test-bloat brake.** No exhaustive unit tests for functions Verus proves for every input. Keep
   unit tests for OS / IPC / FS boundaries, one regression per past bug, representative smoke,
   and performance.
5. **S2C never degrades.** Each production wrapper is listed in the S2C config with the forbidden
   spellings of its kernel's decisions; `pdd-s2c-guard.py --self-test` proves each spelling is
   caught.
6. **Bug fixes go down a layer.** For a bug in integer / sequence / state logic, first ask whether
   it can be promoted to a Verus kernel (proof + intent + a mutant that reproduces the bug), with
   production only delegating to it.
