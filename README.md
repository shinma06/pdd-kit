# pdd-kit

**Proof-Driven Development for Rust with [Verus](https://github.com/verus-lang/verus) — with the
anti-cheat, mutation and spec-to-code gates that make a green proof mean something.**

`verus` tells you a proof went through. It does not tell you that the proof covers the code you
ship, that the specification is strong enough to catch a real bug, that nobody quietly switched
verification off for one function, or that production still calls the verified code at all.
pdd-kit closes those gaps with three small, dependency-free Python scripts and a set of
templates you can drop into any Cargo workspace.

| Piece | What it does |
| --- | --- |
| [`scripts/pdd-check.py`](scripts/pdd-check.py) | Toolchain lockstep, a token-aware **anti-cheat** scan of the kernel crate, full `verus --no-cheating` verification with a verified-count floor, **declarative mutation testing** (exec, contract-weakening and over-claim mutants, attributed to `witness`), **Z3 multi-seed stability**, and a Markdown **PDD receipt**. |
| [`scripts/pdd-s2c-guard.py`](scripts/pdd-s2c-guard.py) | **S2C = 0 wrapper purity guard**: each production wrapper must keep calling its verified kernel and must not re-grow a hand-rolled copy of the kernel's decision. Config-driven, with a self-test that proves every forbidden pattern. |
| [`scripts/pdd-install-verus.sh`](scripts/pdd-install-verus.sh) + [`scripts/verus-toolchain.json`](scripts/verus-toolchain.json) | Installs the pinned Verus release (`0.2026.11.29.f823b28`, `vstd =0.0.0-2026-11-29-0413`) after a SHA-256 check, plus its rustc as a separate minimal rustup toolchain (your default toolchain is never touched). |
| [`templates/`](templates) | `pdd-kit.json`, `s2c-wrappers.json`, `mutants.example.json`, `INTENT-TEMPLATE.md`, `tcb-axioms-template.md` and a drop-in GitHub Actions workflow. |
| [`examples/quota-guard/`](examples/quota-guard) | A complete, working reference: a verified quota/eviction kernel, a production wrapper, 18 mutants, intent artifact, TCB registry. CI runs the full loop on it. |

Requirements: Python 3.10+ (stdlib only), Rust/Cargo, and — only for the verification jobs —
Linux x86_64/aarch64, macOS arm64 or Windows x86_64 (the hosts with a pinned Verus asset).

---

## The loop

| Step | You do | Artifact |
| --- | --- | --- |
| **plan** | Pick a decision that is pure integer / sequence / state logic (no IO, clock, float). Write down what must never go wrong. | `docs/pdd/INTENT-<NNN>-<kernel>.md` from [`INTENT-TEMPLATE.md`](templates/INTENT-TEMPLATE.md) |
| **spec** | Inside `verus! { }`: `spec fn`s, `requires` / `ensures`, plus caller-facing theorems (`lemma_<fn>_result`, `example_<scenario>`) that restate the intent. | `crates/<kernel>/src/<kernel>.rs` |
| **prove** | Bodies, loop invariants, lemmas until `pdd-check.py --verify` is green. | same file |
| **audit** | Mutants until every one is killed; wrapper patterns until the S2C guard self-test proves them. | `docs/pdd/mutants/<kernel>.json`, `docs/pdd/s2c-wrappers.json` |
| **ship** | Production code delegates to the kernel; CI posts the PDD receipt. | PR + receipt |

## Hybrid Verus strategy

The kernel crate depends on the **official `vstd` crate from crates.io** (exact `=` pin) and
nothing else. The `verus!` macro erases all ghost code under a normal `rustc`, so

- `cargo build --release --locked` / `cargo test --locked` / `cargo clippy` work on every OS with
  **no Verus installed** — your normal CI, IDE and release builds are unaffected;
- verification runs separately through the standalone CLI:
  `verus --edition=2024 --crate-type=lib --no-cheating --output-json <crate>/src/lib.rs`.

The price of this split is that two compilers read the same source. pdd-check makes sure they
read the *same code* (`AC-CFG`, `AC-OUTSIDE`, `AC-PATH` below) and the *same versions*
(`vstd` pin in `Cargo.toml` == `Cargo.lock` == `verus-toolchain.json` == `verus --version`).

## Why `verus --no-cheating` alone is not enough

`--no-cheating` rejects the four obvious escape hatches: `admit`, `assume`, `#[verifier::external_body]`
and `assume_specification`. A proof can still be hollow through at least nine other doors. pdd-check
scans a **token stream** (comments and string/char/raw/byte/C-string literals removed, nested block
comments handled, `r#` raw identifiers normalised, whitespace irrelevant — so
`#[verifier :: r#external]` is caught and `"admit()"` in a string is not a false positive):

| # | Blind spot of `--no-cheating` | Why it matters | Rule |
| --- | --- | --- | --- |
| 1 | `#[verifier::external]` (also `verifier(external)`, inside `cfg_attr`, inner `#![...]`) | The function is silently not verified at all. | `AC-EXTERNAL` |
| 2 | `#[verifier::exec_allows_no_decreases_clause]` | Loops need not terminate; partial correctness only. | `AC-CHEAT` |
| 3 | `macro_rules!` | Expands *after* `verus!`, so generated items are never verified. | `AC-CHEAT` |
| 4 | `axiom fn`, `#[verus::internal(...)]` | Introduce unproved facts / bypass the front end. | `AC-CHEAT` |
| 5 | `external_type_specification`, `external_trait_specification`, `external_trait_extension`, `inline_air_stmt` | Trust external signatures or inject raw AIR. | `AC-CHEAT` |
| 6 | Production items outside `verus! { }` (`fn`, `impl`, `struct`, `const`, `static`, `type`, `macro_rules`, `extern`), `use ... as verus` | Plain Rust that Verus never sees, or a shadowed `verus!`. Only `use`, `mod`, attributes and a module-level `#[cfg(test)] mod` may live outside. | `AC-OUTSIDE` |
| 7 | `cfg(...)` / `cfg_attr(...)` / `cfg!(...)` divergence (`verus_keep_ghost`, `verus_only`, `debug_assertions`, OS, features, `#[cfg(test)]` *inside* `verus!`) | Cargo and Verus compile different code; you ship what was not proved. Only four exact attribute forms are allowed. | `AC-CFG` |
| 8 | `unsafe` anywhere, or a crate root without `#![forbid(unsafe_code)]` | Memory-safety assumptions outside the proof. | `AC-UNSAFE` |
| 9 | `#[path = ...]` (even via `cfg_attr`), `include!` / `include_str!` / `include_bytes!` (even re-imported), `build.rs` | Pulls in code the scan never saw. | `AC-PATH` |

The four `--no-cheating` items are also rejected statically (defence in depth, plus
`external_fn_specification`, `verifier_skip`). Finally `--verify` requires the verified count to
be at least `min_verified`: a function that silently drops out of verification lowers the count
and fails the gate. Test-only code is exempt only when it is reached exclusively through an exact
`#[cfg(test)] mod x;` from `lib.rs`; an orphan file or a nested test module can never shadow a
production module.

## Mutation non-vacuity

A proof that passes is only as good as its specification. Each mutant is one deliberate bug,
declared as data:

```json
{ "id": "quota-plan-evicts-at-equality", "kind": "exec", "file": "quota.rs",
  "find": "if size > quota - kept {", "replace": "if size >= quota - kept {",
  "why": "Stops one entry early when the next entry fits exactly (I-3).", "witness": "plan_evictions" }
```

- `find` must match **exactly once** — a stale or ambiguous mutant fails loudly instead of testing nothing.
- **Three kinds**:
  - `exec` breaks the code; the function's own contract must reject it.
  - `contract` weakens a `spec fn` / `ensures`. The exec code usually still verifies — so the
    `witness` must be a **caller-facing theorem** (`lemma_*_result`, `example_*`) that restates the
    intent without going through the weakened predicate. Required for this kind.
  - `overclaim` makes a theorem claim more than is true (`<=` → `<`, a wrong worked example). The
    proof must fail; otherwise the theorem was vacuous or the SMT encoding is not what you think.
- **Verdicts**: only a Verus *verification error* is a kill. A compile error is `invalid` (you
  tested a typo, not the spec); a run that still verifies is `survived`. `error` means
  inconclusive, never a pseudo-kill: a tool failure, a solver that only hit its resource limit
  (`rlimit`), or a failure Verus does not attribute to a function. The gate needs 100 % killed.
- **Witness attribution.** Verus checks the entire mutated crate under `--no-cheating`. Its
  per-function SMT results identify the declared witness by module and function name, including
  associated methods. A passing witness survives even when a different function fails. With no
  witness, a failure in any dependent module can kill the mutant. The pinned verifier rejects
  `--verify-module`, `--verify-only-module` and `--verify-function` with `--no-cheating`.
  The pinned Verus records a failed function only for default-prover and nonlinear queries.
  When a `by (bit_vector)` or `integer_ring` obligation fails inside the witness, the result
  is `error` (inconclusive), not a kill and not a survivor. Name a witness whose own proof
  uses the default prover, such as a caller-facing theorem that depends on that lemma.
- **Compile validity.** The runner scans the changed source and checks the module graph. Before
  crediting a kill it also checks the erased program with the pinned rustc and the verifier
  distribution's `libvstd.rlib`. Verus can exit after a proof failure before its final Rust pass.
  That check sees lint levels written in the source (`#![deny(...)]`). It does not read
  Cargo's `[lints]` tables, `RUSTFLAGS` or Clippy, so `cargo clippy` stays a separate gate.
  A mixed error/timeout requires positive evidence for the named witness. An ambiguous timeout
  gets one whole-crate retry with a fresh solver per function at the original resource limit.
- **Execution.** Fast mode snapshots the sources, reuses one isolated scratch tree per worker,
  schedules mutations of larger files first, and limits nested solver parallelism. Full mode
  starts from a fresh source tree and uses the verifier's default threading and error reporting.
  `--verify-mode full` supplies a reference run for comparison. Both modes check all modules.
  [Verus driver](https://github.com/verus-lang/verus/blob/f823b28/source/rust_verify/src/driver.rs) ·
  [Verus function results](https://github.com/verus-lang/verus/blob/f823b28/source/rust_verify/src/main.rs)

### Operator sweep and seed stability

```bash
config=examples/quota-guard/docs/pdd/pdd-kit.json
python3 scripts/pdd-check.py --config "$config" --verify --mutations --verify-mode full
python3 scripts/pdd-check.py --config "$config" --sweep --module quota --kinds spec,exec --out sweep.md
python3 scripts/pdd-check.py --config "$config" --seeds 1..40 --rlimit 2 --jobs 4
```

The sweep changes one token at a time in spec bodies, executable bodies and function contracts.
It flips comparison, arithmetic and Boolean operators and decimal boundary integers. It skips
proof functions and blocks, assertions, loop invariants, decreases clauses, reveal statements,
broadcast uses, comments, strings and test-only modules. The report identifies the source
location, function, region and edited line for survivors, invalid mutants and tool errors.
Survivors and invalid generated sites are findings for inspection. A verifier/tool error fails
the sweep. A curated mutant must still be killed to pass `--mutations`.

The example has 44 generated sites. The one survivor changes `free > floor` to
`free >= floor` in the `headroom` contract. At equality both branches return zero. One
recursive subtraction is ill-typed and the remaining 42 sites are killed.

`--seeds A..B` includes both endpoints, unlike a Rust range, and `A..=B` means the same.
The original `--seeds N` spelling means `1..N`.
Each seed must verify the same item count as the baseline. The console reports the worst
whole-crate SMT time and the failing Verus function paths. With `--module`, it also reports
the selected module's worst SMT run time. Every seed still checks the entire crate.

## Local mutation benchmark

| Corpus | Verified items | Mutants | Full wall | Fast wall | Full / fast | Verdict mismatches |
|---|---:|---:|---:|---:|---:|---:|
| quota-guard | 12 | 18 | 2.397 s | 2.244 s | 1.07× | 0/18 |
| Production kernel | 495 | 445 | 1411.7 s | 1210.3 s | 1.17× | 0/445 |

Single-host Apple M5, 10 cores, 24 GiB, macOS arm64, pinned Verus release. These wall
times include startup, static gates, baseline verification and all mutants. The example
values are medians of five alternating pairs with 10 workers and console output. Each
large-corpus run also wrote a receipt. Full used four verifier processes with default
internal threading, and fast used ten single-threaded verifier processes. Both verified all 12 modules
of the production kernel. Verdicts for all 463 mutant IDs also matched an independent copytree
whole-crate runner and the previous CI receipts. No resource-only failure earned a kill.

The observed cold single-host gain missed the 5× target. The legacy runner used verifier
scope flags incompatible with the new requirement to keep `--no-cheating` on every run.
These ratios compare the two whole-crate modes. Speedup over the legacy runner and hosted
multi-runner speed remain unmeasured.

## S2C = 0: the wrapper purity guard

Verified kernels protect production only while production calls them. The typical regression is
not a broken proof — it is a wrapper that grows `if bytes > self.quota { ... }` next to the kernel
call. `pdd-s2c-guard.py` takes a JSON map of wrapper files to kernels and checks each wrapper's
**production view** (comments, all literal text including multi-line raw and C-strings, and every
`#[cfg(test)]` / `#[cfg(kani)]` / test-only `all(..)`/`any(..)` item stripped; URLs inside strings
are not comments; nested block comments are handled):

1. **Delegation** — the wrapper still *calls* a function of `<kernel_crate>::<kernel_module>`.
   Imports, re-exports, types, comments, strings, test-only code, a same-named local function, a
   method call `.go()` or another path `other::go()` do not count; aliases, grouped/nested `use`
   trees, leading `::`, nested turbofish calls and multi-line calls do. `required_entries` pairs
   `[wrapper_fn, kernel_fn]` pin *which* kernel function each wrapper function must call, so one
   remaining call cannot mask another decision that stopped delegating.
2. **Purity** — none of the wrapper's `forbidden_patterns` (regexes over the whole production
   view, so line breaks, parentheses, casts and method spellings cannot hide a copy) matches,
   except inside listed `exempt_functions`.

`--self-test` first proves the engine on synthetic sources (~200 cases), then proves *your*
config: every forbidden pattern must have snippets, each snippet must be caught in production
code and ignored in comments, strings, raw strings and test-only code; allowed snippets must stay
legal; each real wrapper must pass, must fail once any snippet is injected, must fail once any
required kernel call is removed, and must fail once every kernel call is replaced. An untested
pattern is a config error.

## Quickstart (this repository)

```bash
python3 scripts/pdd-check.py --self-test          # anti-cheat + classification self-tests (no Verus)
python3 scripts/pdd-s2c-guard.py --self-test      # S2C engine + example config self-tests
python3 scripts/pdd-s2c-guard.py --config examples/quota-guard/docs/pdd/pdd-kit.json --check

(cd examples/quota-guard && cargo test --locked)  # plain Rust, no Verus

export PDD_VERUS_BIN="$(scripts/pdd-install-verus.sh)"   # pinned, SHA-256 verified
python3 scripts/pdd-check.py --config examples/quota-guard/docs/pdd/pdd-kit.json \
  --verify --mutations --seeds 1..20 --rlimit 2 --receipt pdd-receipt.md
```

Expected: `12 verified, 0 errors`, `20/20 seeds`,
`18/18 killed (18 with a witness, exec 9, contract 6, overclaim 3; rlimit-only 0)`.

## Adopt it in an existing Rust repository (5 minutes)

1. **Vendor the scripts** (or add this repo as a submodule): copy `scripts/` to e.g. `tools/pdd-kit/`.
2. **Create the kernel crate** next to your other crates:
   ```toml
   # crates/my-verified/Cargo.toml
   [dependencies]
   vstd = "=0.0.0-2026-11-29-0413"   # must equal vstd_version in verus-toolchain.json
   ```
   ```rust
   // crates/my-verified/src/lib.rs
   #![forbid(unsafe_code)]
   #![cfg_attr(verus_keep_ghost, allow(missing_docs))]
   pub mod my_kernel;
   ```
   ```rust
   // crates/my-verified/src/my_kernel.rs
   #[cfg(not(verus_keep_ghost))]
   use vstd::prelude::verus;
   #[cfg(verus_keep_ghost)]
   use vstd::prelude::*;

   verus! {
   pub fn clamp_add(a: u64, b: u64, cap: u64) -> (r: u64)
       ensures r == if a + b > cap { cap as int } else { a + b },
   { if b > cap || a > cap - b { cap } else { a + b } }
   } // verus!
   ```
   In the workspace `Cargo.toml` declare the Verus cfgs so rustc does not warn:
   `[workspace.lints.rust] unexpected_cfgs = { level = "warn", check-cfg = ['cfg(verus_keep_ghost)', 'cfg(verus_only)'] }`.
   Run `cargo update -p vstd` (or `cargo generate-lockfile`) and commit `Cargo.lock`.
3. **Configure**: copy [`templates/pdd-kit.json`](templates/pdd-kit.json) to `docs/pdd/pdd-kit.json`
   and set `crate_dir`, `lockfile`, `mutants_dir`, `min_verified` (paths are relative to `root`,
   which is relative to the config file; `toolchain`/`installer` default to the files next to
   `pdd-check.py`).
4. **Mutants and intent**: copy [`templates/mutants.example.json`](templates/mutants.example.json) to
   `docs/pdd/mutants/<kernel>.json` and [`templates/INTENT-TEMPLATE.md`](templates/INTENT-TEMPLATE.md)
   to `docs/pdd/INTENT-001-<kernel>.md`; start [`docs/proofs/tcb-axioms.md`](templates/tcb-axioms-template.md).
5. **Guard the wrappers**: copy [`templates/s2c-wrappers.json`](templates/s2c-wrappers.json), list each
   production file that delegates to the kernel, and point `s2c_config` in `pdd-kit.json` at it.
6. **CI**: copy [`templates/github-workflow-pdd-verus.yml`](templates/github-workflow-pdd-verus.yml)
   to `.github/workflows/` and set the caller-relative config paths. The template targets the
   v1.0.0 reusable workflow. Once published, callers can pin its full commit SHA for an immutable
   reference. The workflow checks out both the caller and the exact revision that supplies the kit.
   It targets GitHub.com runners with the reusable workflow identity context.
   [GitHub workflow identity](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context)

For GitHub.com CI, the reusable workflow accepts `config_path`, `s2c_config_path`,
`run_s2c`, `run_mutations`, `seeds`, `rlimit`, `jobs`, `mutation_lanes` and `receipt_name`.
For a large corpus, set `mutation_lanes: '[1,2,3,4]'` to distribute the validated manifest
over four hosted runners. The default uses one runner. GitHub's matrix index and size
determine each disjoint lane. Each runner verifies the baseline and uploads its own receipt
as `<receipt_name>-<lane index>-<run attempt>`. The first runner performs the seed and wrapper
checks. An overall pass requires all lanes. A lane beyond the number of mutants runs none and
passes, so keep the lane count at or below the mutant count. When one workflow calls the
reusable workflow more than once, give each call its own `receipt_name`. To reproduce a lane
locally, add `--mutation-shard 2/4` to `--mutations`. The runner validates the entire manifest
even for a partial lane. This repository's CI runs the example both on one runner and as three
lanes. That checks the lane mechanics on hosted runners; it is not a speed measurement.

## Reference

### `pdd-check.py`

```
pdd-check.py [--config PATH] [--root DIR] [--self-test | --static-only]
             [--verify] [--mutations] [--verify-mode fast|full] [--jobs N]
             [--sweep] [--module MODULE] [--kinds spec,exec] [--out REPORT.md]
             [--seeds N|FIRST..LAST|FIRST..=LAST] [--rlimit R] [--mutation-shard INDEX/TOTAL]
             [--receipt PATH] [--verus-bin PATH]
```

| Gate | Needs Verus | Fails when |
| --- | --- | --- |
| 1 manifest lockstep | no (`--verify`: also `verus --version`) | `vstd` pin, `Cargo.lock` and `verus-toolchain.json` disagree, or the pin is loose / path / git |
| 2 static anti-cheat | no | any `AC-*` rule above |
| 3 verification (`--verify`, `--seeds N`) | yes | not `success`, not the entire crate, fewer than `min_verified`, any seed disagrees |
| 4 mutation non-vacuity (`--mutations`) | yes | any mutant not `killed` (`survived`, `invalid` or `error`), a stale/ambiguous mutant, or the unmutated crate does not verify |
| 5 receipt (`--receipt`) | no | — (Markdown for `$GITHUB_STEP_SUMMARY` / PR comments) |

Verus binary: `--verus-bin`, else `$PDD_VERUS_BIN`, else the installer. For mutation and sweep runs,
use the distribution executable alongside `libvstd.rlib` and install the manifest's rustc with rustup. Config discovery:
`--config`, else `pdd-kit.json`, else `docs/pdd/pdd-kit.json` under `--root` / the current
directory. `--self-test` also checks the discovered project's kernel, lockstep and mutant files
(or the bundled example when run inside this repository).

### `pdd-kit.json`

| Key | Required | Meaning |
| --- | --- | --- |
| `crate_dir` | yes | Kernel crate directory (`src/lib.rs` is the crate root). |
| `lockfile` | yes | `Cargo.lock` that must lock exactly the pinned `vstd`. |
| `mutants_dir` | yes | Directory of `*.json` mutant files. |
| `intent_glob` | yes | Intent artifacts listed in the receipt (`*TEMPLATE*` ignored). |
| `tcb_doc` | yes | TCB registry referenced by the receipt. |
| `min_verified` | yes | Floor for Verus' verified count. |
| `root` | no | Project root relative to the config file (default: current directory / `--root`). |
| `name` | no | Receipt title (default: last component of `crate_dir`). |
| `toolchain`, `installer` | no | Default: next to `pdd-check.py`. |
| `s2c_config` | no | Lets `pdd-s2c-guard.py --config pdd-kit.json` find the guard config. |

Unknown keys are errors (typos fail loudly); keys starting with `_` are comments.

### `pdd-s2c-guard.py` and `s2c-wrappers.json`

```
pdd-s2c-guard.py [--config PATH] [--root DIR] [--check | --self-test]
```

```json
{
  "root": "../..",
  "kernel_crate": "quota_verified",
  "patterns": {
    "running-total": { "regex": "\\b(?:used|kept|total)\\w*\\s*[-+]?=(?![=>])",
                       "why": "the kernel owns the sum", "snippets": ["{ (used) += e.bytes; }"] }
  },
  "wrappers": {
    "crates/quota-app/src/store.rs": {
      "kernel_module": "quota",
      "forbidden_patterns": ["running-total"],
      "required_entries": [["put", "decide"]],
      "exempt_functions": [],
      "allowed_snippets": ["quota::decide(free, &sizes, bytes, q, f)"],
      "self_test_snippets": { "running-total": ["{ let mut used = 0u64; used }"] }
    }
  }
}
```

`kernel_crate` may be set per wrapper; hyphens are normalised to underscores. Config discovery:
`--config` (an s2c config, or a `pdd-kit.json` with `s2c_config`), else `s2c_config` of a
discovered `pdd-kit.json`, else `s2c-wrappers.json` / `docs/pdd/s2c-wrappers.json`.

### Installer

```
pdd-install-verus.sh [--toolchain verus-toolchain.json]   # prints the verus path on stdout
PDD_VERUS_BIN=...        use an existing binary (no download)
PDD_VERUS_TOOLCHAIN_JSON manifest path (default: next to the script)
PDD_VERUS_CACHE_DIR      cache root (default: ~/.cache/pdd-verus)
```

To bump Verus, update `verus-toolchain.json` (release, version, `vstd_version`, every asset's
URL and SHA-256), the kernel's `vstd = "=…"` pin and `Cargo.lock` in the same change —
`pdd-check.py` fails until all of them agree.

## What is trusted, and what is not checked

- Verus, Z3, the pinned rustc and the `vstd` axioms are trusted (record them in your TCB
  registry). The mutation and seed gates are evidence, not proof, that the toolchain behaves.
- The anti-cheat scan targets the patterns listed above for the pinned Verus release; a new
  Verus escape hatch needs a new rule (and a self-test for it).
- The S2C guard is pattern-based. It proves that the spellings you listed are rejected; it cannot
  know about a spelling you did not list. Treat its patterns like mutants: add one for every
  hand-rolled variant you see in review.
- Code outside the kernel (IO, the actual side effects, ordering assumptions between wrapper and
  kernel) is not proved; write those down as TCB rows and cover them with tests.

## Provenance

pdd-kit was extracted from a production Rust codebase where the same gates guard 12 Verus kernel
modules (495 verified items, 445/445 mutants killed) and 15 production S2C wrappers. Everything
project-specific was removed; the reference example here is new.

## License

[MIT](LICENSE)
