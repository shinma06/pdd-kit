# Changelog

## 1.0.0 (2026-12-03)

- Keep `--no-cheating` on the complete baseline, each seed and every mutated crate. Attribute
  a named witness using Verus function results. Independently compile the erased program
  before accepting a kill. Retry ambiguous solver exhaustion once with fresh solver contexts.
- Reuse a private source snapshot per worker, bound nested threading, and add
  `--verify-mode full` for independent fresh-tree comparison.
- Add `--sweep` with file, line, function, region and mutated snippet. The quota example
  produced 42 kills, one equivalent survivor and one ill-typed generated mutation.
- Accept inclusive seed ranges, a per-seed resource limit, worker count and module reporting.
  CI exercises seeds 1..20 at rlimit 2.
- Add the SHA-pinned reusable GitHub.com workflow, optional disjoint mutation lanes and a
  ten-line caller template.

### Fixed by the independent pre-release audit

- A witness whose only failing obligation is `by (bit_vector)` or `integer_ring` was reported
  as `survived` with "still verifies", because the pinned Verus records no failed function for
  those queries. It is now `error` (inconclusive) with the location Verus reported. No verdict
  became a kill through this change.
- `--seeds A..=B` is accepted as an explicit inclusive range.
- The sweep no longer proposes a unary `*` or `-` after a contract keyword as a binary operator.
- The installer no longer pipes into `grep -q` under `pipefail` (ShellCheck SC2337).
- The reusable workflow takes `receipt_name`, so two calls from one workflow run cannot collide
  on an artifact name. CI also runs the example as three mutation lanes.

### Measured wall time

| Corpus | Verified items | Mutants | Full wall | Fast wall | Full / fast | Verdict mismatches |
|---|---:|---:|---:|---:|---:|---:|
| quota-guard | 12 | 18 | 2.397 s | 2.244 s | 1.07× | 0/18 |
| Production kernel | 495 | 445 | 1411.7 s | 1210.3 s | 1.17× | 0/445 |

The example is the median of five paired runs. The 445-mutant measurements are one local
run per mode on a 10-core M5, with four full workers or ten single-threaded fast workers.
The single-host 5× target remains unmet. See the [benchmark method](README.md#local-mutation-benchmark).
