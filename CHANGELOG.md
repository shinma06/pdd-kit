# Changelog

## 1.0.0 (unreleased)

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

### Measured wall time

| Corpus | Verified items | Mutants | Full wall | Fast wall | Full / fast | Verdict mismatches |
|---|---:|---:|---:|---:|---:|---:|
| quota-guard | 12 | 18 | 2.397 s | 2.244 s | 1.07× | 0/18 |
| Production kernel | 495 | 445 | 1411.7 s | 1210.3 s | 1.17× | 0/445 |

The example is the median of five paired runs. The 445-mutant measurements are one local
run per mode on a 10-core M5, with four full workers or ten single-threaded fast workers.
The single-host 5× target remains unmet. See the [benchmark method](README.md#local-mutation-benchmark).
