# Measured precision

What Vectispire's scanners find on projects whose flaws are known — measured at each release, not claimed (lot I
§1 of `TODO-develop.md`). The published report and its commentary are `docs-site/guide/measured-precision.md`.

```sh
# from vectispire-rust/, with a Docker daemon and the network
cargo run --release -p vectispire-scanning --bin vectispire-precision -- --out precision/out
```

It writes `precision-report.json` and `precision-report.md` into `--out`. `.github/workflows/precision.yml` runs it
weekly (from the default branch), on the pushes and pull requests that touch what it measures, and by hand;
`release-rust.yml` runs it for every `v2.*` tag and attaches the two files, signed, to the release.

## What it runs

**The shipped scan, nothing else.** Each benchmark is fetched at the commit `benchmarks.json` pins, checked to be
that commit, served by a `git daemon` on the loopback, and scanned by `ContainerExecutor` over Docker — the executor
an agent runs, with the images `vectispire_scanning::images` pins by digest, the clone, the closed containers and
the parsers. The scanners' versions and image digests in the report are the ones the scans' own evidence recorded.

Source analysis is measured in three rule configurations, all made by the control plane's own code
(`vectispire_domain::rule_catalogue`):

| Configuration | What it is |
|---|---|
| `bundled` | a fresh installation: Vectispire's own rules only — one Python rule today |
| `catalogue` | opengrep-rules at the pinned commit, imported for the project's languages **with the default filters** (audit and low-confidence rules left out) |
| `catalogue-all` | the same import with the audit and low-confidence rules kept — what the filters are measured against |

Secrets (gitleaks, the bundled configuration) and dependencies (syft's inventory matched by grype) run once.

## How it scores

| Benchmark | Truth | Scored |
|---|---|---|
| OWASP Benchmark 1.2 | its own `expectedresults-1.2.csv` (SHA-256 pinned): 2,740 test cases, real or not, each with its CWE | TP, FN, FP, TN, precision, recall, FPR, the Benchmark score (TPR − FPR) per category and its mean |
| OWASP Juice Shop | `truth/juice-shop.json`: 13 flaws in code, 4 secrets, 3 vulnerable packages, each citing its challenge | detected, missed, recall; findings outside the list counted, never called false |
| OWASP WebGoat | `truth/webgoat.json`: 15 flaws in code, 1 secret, 1 vulnerable library, each citing its lesson | the same |

- **A test case of the Benchmark is reported** when a finding stands in its file and its rule declares the case's
  CWE or one of the few equivalents `crates/vectispire-scanning/precision/cwe.rs` lists (CWE-23 for CWE-22, CWE-916 for CWE-328…). CWE-327 does not
  report CWE-328, as on the Benchmark's own scorecard.
- **A curated flaw is detected** when a finding stands in its file within three lines of one of its locations —
  and, for source analysis, declares its weakness. A vulnerable package is detected when grype reports that
  package at exactly that version.
- **Only the Benchmark has negatives**, so only there are false positives counted. Juice Shop and WebGoat hold many
  more flaws than their lists name; a finding outside the list is *unclassified*.

## Never a silent skip

A source that cannot be fetched, a commit other than the pinned one, a truth whose digest moved or whose line no
longer exists in the tree, a measured step that came back absent: each fails the run, by name. The one absence
recorded rather than failed is source analysis with the bundled rules alone on a project they hold no rule for —
semgrep examines no file, and the report says **not run** with the reason, never "nothing found".

## Changing a truth file

Each entry cites where in the project it comes from (`reference`, and the file's `sources`). Moving a benchmark to
a new commit means re-reading every location at that commit — the run refuses a line past the end of its file, but
not a line that moved within it.
