# Measured precision

How right are Vectispire's findings? Not a claim: a measurement anyone can rerun. At every release the
scanners Vectispire ships run, through the very executor an agent runs, on three projects whose flaws are
known, and what they find is scored against those projects' ground truth. The report is attached to the
release, signed; this page is the first one, measured on 14 December 2026, and what it says.

## What was run

| Tool | Version | Image (by digest) |
|---|---|---|
| semgrep | 1.171.0 | `semgrep/semgrep@sha256:bdf7013b2c36…` |
| gitleaks | v8.30.1 | `zricethezav/gitleaks@sha256:c00b6bd0aeb3…` |
| syft | 1.50.0 | `anchore/syft@sha256:1288ea4c8b38…` |
| grype | 0.116.1 | `anchore/grype@sha256:1e71065c0a4c…` |

The full digests, every count and every detected or missed flaw are in the
[report as JSON](../assets/precision/precision-report-2026-12-14.json). The projects, each fetched at a pinned
commit and checked to be it:

- **OWASP Benchmark for Java 1.2** (`1357c9b0250a`) — 2,740 synthetic test cases, 1,415 real vulnerabilities
  and 1,325 built to look like one. **The only truth here with negatives**, so the only place false positives
  are counted.
- **OWASP Juice Shop v20.5.0** (`ab1f9935be5a`) — a list of 13 flaws in code, 4 secrets and 3 vulnerable
  packages, each citing the challenge it comes from.
- **OWASP WebGoat v2026.5** (`7e198f39189f`) — 15 flaws in code, 1 secret and 1 vulnerable library, each citing
  its lesson.

Source analysis is measured in three rule configurations: the **bundled** rules alone (a fresh
installation), the **catalogue** — opengrep-rules at `f1d2b562b414`, imported for the project's languages with
the default filters that leave out the `audit` and low-confidence rules — and **catalogue-all**, the same
import with those rules kept.

## The results

### OWASP Benchmark — source analysis

| Rules | TP | FN | FP | TN | Precision | Recall | False-positive rate | Benchmark score |
|---|---|---|---|---|---|---|---|---|
| catalogue (71 rules) | 970 | 445 | 512 | 813 | 65.5 % | 68.6 % | 38.6 % | **+26.8** |
| catalogue-all (128 rules) | 1,248 | 167 | 552 | 773 | 69.3 % | 88.2 % | 41.7 % | **+44.0** |

The Benchmark score is the mean, over its eleven categories, of the true-positive rate minus the
false-positive rate: 0 is a tool that guesses, 100 a perfect one.

| Category | catalogue | catalogue-all |
|---|---|---|
| weak cryptography (CWE-327) | +100.0 | +100.0 |
| weak hash (CWE-328) | +69.0 | +69.0 |
| cross-site scripting (CWE-79) | +30.4 | +30.4 |
| XPath injection (CWE-643) | +28.3 | +28.3 |
| SQL injection (CWE-89) | +24.4 | +19.7 |
| command injection (CWE-78) | +12.1 | +5.7 |
| path traversal (CWE-22) | +11.7 | +11.7 |
| trust boundary (CWE-501) | +9.9 | +9.9 |
| LDAP injection (CWE-90) | +8.8 | +8.8 |
| secure cookie (CWE-614) | 0.0 | +100.0 |
| weak randomness (CWE-330) | 0.0 | +100.0 |

### Juice Shop and WebGoat

| Project | Step | Rules | Known | Detected | Missed | Findings outside the list |
|---|---|---|---|---|---|---|
| Juice Shop | source analysis | catalogue (97 rules) | 13 | 4 | 9 | 82 |
| Juice Shop | source analysis | catalogue-all (213 rules) | 13 | 4 | 9 | 129 |
| Juice Shop | secrets | — | 4 | 3 | 1 | 72 |
| Juice Shop | dependencies | — | 3 | 3 | 0 | 114 |
| WebGoat | source analysis | catalogue (71 rules) | 15 | 7 | 8 | 10 |
| WebGoat | source analysis | catalogue-all (128 rules) | 15 | 8 | 7 | 43 |
| WebGoat | secrets | — | 1 | 1 | 0 | 22 |
| WebGoat | dependencies | — | 1 | 1 | 0 | 0 |

**A finding outside the list is not a false positive.** Both projects hold far more flaws than the lists name;
those findings are unclassified, and counted so that nobody mistakes the list for the whole.

With the **bundled rules alone**, source analysis **did not run** on any of the three: Vectispire ships one rule
of its own, for Python, and semgrep examined no file of these Java and TypeScript trees. The scan says so —
the step is *absent*, never "nothing found".

## What the numbers say

- **Dependencies and secrets are the solid part.** Every deliberately vulnerable package was matched at its
  exact version (sanitize-html 1.4.2, express-jwt 0.1.3, jsonwebtoken 0.4.0, xstream 1.4.5), and four secrets
  out of five were found. The one missed is Juice Shop's HMAC key, a bare string passed to
  `createHmac` that no gitleaks rule recognises as a secret.
- **Source analysis finds the classic injections and misses most of the rest.** On the Benchmark it reports
  about seven real vulnerabilities in ten and wrongly flags about four fake ones in ten; the injection categories
  are where its false positives come from, because the Benchmark's fake cases are built to defeat exactly the
  patterns these rules match. On Juice Shop and WebGoat it catches the SQL injections, the eval, the open
  redirects, MD5 and an SSRF, and misses NoSQL injection, command injection, XXE, deserialisation through
  XStream, path traversal and the Angular sanitizer bypasses — those rules expect sources (servlet requests, typed function parameters)
  the projects do not use, or the catalogue has no rule for the construct.
- **The default filters trade recall for quiet, and the trade depends on the code.** On the Benchmark, keeping
  the `audit` and low-confidence rules raises the score from +26.8 to +44.0: the Benchmark's weak-randomness and
  insecure-cookie cases are exactly what those rules match, and they cost almost no false positive there. On
  the real applications the same rules add 51 findings to Juice Shop for no flaw found and 37 to WebGoat for one
  more (Java deserialisation). The filters stay on by default; an operator who would rather read more can keep
  those rules when importing.
- **What is not measured**: the IaC step (checkov) — none of these projects has a ground truth for it — and
  anything the lists leave out, which each list states. The Benchmark's cases are small and synthetic; its
  score says little about a framework the rules do not model.

## How it is scored

- **A Benchmark test case is reported** when a finding stands in the case's own file and its rule declares the
  case's CWE, or one of a few written equivalents (CWE-23 for CWE-22, CWE-916 for CWE-328…). A rule declaring
  CWE-327 does not report a weak hash (CWE-328), as on the Benchmark's own scorecard.
- **A listed flaw is detected** when a finding stands in its file within three lines of the place listed and,
  for source analysis, declares its weakness. A package is detected when grype reports it at exactly the
  pinned version.
- **Nothing is skipped**: a project that cannot be fetched, a commit other than the pinned one, a truth whose
  digest moved, a step that came back absent — the measurement fails, and the release with it.

The tool, the pinned projects and the two lists live in
[`vectispire-rust/precision/`](https://github.com/asmolabs/vectispire/blob/main/vectispire-rust/precision/README.md).
Rerun it with a Docker daemon:

```sh
cd vectispire-rust
cargo run --release -p vectispire-scanning --bin vectispire-precision -- --out precision/out
```

The numbers will move a little from one run to the next for the dependencies: grype's vulnerability database
changes every day. The source analysis and secrets figures move only with the scanners and the rules.
