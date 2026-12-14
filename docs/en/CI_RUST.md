# The Rust implementation's pipeline

*Version française : [`docs/fr/CI_RUST.fr.md`](../fr/CI_RUST.fr.md).*

The Rust implementation in [`vectispire-rust/`](../../vectispire-rust/) is checked by its own workflow,
[`.github/workflows/rust.yml`](../../.github/workflows/rust.yml), on every push to `rust-2` and on every pull
request that touches the Rust tree. Each `uses:` is pinned to a commit, each image to a digest, and each cargo
tool to the version [`security/tools.txt`](../../vectispire-rust/security/tools.txt) names. Every job runs
with `vectispire-java/` deleted: the Rust tree stands alone. The reasons for each job are in the comment above
it, in the workflow.

## The jobs

| Job | What it runs |
|---|---|
| `secrets` | gitleaks over the pushed history, with the repository's `.gitleaks.toml` |
| `api-compat` | the committed `contracts/openapi.json` against the newest `v2.*` tag, refusing a change that breaks a client unless `contracts/accepted-breaks.txt` gives its reason |
| `checks` | formatting, clippy with every warning an error, the build of every target, the tests that need no database, `cargo deny`, and the three CycloneDX SBOMs |
| `vulnerabilities` | Grype over those SBOMs, the same Grype the agent audits targets with |
| `browser` | the interface built for the browser with dx and precompressed (`.br`, `.gz` beside each file, which the control plane serves to a browser that accepts them), the module held to two size budgets — raw and brotli, what a visitor downloads —, then the browser suite (axe-core included) |
| `databases` | the storage and HTTP suites on MySQL 9.4 and 8.4, PostgreSQL 17 and 19, and a Java database converted from one engine to the other (`scripts/test-databases.sh`) |
| `coverage` | the coverage of the tests without a database and of the suites on MySQL 9.4, per crate — below |
| `kubernetes`, `docker` | the agent's executors against k3s and against a real Docker daemon |
| `vault`, `clamav` | key custody against a real Vault, the antivirus against a real clamd |
| `image` | the two images built and started against a real MySQL |
| `restore`, `upgrade-drill` | a backup restored with its keys; the previous release's data read back by this commit |
| `previous-agent` | the previous release's agent against this commit's control plane |

**Measured precision** has its own workflow, [`.github/workflows/precision.yml`](../../.github/workflows/precision.yml):
the scanners, run by the shipped executor, on OWASP Benchmark, Juice Shop and WebGoat at pinned commits, scored
against their ground truth ([`vectispire-rust/precision/`](../../vectispire-rust/precision/README.md)). Weekly from the
default branch, on the pushes and pull requests that move the scanning crate, the rules or the truth, and by hand;
`release-rust.yml` runs it too and attaches the signed report to the release. A benchmark that cannot be fetched
fails it.

## Coverage

The `coverage` job instruments one build with
[cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov) (version from `tools.txt`, over the toolchain's
`llvm-tools` component), runs `cargo test --workspace`, then `scripts/test-databases.sh mysql`, and reports
what they executed:

- the HTML report and the JSON summary, as the `rust-coverage` artefact, kept 30 days;
- a table per crate (lines, covered lines, lines and functions as a percentage) in the job's summary,
  written by [`scripts/coverage-summary.py`](../../vectispire-rust/scripts/coverage-summary.py).

Test sources (`tests/`, `tests.rs`) are left out of the figures. **No percentage fails the job.** A threshold
set before anything was measured would be a guess. A threshold per crate, which may only rise, will come after
2.0.0, from the first figures. A failing test still fails the job.

The same measurement on a machine, from `vectispire-rust/`:

```bash
security/install-tools.sh cargo-llvm-cov && export PATH="$(security/install-tools.sh --bin):$PATH"
rustup component add llvm-tools-preview
eval "$(cargo llvm-cov show-env --sh)"
cargo llvm-cov clean --workspace
cargo test --workspace
scripts/test-databases.sh mysql
cargo llvm-cov report --ignore-filename-regex '/(tests|benches|examples)/|/tests\.rs$' --json --summary-only --output-path coverage/summary.json
python3 scripts/coverage-summary.py coverage/summary.json
```

The instrumented build is a target directory of its own, in addition to the usual one. Check the free disk
space before running it.
