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
| `checks` | formatting, clippy with every warning an error, the build of every target, the tests that need no database, `cargo deny`, ASVS register verification (`python3 vectispire-rust/security/asvs/register.py --check` and `python3 scripts/check-asvs-published.py`), and the three CycloneDX SBOMs |
| `vulnerabilities` | Grype over those SBOMs, the same Grype the agent audits targets with |
| `browser` | wasm32 browser clippy (`cargo clippy -p vectispire-ui --target wasm32-unknown-unknown --features web --locked -- -D warnings`), the interface built for the browser with dx and precompressed (`.br`, `.gz` beside each file, which the control plane serves to a browser that accepts them), the module held to two size budgets — raw and brotli, what a visitor downloads —, then the browser suite (axe-core included) |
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

**A release's tag is its workspace version, suffix included.** `release-rust.yml` refuses `v2.0.0-rc.1` on a tree
whose `Cargo.toml` says `2.0.0`, and the reverse: a candidate reporting the final version could not be told from
it in a log, a SIEM event, an agent's announcement or a transparency file. Between two candidates, `rust-2`
carries the next one's version (`2.0.0-rc.1`, then `2.0.0-rc.2`…), and the final release sets `2.0.0`.

## DAST (OWASP ZAP)

**An automated dynamic scan of the running control plane**, its own workflow,
[`.github/workflows/zap-rust.yml`](../../.github/workflows/zap-rust.yml), running
[`vectispire-rust/scripts/zap-scan.sh`](../../vectispire-rust/scripts/zap-scan.sh) — Java's nightly `zap`
(`scripts/zap-baseline.sh`) carried, and extended with the active half Java leaves out:

1. this commit's image on a fresh MySQL 9.4, on a Docker network made `--internal`: nothing the scan injects can
   make the server reach outside it;
2. accounts of seven roles (superuser, administrator, CISO, security champion, two ordinary accounts, auditor, audit
   log reader), signed in as people do — the given password changed, a second factor enrolled where the role needs
   one —, two estates each granted to one ordinary account only, `target_visibility` set to `assigned`, issues
   imported on both through an integration key ([`zap/provision.py`](../../vectispire-rust/zap/provision.py));
3. **the cross-account check**: every GET route of the contract that names a repository, an image, an issue or a
   scan, asked by the owner (it must answer 2xx: the route is real), by the other account on the owner's target,
   and by the other account on an id that exists nowhere. The last two must answer the same status, and neither
   2xx — a target granted to someone else is indistinguishable from an absent one. ZAP's access-control add-on
   would need a second, hand-written copy of the authorization model; this asks the server's own;
4. ZAP, driven through its API ([`zap/scan.py`](../../vectispire-rust/zap/scan.py)) with the administrator's
   session: **passive** over every operation of the contract (all methods, generated values) and the interface,
   spidered by a headless browser since its screens exist only once the WebAssembly runs; then **active** over
   `/api/v1` — path traversal, file inclusion, SQL injection (generic, MySQL and PostgreSQL time-based), reflected
   and stored XSS, CRLF, server-side include, code, OS command (and time-based), XPath, XXE, template injection,
   external redirect, buffer overflow, format string, parameter tampering, `.env` and hidden files, cloud metadata,
   Spring actuator — injected into the query, the body (JSON included) and the path's segments, where this API's
   ids are;
5. the session asked whether it survived; then the verdict ([`zap/gate.py`](../../vectispire-rust/zap/gate.py),
   its own tests in `zap/test_gate.py`).

**What fails it**: a medium or high alert not listed with its reason in
[`zap/accepted-alerts.txt`](../../vectispire-rust/zap/accepted-alerts.txt) for that path — an acceptance names the
paths its reason covers, so the same alert anywhere else is new —; a run that saw too little (fewer interface URLs,
API URLs, 2xx answers or attacks than the floors in `gate.py`): a session the server refused gives a report with
fewer alerts, which reads as better; an active scan that reached its budget; a scanning session that did not
survive; one account reading another's target, or telling it from an absent one. A rule ZAP cut short at its own
time limit is a warning naming it.

**Reading its low alerts.** They are printed and published, never gated. The release's report usually carries
"Cross Site Scripting Weakness (Persistent in JSON Response)" on a few reads — `/projects`, `/audit-log`, `/asvs`:
ZAP stored `<script>alert(1);</script>` as a name and read it back unchanged. That is the intended answer. The API
returns what was typed, as JSON, with `nosniff` and a `Content-Security-Policy` that runs no inline script; escaping
belongs to whoever displays it. The interface places it as text and uses `dangerous_inner_html` nowhere, which
`vectispire-ui`'s `tests/render_integrations.rs` holds. The same alert at medium or high would mean an HTML answer,
and would fail the run.

**Left out, on purpose, and what holds it instead.** The operations that would end the scan's own session — sign
out, password change, second-factor enrolment, session revocation, an account's second factor reset — are taken out
of the contract before the import (ZAP's import does not honour its own exclusions); the Rust suite holds them
(`tests/sessions.rs`, `tests/access.rs`). The agent protocol, SCIM and the metrics scrape read another credential,
so they are sent without the session: a session there is a refused credential, and the bearer ceiling locks the
client out. The sign-in throttle's ceiling is raised for the run, so that the injections into `/auth/login` reach
the code behind it; the throttle itself is the suite's. Four-eyes is switched off while the fixture's accounts are
made, and back on before anything is scanned. DOM XSS, Log4Shell and the out-of-band rules are not run: the first
drives a browser per parameter against an interface that renders no server HTML, the others need a callback
server the scan's network cannot reach. **Path traversal runs at a HIGH alert threshold**, the other rules at
MEDIUM: the threshold turns off one of its checks and no other — check 5, which puts the URL's own last segment in
a parameter and reports, at Low confidence and with no evidence, any 200 whose body does not say "error". This
API echoes the ids it is given, so that check raised on four write routes in two runs, moving with the fixture's
ids. Checks 1 to 4, which look for a file's content in the answer (`root:.:0:0`, `[drivers]`, a directory
listing, Tomcat's `</web-app>`), keep running. What is no longer seen: a traversal that shows only as an answer
without file content — which that check could not tell from an echo anyway.

**Budget**: the active scan is capped at 120 minutes (`ZAP_ACTIVE_MINUTES`), each rule at 20
(`ZAP_RULE_MINUTES`); the job at 150. Measured on 14/12/2026 on a laptop (Docker on Apple
silicon): about 480,000 attacks in 15 minutes, every rule complete, 18 to 19 minutes for the whole script once the
image is built; the budget leaves a slower runner eight times that.

**It is not a penetration test.** It finds what its rules look for, knows none of Vectispire's business rules
— triage, four-eyes, the gate, the audit chain —, chains nothing and guesses nothing. The independent test by
people stays open ([control description](../../docs-site/guide/control-description.md)).

**When it runs.** Nightly at 01:43 UTC and by hand — **from the default branch only**, GitHub's rule for
`schedule` and `workflow_dispatch`: until the Rust tree and this file are on `main`, neither fires. Until then the
push trigger is the one that runs: a push to `rust-2` that changes the scan itself, the contract, the response
headers or the Dockerfile. Reports (HTML, JSON, the alerts, what the scan saw, the cross-account log) are the job's
artifact, kept 30 days. `release-rust.yml` runs the same scan on the tag's tree and attaches the signed report to
the release.

```bash
docker build -f vectispire-rust/Dockerfile -t vectispire-rust:zap .
REPORT_DIR=./zap-report vectispire-rust/scripts/zap-scan.sh vectispire-rust:zap
```

## Coverage

The `coverage` job instruments one build with
[cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov) (version from `tools.txt`, over the toolchain's
`llvm-tools` component), runs `cargo test --workspace`, then `scripts/test-databases.sh mysql`, and reports
what they executed:

- the HTML report and the JSON summary, as the `rust-coverage` artefact, kept 30 days;
- a table per crate (lines, covered lines, lines and functions as a percentage) in the job's summary,
  written by [`scripts/coverage-summary.py`](../../vectispire-rust/scripts/coverage-summary.py).

Test sources (`tests/`, `tests.rs`) are left out of the figures. A failing test fails the job.

### Floors that only rise

[`coverage-floors.txt`](../../vectispire-rust/coverage-floors.txt) holds one floor per crate, the line
coverage that crate may not fall below — `vectispire-ui 42.0`, one line each. The job fails when:

- a crate's measured line coverage is below its floor;
- a measured crate has no floor (a new crate brings its floor in the commit that adds it);
- a floor names a crate that was not measured (a crate renamed or removed takes its floor with it).

Code outside the crates (`other`) carries no floor. The floors were set on 14/12/2026 from a full local
measurement, each about a point below the measured figure, so that the noise of one run does not fail a
pull request.

**A floor only rises.** Raising one is a one-line commit: the new figure, nothing else. Before the
measurement, the job compares the file with the base of the pull request (or the commit before the push)
with `coverage-summary.py --previous`, and fails when:

- a floor went down without a comment `# lowered: <why>` on its line — and a reason copied from the
  previous version does not count, so each lowering states its own;
- a crate's floor disappeared without a line `# retired: <crate> <why>`.

The same step runs the script's own tests (`scripts/test_coverage_floors.py`). A base commit the checkout
cannot find fails the step rather than skipping the comparison.

The same measurement on a machine, from `vectispire-rust/`:

```bash
security/install-tools.sh cargo-llvm-cov && export PATH="$(security/install-tools.sh --bin):$PATH"
rustup component add llvm-tools-preview
eval "$(cargo llvm-cov show-env --sh)"
cargo llvm-cov clean --workspace
cargo test --workspace
scripts/test-databases.sh mysql
cargo llvm-cov report --ignore-filename-regex '/(tests|benches|examples)/|/tests\.rs$' --json --summary-only --output-path coverage/summary.json
python3 scripts/coverage-summary.py coverage/summary.json --floors coverage-floors.txt
# whether coverage-floors.txt only rose since rust-2
git show rust-2:vectispire-rust/coverage-floors.txt > /tmp/floors-before.txt
python3 scripts/coverage-summary.py --floors coverage-floors.txt --previous /tmp/floors-before.txt
```

The instrumented build is a target directory of its own, in addition to the usual one. Check the free disk
space before running it.
