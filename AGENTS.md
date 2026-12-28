# Agents

Vectispire 2.0.0 is a **Rust 2024 (Axum 0.8 / `sqlx` 0.9)** control plane and **Dioxus 0.7 (WASM)** interface in
[`vectispire-rust/`](vectispire-rust/). They share [`vectispire-contracts`](vectispire-rust/crates/vectispire-contracts/)
and talk over HTTP.

Read [`vectispire-rust/ARCHITECTURE.md`](vectispire-rust/ARCHITECTURE.md) before working there. It carries the
fourteen-crate graph, the guarantees enforced at compile time and by integration suites, and the differences
with the archived Java 1.0 line.

## The stack

| | |
|---|---|
| Control plane | Rust edition 2024 (`1.99.1`, pinned by `vectispire-rust/rust-toolchain.toml`), Axum 0.8, `sqlx` 0.9 (`vectispire-rust/`) — see [`vectispire-rust/ARCHITECTURE.md`](vectispire-rust/ARCHITECTURE.md) |
| Interface | Dioxus 0.7 (`wasm32-unknown-unknown`), `vectispire-rust/crates/vectispire-ui/` |
| Agent & Verifier | `vectispire-agent` (no storage/DB dependency in its crate graph) & `vectispire-verify` (offline verifier) |
| Database | MySQL 8.4 LTS & 9.x and PostgreSQL 17 & 19, native SQL migrations `V1`–`V19` (`crates/vectispire-storage/schema/`). Four-engine campaign: `vectispire-rust/scripts/test-databases.sh <engine>` |

```bash
cd vectispire-rust
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
scripts/test-databases.sh mysql                      # mysql | mysql84 | postgres17 | postgres19 | cross
```

**GitHub is the forge.** The repository is `asmolabs/vectispire`; the pipeline that runs is
[`.github/workflows/`](.github/workflows/) — `rust.yml`, `zap-rust.yml`, `precision.yml`, `release-rust.yml`, and
`docs.yml`, which builds the user guide on `main` and pull requests and publishes it to
GitHub Pages from a `v2.*` tag only (the `github-pages` environment must allow those tags). [`.github/dependabot.yml`](.github/dependabot.yml) proposes weekly,
grouped updates as pull requests against `main` — `github-actions`, `cargo` (`/vectispire-rust`), `npm` (`/vectispire-rust/e2e`), `pip` (`/ci/docs`, never MkDocs 2), `docker`, and `docker-compose`.

Do not read the retirement of `.gitlab-ci.yml` as GitLab leaving the product. [`ci/gitlab/vectispire-gate.gitlab-ci.yml`](ci/gitlab/vectispire-gate.gitlab-ci.yml)
is a template we ship for *other people's* pipelines, GitLab tickets are a tracker integration and
SARIF is exported for GitLab among others.

Workflows from before the GitHub port are archived under
[`docs/analysis/attic/github-workflows/`](docs/analysis/attic/github-workflows/).

**Vectispire 2.0.0 is the sole implementation on `main`** (promoted from `rust-2` at 2.0.0-rc.2; the Java 1.0 line is preserved on `java-1`) — the Java 1.0 / Angular 22 tree has
been removed from this branch, while `vectispire migrate` converts a legacy Java 1.0 (V106) database whole
using the frozen migrations under `vectispire-rust/crates/vectispire-storage/java-flyway/`. Read
[`vectispire-rust/ARCHITECTURE.md`](vectispire-rust/ARCHITECTURE.md) before working there: the crate
graph, the contracts, and why.

- **Contracts of its own from 2.0.0** (decided 08/12/2026). The Rust agent replaces the Java one at the
  switch, so the agent protocol is Rust's, versioned from 2.0.0; the CI/CD API may evolve, each change
  recorded as a difference with Java, with `contracts/openapi.json` compared with the last `v2.*` tag
  (`scripts/api-compat.sh`); the data a migration carries is **converted, never lost** — every triage stays
  on its issue, every account keeps its access.
- **Its own schema**, hand-written SQL under `crates/vectispire-storage/schema/` — `common/` with type
  placeholders, `{mysql,postgresql}/` where the structure diverges — on **four engines**: MySQL 9.x and
  8.4, PostgreSQL 17 and 19, the campaign running all four (`scripts/test-databases.sh <engine>`, one after
  the other, each with its own `VECTISPIRE_TEST_RUN`).
- **Fourteen crates**: `kernel` (the vocabulary under everything), `contracts` (the wire types the Dioxus
  interface builds — the domain is not in its wasm graph), the domain in four area crates
  (`domain-platform` → `domain-findings` → `domain-assessment` → `domain-delivery`, each depending only on
  those below, re-exported by `vectispire-domain`), `storage` (sqlx), `server` (axum), `scanning`,
  `agent`, `crypto`, `verify` (the offline verifier) and `ui` (Dioxus 0.7, wasm). As with Java, the agent
  holds no database driver: `vectispire-agent` does not depend on the storage, and the build graph is the
  proof.
- **Its own pipeline**: [`rust.yml`](.github/workflows/rust.yml) on every push to `main` (fmt, clippy
  host and wasm, tests, the four-engine campaign, Vault, ClamAV, Docker, k3s, the browser suite and the
  wasm budget, coverage floors, `cargo deny` and the advisories, gitleaks, the images started, a restore,
  the previous release's agent against this control plane, the upgrade drill from the previous schema,
  API compatibility), [`zap-rust.yml`](.github/workflows/zap-rust.yml) nightly — OWASP
  ZAP passive and active, signed in, and the cross-account check — [`precision.yml`](.github/workflows/precision.yml),
  and [`release-rust.yml`](.github/workflows/release-rust.yml), which signs a `v2.*` release and never
  moves `latest`. Documented in [`docs/en/CI_RUST.md`](docs/en/CI_RUST.md) and its French twin.
- **OWASP ASVS level 2**, every control with its mechanism and its test, in the register the
  [`owasp-asvs`](.claude/skills/owasp-asvs/SKILL.md) skill keeps and `scripts/check-asvs-published.py`
  holds equal to the published one.
- **Its progress** is in [`vectispire-rust/DASHBOARD.md`](vectispire-rust/DASHBOARD.md)
  (`scripts/dashboard.py --record`).

The Rust tree holds these architectural guarantees in the crate graph and the type system; its full
rules are in [`vectispire-rust/ARCHITECTURE.md`](vectispire-rust/ARCHITECTURE.md) and the
[`rust-rewriter`](.claude/agents/rust-rewriter.md) agent:

- **Crate boundaries enforced by `cargo-deny` (`deny.toml`) and integration proofs** — `vectispire-storage`
  is the only crate depending on `sqlx`, `vectispire-domain-*` form an acyclic 4-band DAG (`area_graph.rs`
  and `module_graph.rs`), and `vectispire-ui` depends only on `vectispire-contracts` + `vectispire-kernel`.
  All outbound HTTP/DNS calls go through `OutboundGuard` + `PinnedSender`.
- **The agent's isolation is a compile-time property of the build graph** — `vectispire-agent` has zero
  dependency on `vectispire-storage` or any database driver (`isolation.rs`), so it never needs
  `ENCRYPTION_KEY` ([decision 0003](docs/architecture/en/decisions/0003-long-polling-for-agents.md)).
- **The agent contract is a range (`OLDEST_SERVED..=CURRENT`)** ([0043](docs/architecture/en/decisions/0043-what-1-0-promises.md) §2),
  verified by `previous-agent.sh` against the newest `v2.*` release.
- **Role extractors are not object authorization**: every target-scoped route resolves its caller's
  `Visibility` and answers **404, never 403**. A new one takes its caller as `Scoped<R>` (the visibility
  resolved by the extractor); `every_target_route_resolves_visibility` reads that from the router's types:
  every such route takes `Scoped`, or is named in `INSTALLATION_WIDE` with its reason — there is no other list.
- **A route does not reach the storage**: a handler is extract → service → map, the decision in the domain
  with its unit tests. `tests/layering.rs` refuses `vectispire_storage` in `src/routes/`, and no file is
  excused: there is no list to add one to.
- **Anything entering `Issue::fingerprint` is a data contract**: changing a rule id or path normalization
  silently recreates issues and loses triage across every target.
- **An analyzer that fails returns `None`, never `[]`** ([0007](docs/architecture/en/decisions/0007-none-is-not-an-empty-list.md)).
- **Native SQL schema migrations (`V1`–`V19`) under `crates/vectispire-storage/schema/`** are the single
  authority — parity checked across MySQL 8.4/9.x and PostgreSQL 17/19 by the four-engine campaign.


## Agents and skills

Two agents and four skills live in [`.claude/`](.claude/), tracked with the code so the rules they
carry move with it:

| | Use it for |
|---|---|
| [`rust-rewriter`](.claude/agents/rust-rewriter.md) | any change to the Rust implementation in `vectispire-rust/` (Vectispire 2.0.0, branch `rust-2`) — idiomatic Rust, fourteen crates, MySQL and PostgreSQL, the Dioxus 0.7 interface, contracts of its own from 2.0.0 and Java's data converted, never lost, OWASP ASVS level 2 |
| [`security-reviewer`](.claude/agents/security-reviewer.md) | a read-only review of one security area or of a diff |
| [`quality-gate`](.claude/skills/quality-gate/SKILL.md) | the checks a change passes before it is committed and pushed, and the CI verification flow |
| [`security-audit`](.claude/skills/security-audit/SKILL.md) | a four-area review in parallel, verified and deduplicated into one ranked report |
| [`rust-implement-module`](.claude/skills/rust-implement-module/SKILL.md) | implementing one module or screen in `vectispire-rust/`, end to end — the 2.0.0 contracts kept or deliberately changed, screen routes redesigned, idiomatic Rust |
| [`owasp-asvs`](.claude/skills/owasp-asvs/SKILL.md) | the OWASP ASVS / Top 10 checklist a change to `vectispire-rust/` passes, each control with its mechanism and test |

Each carries the defects already made here, so that the next change does not make them again. When a
new class of defect is found, add it to the agent or skill that should have caught it.

**Whatever tool reads this file.** The agents' front matter (`tools`, `model`) is Claude Code's; the
skills follow the Agent Skills format, which other tools read in part. Their text is plain Markdown: an
assistant that does not load them reads [`rust-rewriter`](.claude/agents/rust-rewriter.md) before
changing `vectispire-rust/`, [`quality-gate`](.claude/skills/quality-gate/SKILL.md) before a commit, and
[`owasp-asvs`](.claude/skills/owasp-asvs/SKILL.md) before touching a route, a credential or a deployment.
The rules that cost the most when missed, from those files:

- **Before committing**: `cargo fmt`, clippy **with every feature `rust.yml` passes** (the plain run
  does not lint the integration suites), the tests, the database campaign on the engines a change touches,
  `register.py --check`, the doc checks. A green that was not read is not a green.
- **Authorization**: a route naming a target takes its caller as `Scoped<R>` and answers 404, never 403;
  a route does not name `vectispire_storage` (`tests/layering.rs`); a list is narrowed by visibility in
  the statement, before paging.
- **Storage**: statement text is a `&'static str` or a `SqlText`, every value bound; an empty `in (…)` is
  guarded; a migration file is written in one commit and never edited.
- **Governance**: a gesture's audit entry is committed with it; four-eyes independence is checked both
  ways (one person with two accounts is one pair of eyes); a gesture that withdraws trust revokes sessions
  and API keys alike.
- **Integrity**: what is signed is read from evidence, never a constant, and `vectispire-verify` knows
  every signed document, reading an archive by both its indexes.
- **The published contract** is typed — integer ids, enums, typed responses — before a `v2.*` tag freezes
  it; the workspace version is the tag, suffix included; compose and Helm run that version.
- **`done` in the ASVS register means done in the configuration the project ships**, with a test named as
  its proof.
- **Screens**: checked at 1280 px and 375 px in both languages — no page scrolling sideways, no name cut
  without its whole text on hover, a dash where nothing was computed.

## Writing code here

**Comments explain why, not what.** This codebase's comments carry the reasoning — the
defect that motivated a guard, the alternative that was tried and failed, the cost being
accepted. Match that: a comment that restates the line below it is noise, a comment naming
the consequence of getting it wrong is why the next person does not break it.

**A guarantee that is not executed is not a guarantee.** Concurrency, dialect behaviour and
schema agreement are checked against real MySQL and PostgreSQL servers by `test-databases.sh`,
and wiring is exercised end-to-end in integration tests and image/composition drills (`maintenance.rs`,
`previous-agent.sh`, `upgrade-drill.sh`, `restore-drill.sh`). Do not replace a running check with a stub.

**Never skip silently.** There is no "skip if the database is missing" guard in the
integration suite, deliberately: a suite that skips itself reports green without checking
anything.

**Documentation stays in sync across languages.** Whenever regulatory frameworks, security
roles, VEX/CSAF formats, triage workflows, or API contracts evolve, update both `docs/fr/` and
`docs/en/` simultaneously. A feature without documentation is invisible to auditors and teams.

**No AI `Co-authored-by:` trailers.** The use of Claude and Gemini is disclosed once in `README.md`,
`README.fr.md` and `CONTRIBUTING.md`, not in commit trailers. Do not rewrite published history to
strip earlier trailers (`.gitleaksignore` pins commit SHAs and `v2.0.0-rc.1` is signed against its
SHA). `.githooks/commit-msg` refuses new AI `Co-authored-by:` trailers.

