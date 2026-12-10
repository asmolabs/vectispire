# How fast a vulnerable dependency is replaced — the Rust implementation

*Version française : [`docs/fr/DEPENDENCY_UPDATES.fr.md`](../fr/DEPENDENCY_UPDATES.fr.md).*

The Rust implementation in [`vectispire-rust/`](../../vectispire-rust/) is two binaries — the control
plane and the agent — and the interface compiled to WebAssembly. Each carries some three hundred crates
written by other people. This page says how a weakness in one of them is found, and **how long it may stay
shipped once it is known**: the time frames OWASP ASVS 5.0 asks a project to write down (V15.1.1) and to
keep (V15.2.1).

## What is checked, and where

| What | Read from | Checked by |
|---|---|---|
| Every crate the workspace resolves, at its exact version | `vectispire-rust/Cargo.lock`, committed | every build (`--locked`): a resolution that moved fails |
| Published advisories (RustSec), yanked and unmaintained crates, licences, sources, crates banned from a layer (`sqlx` outside storage) | `Cargo.lock` against the RustSec database of the day | `cargo deny check` (`vectispire-rust/deny.toml`), the `checks` job of `.github/workflows/rust.yml`, on every push and pull request |
| The inventory of what ships (V15.1.2) | the control plane and the agent for `x86_64-unknown-linux-gnu`, the interface for `wasm32-unknown-unknown`, build-time dependencies aside | `cargo cyclonedx` at the version `vectispire-rust/security/tools.txt` pins, the same job: three CycloneDX 1.5 SBOMs kept 30 days as the `rust-sbom` artifact; one listing no component fails |
| Vulnerabilities with a fix in what ships, from GitHub's advisories and the NVD as well as RustSec | the three SBOMs | Grype, pinned by digest to the one the agent audits targets with (`vectispire_agent::scanning::images::GRYPE`), job `vulnerabilities` of the same workflow: the whole table printed, the job failed on a fixable high or critical |

`cargo deny` fails the job on any advisory not accepted in `deny.toml`, so an advisory published against a
crate already shipped turns the next run red wherever it runs: there is no state in which a known advisory
is green without a written decision. Grype fails only on a fixable high or critical; a medium or a low it
alone reports is in its table, for whoever reads it. Java's side is held by Grype on its own SBOMs
([`ci.yml`](../../.github/workflows/ci.yml), job `vulnerabilities`) and is not this page's subject.

## Time frames

The clock starts when the advisory is **published** — the day `cargo deny` first reports it — not when
somebody reads the red run. The severity is the advisory's CVSS score where it has one, otherwise the
RustSec category read with the same words.

| Advisory | Fixed version exists | Replaced on the branch that ships within | Otherwise |
|---|---|---|---|
| Critical (CVSS ≥ 9.0), or exploited in the wild | yes | **7 days** | a release is cut for it, not waited for |
| High (7.0 – 8.9) | yes | **30 days** | |
| Medium (4.0 – 6.9) | yes | **90 days** | |
| Low (< 4.0), informational | yes | the next dependency update, at most **180 days** | |
| any | no | — | an entry in `deny.toml`'s `ignore`, with the reason the weakness does not reach Vectispire **and** the date it is read again — at most 90 days later; no reason, no entry |
| Unmaintained (RustSec `unmaintained`) | — | replaced within **180 days** | the same written entry, reviewed every 90 days |
| Yanked version | — | moved off at the next build that touches `Cargo.lock`, at most **30 days** | |

An accepted advisory is a decision recorded beside the code, never a silenced check. `deny.toml` ignores
none today: the last one, `RUSTSEC-2023-0071` (`rsa`, through `sqlx-mysql`), first seen 2026-12-05, was
closed on 2026-12-10 by moving to sqlx 0.9, whose MySQL driver is on rsa 0.10, the fixed version.

**Duplicate versions are refused too** (`multiple-versions = "deny"`): a second version of a crate is a
second body of code to audit. An exception is a `skip` entry in `deny.toml` naming the version and the
dependency that holds it there, removed once that dependency moves.

**Outside an advisory**, dependencies move at least **once a quarter** (`cargo update` within the
semver ranges `Cargo.toml` declares, the whole suite and the four database servers green before merge), and
a major version is taken when its predecessor stops receiving security fixes. A crate is added only with the
reason it is needed, its licence and its maintenance written beside it in `Cargo.toml`
(`vectispire-rust/ARCHITECTURE.md`, "OWASP, as a design constraint").

## Not covered yet

- **Dependabot does not watch the Rust tree**: `.github/dependabot.yml` is read from the default branch, and
  the Rust implementation lives on its own branch. Until it is merged, `cargo deny` in `rust.yml`, run on every
  push and pull request, is what finds an advisory; a `cargo` entry joins `dependabot.yml` with the merge.
- **No scheduled run**: a quiet branch is checked when it is pushed to. The nightly that runs `cargo deny`
  against an unchanged `Cargo.lock` comes with the merge too.
- **Never run yet**: nothing of the Rust branch has been pushed, so `rust.yml` has not run; `cargo deny` and
  Grype on the three SBOMs were run by hand.
- **Nothing counts the days of a medium or a low that only Grype reports**, nor checks that the quarterly
  update happened.
