# How the golden values are obtained

Each `*.java` here is a driver, run **by hand, on demand**, that computes values on the JVM so that a Rust test
holds Rust to what Java computed — never to a re-reading of the formula.

## Golden files: JSONL written by the driver

A converted driver **writes** its values itself, through `Jsonl.java`, into the crate's `tests/golden/`:
one JSON object per line, one case per line, every field named —

```
{"id":"sweep-050/encrypted-audit-mirror","posture":{"totalTargets":7,…},"platform":"encrypted-audit-mirror","documentSha256":"…","targetScores":{"average":26,"status":"NON_COMPLIANT"}}
```

- `id` first: stable, readable, unique in the file (a fixed case is named for what it shows, a seeded one
  `seeded-000`…); a failure names it.
- then the inputs and the expected outputs, by name. A JSON document the JVM wrote (a scorecard, an assessment,
  a plugin manifest) is embedded as it is (`Jsonl.raw`), and the test reads its exact text back
  (`golden::Line::raw`) to compare it byte for byte.
- strings keep their printable characters; a control, format or separator character is escaped (`\u001f`,
  ` `), so nothing in a line is invisible.

The Rust test loads the file with `include_str!`, deserializes each line into a
`#[derive(Deserialize)] #[serde(deny_unknown_fields)]` struct and runs every case through `golden::run`
(`crates/<crate>/tests/golden/mod.rs`): each comparison goes into `Diffs`, every case runs, and the test fails
once at the end listing each case that diverged with its fields and both values. Each test pins its number of
cases, so a truncated file fails.

**Regenerate, never edit.** Run the driver from `vectispire-rust/` or from the repository's root:

```bash
java -Duser.language=en -Duser.country=US vectispire-rust/parity/Scorecards.java
git diff -- vectispire-rust/crates/*/tests/golden/   # what moved, case by case
```

It rewrites its files whole. A difference in `git diff` after a regeneration is either the driver that moved or
a value that was wrong; say which in the change. One value moves on every run by design: the `many` case of
`rule_coverage.jsonl` (`Maintenance.java`), whose sentence lists the ecosystems in the order a JVM start salts —
the test compares its members, not its order.

`Jsonl.java` is not a driver: the JDK's source launcher compiles it on demand (JEP 458), so
`java parity/<Driver>.java` still needs nothing but a JDK 25.

| Driver | Golden files (`crates/vectispire-domain/tests/golden/`) | Test |
|---|---|---|
| `Scorecards.java` | `scorecards.jsonl` | `java_parity_scorecards.rs` |
| `Compliance.java` | `compliance_{identifiers,platforms,assessments,documents,mttr}.jsonl` | `java_parity_compliance.rs` |
| `Golden.java` | `fingerprints`, `audit_hashes`, `instant_strings`, `short_names`, `scrubbed_reasons`, `repository_urls`, `normalized_hosts`, `has_host`, `allowlists`, `allowlist_decisions`, `allowlist_reserved`, `reserved_endpoints`, `ip_classes`, `guard_urls`, `guard_endpoints`, `guard_reserved`, `allowlist_guard` | `java_parity.rs` |
| `Plugins.java` | `plugin_manifests.jsonl` | `java_parity.rs` |
| `Artifacts.java` | `scan_durations`, `sbom_numbers`, `detected_languages`, `examined_types`, `failure_summaries`, `downgrades` | `java_parity.rs` |
| `SbomRules.java` | `licence_blocklists`, `licence_matches`, `distribution_ids`, `purls`, `versions`, `lifecycle_dates`, `product_names` | `java_parity.rs` |
| `Tickets.java` | `ticket_references`, `github_projects`, `epss_lines` | `java_parity_tickets.rs` |
| `Oidc.java` | `oidc_names`, `oidc_same_names`, `oidc_second_factors`, `return_paths` | `java_parity_oidc.rs` |
| `Maintenance.java` | `rule_coverage`, `sla_breaches`, `retention_candidates`, `retention_policies`, `evidence_cutoffs` | `java_parity_maintenance.rs` |

`Golden.java` still prints the sealing and attestation lines (`SEALED`, `SEALED_CREDENTIAL`, `ATTESTATION`) and
`Oidc.java` the `client_secret_basic` headers and the nonces, for `vectispire-crypto`'s and the server's tests,
which hold them pasted.

## Drivers not converted yet: values pasted

The other drivers still print Rust items that were pasted into a test (`tests/java_parity*.rs`, the agent's
`tests/fixtures/`, …) with a comment saying which driver wrote them. Converting one is the procedure above:
the driver writes JSONL, a temporary test proves the old constants and the new file hold the same cases and
values, the test becomes a loader and its assertions.

## What runs them

**Nothing builds or tests with the drivers.** No `build.rs` or test reads `parity/` or `vectispire-java/`, and
`.github/workflows/rust.yml` removes `vectispire-java/` before building and testing (`checks`, `databases`). The
values are in the tests' `golden/` files (or pasted); the drivers are how they were obtained.

Two kinds:

- **JDK only** (`Golden.java` and those whose header shows `java parity/<Name>.java` with no classpath):
  they still run with nothing but a JDK 25.
- **Against Java's sources and jars** (`Reports.java`, `Scanners.java`, `Cosign.java`, `Mail.java`,
  `ScanPods.java`, … — their header names the `-cp`/`-sourcepath`): they read
  `vectispire-java/` and `~/.m2`. Once `vectispire-java/` is deleted, run them from a checkout of the
  last Java commit (Java 1.0 final, e.g. `git worktree add <dir> v1.0.0`) — never by copying Java's
  sources back into this tree.

A new parity value for a contract Java fixed (the fingerprint, the audit chain, a stored spelling) is
obtained the same way: a JDK-only driver if it can be, otherwise one run against that checkout, writing JSONL.
