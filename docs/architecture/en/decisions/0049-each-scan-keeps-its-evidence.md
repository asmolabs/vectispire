# 0049 — Each scan keeps a signed record of how its scanners ran, with their raw output

**Date:** 2026-12-01 · **Status:** accepted · **Builds on:** [0007](0007-none-is-not-an-empty-list.md), [0016](0016-no-spdx-document.md), [0027](0027-common-migrations-with-type-placeholders.md), [0035](0035-report-plugins.md) §1, [0043](0043-what-1-0-promises.md) §2, [0045](0045-on-a-cluster-without-docker-agents-run-each-scanner-as-a-pod.md) · **Decider:** Laurent Boucher

> Number 0048 is held by the unmerged Rust-rewrite record (`docs/adr-0048-rust-2-0`); this one takes the next.

## Context

An auditor asked for proof that Syft, Grype, Semgrep and Gitleaks are run correctly, and whether a project
can show the raw data behind its findings. Today it cannot:

- **Only Syft's output is kept raw** — `t_scan.sbom`, served byte for byte by `GET /api/v1/scans/{id}/sbom`
  (0016). Grype, Semgrep and Gitleaks are parsed into findings (`DependencyScanner.findings`,
  `SastScanner.findings`, `SecretsScanner.parse`) and their JSON is dropped; Gitleaks' report file is deleted
  the moment it is read, because it holds every secret in the clear.
- **Nothing records how a scan was made.** `ScannerImages.PINNED` names the digests in source, but an
  operator may override any image with a tag (`withOverrides`), and the scan keeps neither the reference used
  nor the digest the daemon resolved. The Grype database generation, Semgrep's version and rule set, the
  Gitleaks configuration, the commit that was cloned (`GitClone.clone` returns nothing) and each tool's start
  and end are all unknown after the fact. `t_scan` has none of them.
- **The project export deliberately carries none of this** (0035 §1): no secret value, no rule message, no
  source. It answers "what is the state of this project", not "show me how you got there".

An auditor's question is the second one. Answering it from the source code ("the digest is pinned here")
proves what Vectispire *would* run, not what it *did* run on a given day.

## Decision

### 1. Provenance per scan, per tool

The executor (the built-in worker or an agent — both run `ScanRunner`) records, for each scanner it starts:

| Field | Source | Absent when |
|---|---|---|
| tool | `syft`, `grype`, `gitleaks`, `semgrep`, `checkov` | — |
| image reference | what `ScannerImages` (with overrides) named | — |
| image digest | resolved by the runtime: the image's `RepoDigests` from the inspect that `ensureImagePresent` already makes; on Kubernetes (0045) the pod's `containerStatuses[].imageID` | the runtime did not say |
| tool version | the tool's own output — Syft and Grype `descriptor.version`, Semgrep `version` — otherwise the image's `org.opencontainers.image.version` label | neither says; never guessed |
| started, ended, exit code | the runner, around the container | — |
| details | Grype: the database's `built`, `schemaVersion` and checksum from its own `descriptor.db`, plus the generation name `VulnerabilityDatabase` mounted. Semgrep: `rulesHash` of the task's rule set and the sha256 of the rule tree actually placed. Gitleaks: the sha256 of the `gitleaks.toml` passed with `--config` | the tool did not report it |

And for the scan itself: **the commit cloned** (`GitClone.clone` returns the `HEAD` it checked out), or for an
image scan the digest the pull resolved.

Checkov is included: it runs through the same runner, and leaving it out would take more code than keeping it.

### 2. Raw output, kept per scan, compressed and bounded

- Grype, Semgrep, Gitleaks and Checkov keep their JSON, gzip-compressed, with its sha256 and size. Syft's is
  already `t_scan.sbom` and is not stored twice.
- **Bounded at 16 MiB compressed per tool.** Above that the output is **not stored, never cut short** — the
  record keeps its sha256 and size and says why. A truncated JSON document is not evidence of anything.
- **Gitleaks is redacted on the executor, before anything leaves it**, by an allowlist: only `RuleID`,
  `Description`, `File`, `SymlinkFile`, `StartLine`, `EndLine`, `StartColumn`, `EndColumn`, `Entropy`,
  `Tags`, `Fingerprint` survive, and the record lists the fields removed. An allowlist rather than removing
  `Secret` and `Match`, because Gitleaks has already added a field that carries the value (`Line`), and a new
  field must be dropped by default. No hash of the secret is kept: a hash of a short credential is a brute
  force away from the credential.
- **Semgrep is redacted too**: `extra.lines`, `extra.dataflow_trace`, the fixes (`fix`, `fixed_lines`,
  `rendered_fix`) and each metavariable's `abstract_content` are source text, and Semgrep's rules include secret
  detectors. Without this the evidence would carry the secrets Gitleaks' redaction just removed, and source the
  export promises never to carry. The digests of matched code (`fingerprint`, `match_based_id`, `syntactic_id`, a
  metavariable's `md5sum`) go for the reason no hash of a secret is kept, and an error's messages because a syntax
  error quotes the token it met. `extra.message` stays: it is the issue's own text, already shown to everyone who
  sees the target. Checkov's `code_block` is removed everywhere, though `--compact` prints none.
- **A redacted output is re-serialised**, not byte for byte what the tool printed; its record lists the fields
  removed. Grype's, which describes packages and advisories and nothing of the tree's text, is kept as printed. An
  output the redaction cannot parse is not kept at all — neither its bytes nor its digest.
- **The control plane checks before it keeps**: each output is decompressed (bounded) and kept only if it matches
  the sha256 and size the executor declared; values out of range are dropped, never cut short.
- A failed step keeps what it has: a tool that exited non-zero keeps its provenance and its exit code, and its
  raw output if it wrote any. A step that did not run has **no record — absent, not an empty one** (0007).

### 3. One table, beside the scan

`t_scan_evidence`: one row per scan and tool — `scan_id`, `tool`, `image_ref`, `image_digest`,
`tool_version`, `started_at`, `ended_at`, `exit_code`, `details` (JSON text), `raw` (compressed bytes,
nullable), `raw_sha256`, `raw_bytes`, `raw_absent_reason`. `t_scan` gains `scanned_commit` and
`scanned_image_digest` — two columns, so that a commit and an image digest are never read for each other — and
`evidence_reported`, which tells "the executor sent nothing" from "it sent evidence with no tool in it". V105 is
written twice, under `mysql/` and `postgresql/` (0027): its foreign key to `t_scan`, `on delete cascade`, is
structure the placeholders do not spell.

Beside `t_scan` rather than in it: the scan list and every query that loads `ScanEntity` stay as heavy as they
are, and the purge (§5) empties one column of one table.

### 4. A signed evidence bundle, per scan

`GET /api/v1/scans/{id}/evidence` returns a zip:

- `evidence.json` — the scan, its target, the commit, each tool's provenance, and the sha256 of every raw file
  in the zip;
- `evidence.json.sig` — its detached signature by the platform key, exactly as the project export signs
  (`SigningKeyService`), verified with `cosign verify-blob --key /api/v1/crypto/public-key.pub`;
- `raw/syft.json`, `raw/grype.json`, `raw/semgrep.json`, `raw/gitleaks.redacted.json`, `raw/checkov.json` —
  those that exist;
- `VERIFY.txt` — the two commands: `cosign verify-blob`, then `sha256sum` against the digests in the signed
  manifest.

Signing the manifest and listing the files' digests in it covers every file with one signature, the way a
release's checksums file is signed.

**Who:** the roles that may take a project export — write accounts and auditors — on a scan whose target they
see. The target's `Visibility` is resolved like every other scan route; a scan outside it answers **404, never
403**. The platform governor is refused like the export refuses it. An integration key needs the `export` scope.
**Audited** `SCAN_EVIDENCE_EXPORTED` and **signalled** to the SIEM as `VECTI-SEC-041`.

**The provenance alone** — no raw output, no signature — is also served as JSON by
`GET /api/v1/scans/{id}/provenance` to anyone who sees the scan (`read` scope), for the scan screen. It carries
digests, versions and times, nothing a reader of the scan's findings does not already rely on; the raw output,
which names every file with a secret, stays behind the export roles.

An agent older than this decision reports no evidence: the bundle still downloads, with each tool's record
absent and `evidence.json` saying the executor did not report one. Not an empty record, which would say the tool
ran with no version and no image.

### 5. Retention follows the payloads

`RetentionService` already drops `sbom` and `cves` from prunable scans. It drops `t_scan_evidence.raw` from the
same scans in the same pass, and sets `raw_absent_reason` to "removed by retention on …". **Provenance is kept**:
a few hundred bytes per tool, and it is what answers "which version ran on that day" long after the payloads are
gone. Deleting a scan deletes its rows.

The payload window, not the evidence window (`evidence_retention_days`): the raw outputs are the bulky part, of
the same nature as the SBOM they sit beside, and an evidence bundle without the SBOM its Grype output was matched
against would prove less than it appears to. An operator who needs them longer widens the payload window.

### 6. The agent contract

`ScanArtifacts` gains one `Optional<ScanEvidence> evidence`. **Optional on the wire**: an N-1 agent omits it and
is still served (0043 §2), and the compatibility test runs the previous agent against this control plane. The
raw outputs travel base64-encoded inside the result body, whose limit (`vectispire.http.max-body.agent-result`,
256 MB) already bounds them, and §2's 16 MiB cap per tool keeps them well under it.

## Consequences

- An auditor gets, per scan, what ran (digest, version, database, rules, commit) and what it said, and can check
  it offline with the same `cosign` command as the project export.
- Storage grows by roughly the compressed size of four JSON documents per scan — typically tens to a few hundred
  KiB, bounded at 16 MiB per tool — until retention removes it.
- Each scanner gains one inspect call it already makes; Gitleaks and Semgrep gain a redaction pass on the
  executor.
- **The redaction is a security boundary** and is tested as one: a Gitleaks report with a value in every field,
  known and unknown, must leave the executor with no value in it.
- The migration means this ships in a minor, not a patch (0047).

## Rejected

- **Keeping Gitleaks' report whole, encrypted with `ENCRYPTION_KEY`.** It would put every detected secret in
  the database, readable by anyone who holds the key — the thing `SecretFinding` exists to avoid. A secret is to
  be revoked, not archived.
- **Hashing the secret so the auditor can match it.** A hash of a short or structured credential can be
  reversed by search; the Gitleaks fingerprint already identifies the finding.
- **Truncating an oversized output to the cap.** Half a JSON document proves nothing and reads as if it did.
- **Adding the raw outputs to the project export.** The export is a contract read by report plugins (0035) and
  is promised to carry no secret and no source; evidence is per scan and for an auditor.
- **Recording provenance from `ScannerImages` on the control plane.** It says what was configured, not what the
  executor resolved — the difference is exactly what an override or a re-tagged mirror makes.
