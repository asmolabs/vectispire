# Auditor's guide: verifying offline

What Vectispire hands you can be checked without Vectispire: no account, no access to the server or its
database, nothing of the installation but its public key. `vectispire-verify` is the command that does it.

It verifies four kinds of document:

| Document | Where it comes from | What is checked |
|---|---|---|
| **A scan's evidence package** | **Download evidence** on a scan, or `GET /api/v1/scans/{id}/evidence` ([Exports](exports.md#scan-evidence)) | `evidence.json`'s signature, then every raw file against the size and SHA-256 it lists; a file it does not list is a failure |
| **A project export** | `GET /api/v1/projects/{id}/export` | `export.json`'s signature |
| **The compliance evidence bundle** | [Compliance](compliance.md#the-evidence-bundle) | the manifest's signature, every section against its size and SHA-256, the detached signatures beside the VEX and SBOM, then the audit log of section 02 as below, against the anchors of section 16 |
| **An audit log** | section `02_immutable_audit_log.jsonl` of the bundle | the hash chain end to end, the first broken link named; with the anchors, its head against the time-stamping authority's tokens |

## Getting the tool

The binary is attached to each release as `vectispire-verify-<version>-linux-<arch>`, with a Sigstore bundle.
Check it before running it — the identity is the release workflow at that tag:

```bash
cosign verify-blob --bundle vectispire-verify-2.0.0-linux-amd64.cosign.bundle \
  --certificate-identity https://github.com/asmolabs/vectispire/.github/workflows/release-rust.yml@refs/tags/v2.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  vectispire-verify-2.0.0-linux-amd64
```

It links no database driver, no HTTP client and no network runtime: it reads the files you name and nothing
else. The same command is in the control plane's image, as `vectispire verify` and as
`/usr/local/bin/vectispire-verify`.

## Getting the key, and pinning it

Every signed document is verified against **the installation's public key, obtained separately** — never
a key handed to you with the document: whoever alters a document replaces that key too. The bundle's
`00_vectispire_public_key.pub` and `VERIFY.txt` are there for convenience; the verifier never reads them.

1. Fetch the key **before** you are given anything to check, from the installation itself, over TLS:
   `GET /api/v1/crypto/public-key.pub` (no account needed).
2. Record its fingerprint through a second channel — the administrator reads it to you, or it is written in
   the audit's terms of reference. `vectispire-verify` prints the key id it verified with; every signed
   manifest states the key id it was signed with (`signing_key_id`).
3. Keep that file, and use it for every document of the engagement.

**After a key rotation**, documents signed before it still verify under the key that signed them:
`GET /api/v1/crypto/public-keys` lists every key the installation has used, with its status, and
`GET /api/v1/crypto/public-keys/<keyId>.pub` serves each one. When the verifier answers that a document
was signed with another key, it names that key's id — fetch that one and pin it the same way.

For the anchors, pin the **time-stamping authority's certificate**, or its CA's, the same way: from the
authority's own publication, not from the installation.

## Running it

```bash
vectispire-verify evidence.zip --key vectispire.pub
vectispire-verify project-export.zip --key vectispire.pub
vectispire-verify evidence-bundle.zip --key vectispire.pub --tsa-cert tsa-ca.pem
vectispire-verify audit.jsonl --anchors anchors.json --tsa-cert tsa-ca.pem
```

| Option | |
|---|---|
| `--key FILE` | the pinned public key (PEM) — required for the three signed documents |
| `--tsa-cert FILE` | the time-stamping authority's certificate or its CA's (PEM); repeatable, and a file may hold several |
| `--anchors FILE` | the anchors document (`GET /api/v1/audit-log/anchors`) beside a bare audit log; the bundle carries its own as section 16 |
| `--kind KIND` | `scan-evidence`, `project-export`, `evidence-bundle` or `audit-log`: refuse anything else as unreadable |
| `--json` | the report as JSON, for a pipeline or a working paper |

Each check is printed with its result, and the last line is the verdict.

| Exit status | Verdict |
|---|---|
| `0` | **VALID** — every signature, digest, link and anchor holds |
| `1` | **INVALID** — something was altered: a signature, a digest, a link or an anchor does not hold, a file was added, or the archive is damaged |
| `2` | **UNREADABLE** — the input is not one of these documents, the key cannot be read, or the key needed was not given |
| `64` | the command line does not parse |

## What the audit chain proves, and what the anchors add

Each audit entry carries the hash of the one before it ([Audit log](../administration/audit-log.md)).
The verifier recomputes every hash, follows every link, and names the **first broken link** — the position
in the file and the entry: an entry changed by one byte, an entry deleted in the middle, or an entry moved
out of its place (the export lists the chain in order, its timestamps strictly increasing).

A chain alone cannot see **its newest entries deleted**, nor a log **rewritten whole** by someone with the
database: what remains is a valid chain. The anchors close that gap. When the installation is configured
with a time-stamping authority (RFC 3161), it periodically sends the chain's head to it and keeps the token
it answers: a signature by a third party, dated by it, over a statement of the head and of how many entries
were chained up to it. For each anchor, the verifier checks:

- the token's signature, by a certificate that chains to the one you pinned, valid on the date it states
  and allowed to time-stamp;
- that the token stamps exactly this anchor's statement, and on the date the anchor states;
- that the head it stamped is still in the log, and that exactly as many entries lead to it.

An anchor that does not hold makes the verdict **INVALID**, and says which — *the head it stamped is no
longer in the log* is newest entries deleted, or the chain rewritten after it. Without `--tsa-cert`, the
anchors are compared with the log but their tokens are reported **unchecked**, and do not make the verdict.

## Limits

- **No revocation check.** A pinned certificate is trusted as pinned; the verifier makes no network call,
  so it cannot ask whether a certificate was revoked since. Check that separately if your terms require it.
- **A bare audit log is not signed.** On its own it proves its own consistency, not its origin: verify it
  inside the signed bundle, or against anchors.
- **An anchor dates the head, not each entry.** Entries written after the last anchor are protected by the
  chain only, until the next anchor — the interval is the installation's choice (one hour by default).
- **A signature proves provenance, not truth**: that this installation produced these bytes, not that the
  scanners were right.
