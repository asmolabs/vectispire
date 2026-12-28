# Auditor's guide: verifying offline

What Vectispire hands you can be checked without Vectispire: no account, no access to the server or its
database, nothing of the installation but its public key. `vectispire-verify` is the command that does it.

It verifies six kinds of document:

| Document | Where it comes from | What is checked |
|---|---|---|
| **A scan's evidence package** | **Download evidence** on a scan, or `GET /api/v1/scans/{id}/evidence` ([Exports](exports.md#scan-evidence)) | `evidence.json`'s signature, then every raw file against the size and SHA-256 it lists; a file it does not list is a failure |
| **A project export** | `GET /api/v1/projects/{id}/export` | `export.json`'s signature |
| **The compliance evidence bundle** | [Compliance](compliance.md#the-evidence-bundle) | the manifest's signature, every section against its size and SHA-256, the detached signatures beside the VEX and SBOM, then the audit log of section 02 as below, against the anchors of section 16 |
| **The audit dossier of a period** | **Audit dossier** below the audit log, or `GET /api/v1/audit-log/dossier.zip` ([Audit log](../administration/audit-log.md#the-audit-dossier-of-a-period)) | `dossier.json`'s signature, then every file against the size and SHA-256 it lists; a file it does not list is a failure. The dossier holds a period's entries only, so the chain is **not** rechecked from it: the report repeats what the signed manifest states of the chain, as the installation's word — verify the evidence bundle for the chain itself |
| **The transparency dossier** | `GET /api/v1/transparency/dossier.zip` — what the installation runs, and the SBOMs of Vectispire's own binaries | `dossier.json`'s signature, then every file against the size and SHA-256 it lists; a file it does not list is a failure |
| **An audit log** | section `02_immutable_audit_log.jsonl` of the bundle | the hash chain end to end, the first broken link named; with the anchors, its head against the time-stamping authority's tokens |

## Getting the tool

The binary is attached to each release as `vectispire-verify-<version>-linux-x86_64`, with a Sigstore bundle (the release is built on x86-64 only).
Check it before running it — the identity is the release workflow at that tag:

```bash
cosign verify-blob --bundle vectispire-verify-2.0.0-linux-x86_64.cosign.bundle \
  --certificate-identity https://github.com/asmolabs/vectispire/.github/workflows/release-rust.yml@refs/tags/v2.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  vectispire-verify-2.0.0-linux-x86_64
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
vectispire-verify vectispire-audit-dossier-2026-01-01-2026-12-31.zip --key vectispire.pub
vectispire-verify vectispire-transparency-2026-12-21.zip --key vectispire.pub
vectispire-verify audit.jsonl --anchors anchors.json --tsa-cert tsa-ca.pem
```

| Option | |
|---|---|
| `--key FILE` | the pinned public key (PEM) — required for every signed document, which is all of them but a bare audit log |
| `--tsa-cert FILE` | the time-stamping authority's certificate or its CA's (PEM); repeatable, and a file may hold several |
| `--anchors FILE` | the anchors document (`GET /api/v1/audit-log/anchors`) beside a bare audit log; the bundle carries its own as section 16 |
| `--kind KIND` | `scan-evidence`, `project-export`, `evidence-bundle`, `audit-dossier`, `transparency-dossier` or `audit-log`: refuse anything else as unreadable |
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

## Verifying Vectispire itself {#verifying-vectispire-itself}

The checks above trust the installation's key. Whether the installation runs the software that was
released — and what that software is made of — is checked against the release itself, signed by GitHub's
keyless signing (Sigstore) under one identity: the workflow `release-rust.yml` at the release's tag. No
long-lived key of ours is involved: a signature under that identity means that this workflow file, run in
this repository for that tag, produced it. Whoever can push a tag and edit the workflow could make one —
which is why the provenance (step 4) names the commit built, for you to compare with the tag's.

| | |
|---|---|
| **Issuer** | `https://token.actions.githubusercontent.com` |
| **Identity, one release** | `https://github.com/asmolabs/vectispire/.github/workflows/release-rust.yml@refs/tags/v2.0.0` |
| **Identity, any 2.x** | `--certificate-identity-regexp '^https://github\.com/asmolabs/vectispire/\.github/workflows/release-rust\.yml@refs/tags/v2\.'` |

A signature by Java's `release.yml` (1.x) does not verify against it, nor the reverse.

### What a release carries

| Artefact | Signed by | Attested |
|---|---|---|
| `ghcr.io/asmolabs/vectispire`, the control plane and interface (linux/amd64) | `cosign sign` on the **digest** | a CycloneDX SBOM (`cosign attest --type cyclonedx`, predicate type `https://cyclonedx.org/bom`); SLSA build provenance (predicate type `https://slsa.dev/provenance/v1`) |
| `ghcr.io/asmolabs/vectispire-agent`, the agent (linux/amd64) | the same | the same |
| `vectispire-<version>-linux-x86_64`, `vectispire-agent-…`, `vectispire-verify-…` (release assets) | a Sigstore bundle each (`<file>.cosign.bundle`) | SLSA build provenance |
| `vectispire-image.cdx.json`, `vectispire-agent-image.cdx.json` — the images' SBOMs, as attested | a Sigstore bundle each | |
| `vectispire-rust-server.cdx.json`, `-agent`, `-verify`, `-ui` — the crates of each binary, from `Cargo.lock` | a Sigstore bundle each | |

The two kinds of SBOM answer different questions. An **image's SBOM** (Syft over the image) lists the Debian
packages and files of the runtime; it does not list the Rust crates compiled into the binaries, which carry
no package metadata. The **binaries' SBOMs** (cargo-cyclonedx over `Cargo.lock`, build-time dependencies
left out) list those crates, with their versions, purls and licences. An inventory of Vectispire is both.

### 1. Take the digest from what runs

Verify the image the installation actually runs, not a tag: a tag moves, a digest names bytes.

```bash
docker inspect --format '{{index .RepoDigests 0}}' <container>          # Docker, Compose
kubectl get pod <pod> -o jsonpath='{.status.containerStatuses[*].imageID}'  # Kubernetes
```

The release notes list both digests. The installation also states the commit it was built from —
`GET /api/v1/build`, and the footer of every screen — which the provenance names too (step 4).

### 2. The image's signature

```bash
IMAGE=ghcr.io/asmolabs/vectispire@sha256:<digest>
cosign verify "$IMAGE" \
  --certificate-identity https://github.com/asmolabs/vectispire/.github/workflows/release-rust.yml@refs/tags/v2.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The same for `ghcr.io/asmolabs/vectispire-agent@sha256:<digest>`, the image of each agent.

### 3. The attested SBOM

```bash
cosign verify-attestation --type cyclonedx "$IMAGE" \
  --certificate-identity https://github.com/asmolabs/vectispire/.github/workflows/release-rust.yml@refs/tags/v2.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  | jq -r '.payload' | base64 -d | jq '.predicate' > vectispire-image.cdx.json

jq '.components | length' vectispire-image.cdx.json                                  # how many components
jq -r '.components[] | "\(.type)\t\(.name)\t\(.version)"' vectispire-image.cdx.json  # what they are
```

The command prints nothing unless the attestation's signature holds for that identity and that digest; the
SBOM then describes exactly the image you verified. The release workflow runs the same command before it
publishes anything.

### 4. The build provenance

The provenance says which workflow, at which commit and on which runner, built the image. It is a GitHub
artifact attestation, verified with GitHub's CLI:

```bash
gh attestation verify "oci://$IMAGE" --repo asmolabs/vectispire \
  --signer-workflow asmolabs/vectispire/.github/workflows/release-rust.yml \
  --source-ref refs/tags/v2.0.0 --deny-self-hosted-runners

gh attestation verify "oci://$IMAGE" --repo asmolabs/vectispire --format json \
  | jq '.[0].verificationResult.statement.predicate.buildDefinition.resolvedDependencies'
```

The second command shows the commit the build checked out; it should be the one `GET /api/v1/build`
states. For the binaries, give the file instead of `oci://…`. To keep the proof with your working papers
and verify it again later without the registry, `gh attestation download` saves the attestation bundle
and `gh attestation trusted-root` the trust root, for `gh attestation verify --bundle …
--custom-trusted-root …`.

### 5. The binaries and the SBOM files

Each release asset has its bundle beside it on the release page:

```bash
for file in vectispire-verify-2.0.0-linux-x86_64 vectispire-2.0.0-linux-x86_64 \
            vectispire-agent-2.0.0-linux-x86_64 vectispire-image.cdx.json vectispire-agent-image.cdx.json \
            vectispire-rust-server.cdx.json vectispire-rust-agent.cdx.json \
            vectispire-rust-verify.cdx.json vectispire-rust-ui.cdx.json; do
  cosign verify-blob --bundle "$file.cosign.bundle" \
    --certificate-identity https://github.com/asmolabs/vectispire/.github/workflows/release-rust.yml@refs/tags/v2.0.0 \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$file"
done
jq -r '.components[] | "\(.name)\t\(.version)\t\(.purl)"' vectispire-rust-server.cdx.json
```

`cosign` reaches Sigstore's public trust root the first time it runs; `vectispire-verify` itself, once
verified, makes no network call.

### What this proves, and what it does not

That these bytes were built and signed by Vectispire's release workflow at that tag, from the commit the
provenance names, and that the SBOM describes those bytes. Not that the code is free of defects — the
[ASVS level 2 register](../reference/asvs-register.md) is the assessment of that, the
[control description](control-description.md) its limits; an independent penetration test of 2.0.0 has not
been performed yet. An automated dynamic scan (OWASP ZAP, signed in, nightly) runs against the control
plane; it is not a penetration test, and is not presented as one. The release builds for x86-64 only.

## Limits

- **No revocation check.** A pinned certificate is trusted as pinned; the verifier makes no network call,
  so it cannot ask whether a certificate was revoked since. Check that separately if your terms require it.
- **A bare audit log is not signed.** On its own it proves its own consistency, not its origin: verify it
  inside the signed bundle, or against anchors.
- **An anchor dates the head, not each entry.** Entries written after the last anchor are protected by the
  chain only, until the next anchor — the interval is the installation's choice (one hour by default).
- **A signature proves provenance, not truth**: that this installation produced these bytes, not that the
  scanners were right.
